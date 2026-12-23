import { BadRequestException, Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentHeartbeat, DeviceAgent } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentCommandService, WireCommand, toWireCommand } from './agent-command.service';
import { AgentPolicyService, WirePolicy } from './agent-policy.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { AgentDeviceContext, withTenant } from './agent-tenancy';
import { normaliseHealthState } from './wire/queue';
import { parseHeartbeatIsolation } from './wire/isolation';
import { selectUpdateNotices } from './wire/artifact-version';
import type { WireUpdateNotice } from './wire/artifact-version';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { AgentKeyRotationService } from './agent-key-rotation.service';
import { AgentKeyResignService } from './agent-key-resign.service';
import { heldFromStatus } from './wire/key-resign';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import type { WireKeyRotation } from './wire/key-rotation';
import { AGENT_RELEASE_FILTER, ReleaseFilter } from './wire/guard-hooks';

export interface ServerMessage {
  command?: WireCommand;
  policy?: WirePolicy;
  update?: WireUpdateNotice;
}

export interface SessionResponse {
  messages: ServerMessage[];
  poll_after_seconds: number;
  /** SR-22: present while the device must move to a new command key. */
  key_rotation?: WireKeyRotation;
}

const MAX_RESULTS = 200;
const MAX_UPDATES = 50;
const MAX_MODULES = 64;
/** A policy sent but not yet acknowledged is re-sent after this long. */
const POLICY_RESEND_MS = 60_000;

function isObj(v: unknown): v is Record<string, any> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** proto JSON renders 64-bit integers as strings; accept both, clamp to safe. */
function int(v: unknown, fallback = 0): number {
  const n = typeof v === 'string' ? Number(v) : v;
  return typeof n === 'number' && Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function time(v: unknown): Date | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isNaN(t) || t <= 0 ? null : new Date(t);
}

function strings(v: unknown, max: number, maxLen = 128): string[] | null {
  if (!Array.isArray(v)) return null;
  return v.filter((s) => typeof s === 'string' && s.length <= maxLen).slice(0, max);
}

/**
 * The v1 long poll (docs/agent/WIRE.md "Session long poll").
 *
 * 1. Apply what the agent sent — Hello, heartbeat, command results, policy
 *    ack, update status — in one short transaction.
 * 2. Hold the request up to AGENT_SESSION_HOLD_SECONDS (≤ 25 s), checking for
 *    deliverable commands and a newer policy; return as soon as there is
 *    something, or empty at the deadline. No database connection is held
 *    while waiting.
 */
@Injectable()
export class AgentSessionService {
  private readonly logger = new Logger('agent-session');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly commands: AgentCommandService,
    private readonly policies: AgentPolicyService,
    private readonly wakeup: AgentWakeupService,
    private readonly audit: AuditService,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
    @Optional() private readonly rotations?: AgentKeyRotationService,
    @Optional() private readonly resign?: AgentKeyResignService,
    // Lane agentctl: update rings, version pins, halted and rolled-back rollouts.
    @Optional() @Inject(AGENT_RELEASE_FILTER) private readonly releaseFilter?: ReleaseFilter,
  ) {}

  async poll(device: AgentDeviceContext, body: unknown, signal?: AbortSignal): Promise<SessionResponse> {
    if (!isObj(body)) throw new BadRequestException('SessionRequest must be a JSON object.');
    await withTenant(this.dataSource, device.tenantId, (m) => this.apply(m, device, body));

    const deadline = Date.now() + this.config.sessionHoldSeconds * 1000;
    // Re-sign work (SR-22) is looked at once per poll, not on every check while holding.
    let first = true;
    for (;;) {
      const withResign = first;
      first = false;
      const messages = await withTenant(this.dataSource, device.tenantId, (m) => this.collect(m, device, withResign));
      const remaining = deadline - Date.now();
      if (messages.length || remaining <= 0 || signal?.aborted) {
        return this.withKeyRotation(device, { messages, poll_after_seconds: 0 });
      }
      await this.wakeup.wait(device.tenantId, device.deviceId,
        Math.min(remaining, this.config.sessionPollIntervalMs), signal);
    }
  }

  /**
   * SR-22: attach the signed key_rotation notice when the device still
   * reports the old key. Never fails the poll: without the notice the device
   * keeps the old key and is asked again on its next poll.
   */
  private async withKeyRotation(device: AgentDeviceContext, res: SessionResponse): Promise<SessionResponse> {
    if (!this.rotations) return res;
    try {
      const notice = await withTenant(this.dataSource, device.tenantId, (m) => this.rotations!.noticeFor(m, device.tenantId, device.deviceId));
      if (notice) res.key_rotation = notice;
    } catch (err) {
      this.logger.warn(`key_rotation notice for ${device.deviceId} not sent: ${(err as Error)?.message ?? err}`);
    }
    return res;
  }

  /** Apply the inbound half of a SessionRequest. Exposed for specs. */
  async apply(manager: EntityManager, device: AgentDeviceContext, body: Record<string, any>): Promise<void> {
    const now = new Date();
    const hb = await this.heartbeatRow(manager, device);

    // SR-22: the hash of the command key the agent treats as current.
    if (body.command_key_sha256 !== undefined && this.rotations) {
      // First report of a rotated key: queue the re-sign of what the device
      // holds (before the report is stored: it compares with the previous one).
      if (this.resign) await this.resign.queueOnSwitch(manager, device.tenantId, device.deviceId, body.command_key_sha256, now);
      await this.rotations.recordReported(manager, device.tenantId, device.deviceId, body.command_key_sha256, now);
    }

    if (isObj(body.hello)) {
      const h = body.hello;
      if (h.device_id && h.device_id !== device.deviceId) throw new BadRequestException('hello.device_id does not match the device.');
      hb.agentVersion = typeof h.agent_version === 'string' ? h.agent_version.slice(0, 64) : hb.agentVersion;
      hb.eventSchemaVersion = typeof h.event_schema_version === 'string' ? h.event_schema_version.slice(0, 32) : hb.eventSchemaVersion;
      hb.modules = strings(h.modules, MAX_MODULES) ?? [];
      // An absent list stays NULL ("unknown"), so it can never mean "everything".
      hb.supportedCommands = strings(h.supported_commands, 64);
      hb.helloAt = now;
      const applied = typeof h.policy_version === 'string' && /^\d{1,18}$/.test(h.policy_version) ? h.policy_version : null;
      if (applied) hb.policyVersionApplied = applied;
      if (hb.agentVersion) {
        await manager.update(DeviceAgent, { tenantId: device.tenantId, deviceId: device.deviceId }, { agentVersion: hb.agentVersion });
      }
    }

    if (isObj(body.heartbeat)) {
      const b = body.heartbeat;
      const modules = Array.isArray(b.modules) ? b.modules.filter(isObj).slice(0, MAX_MODULES) : [];
      hb.moduleHealth = modules.map((m) => ({
        module: String(m.module ?? '').slice(0, 64),
        state: normaliseHealthState(m.state),
        ...(m.detail ? { detail: String(m.detail).slice(0, 512) } : {}),
        ...(typeof m.since === 'string' ? { since: m.since } : {}),
      }));
      hb.sentAt = time(b.sent_at);
      hb.receivedAt = now;
      hb.spoolDepth = Math.max(0, Math.min(int(b.spool_depth), 2_147_483_647));
      hb.eventsDropped = String(Math.max(0, int(b.events_dropped)));
      hb.cpuPercent = Math.max(0, Number(b.cpu_percent) || 0);
      hb.rssBytes = String(Math.max(0, int(b.rss_bytes)));
      const iso = parseHeartbeatIsolation(b);
      hb.isolated = iso.isolated;
      hb.isolationReported = iso.reported;
      hb.isolatedSince = iso.since;
      hb.isolationMethod = iso.method;
      hb.clockSkewMs = String(int(b.clock_skew_ms));
      await manager.update(DeviceAgent, { tenantId: device.tenantId, deviceId: device.deviceId }, { lastHeartbeatAt: now });
    }

    if (Array.isArray(body.command_results)) {
      if (body.command_results.length > MAX_RESULTS) throw new BadRequestException(`At most ${MAX_RESULTS} command results per poll.`);
      for (const r of body.command_results) await this.commands.recordResult(manager, device, r);
    }

    if (isObj(body.policy_ack)) {
      const ack = body.policy_ack;
      const version = typeof ack.version === 'string' && /^\d{1,18}$/.test(ack.version) ? ack.version : null;
      const errors = isObj(ack.module_errors) ? ack.module_errors : {};
      const errorCount = Object.keys(errors).length;
      if (version) {
        // The agent applies a version only when every module accepts it.
        if (errorCount === 0 && (!hb.policyVersionApplied || BigInt(version) > BigInt(hb.policyVersionApplied))) {
          hb.policyVersionApplied = version;
        }
        hb.policyErrors = errorCount ? Object.fromEntries(Object.entries(errors).slice(0, MAX_MODULES)
          .map(([k, v]) => [k.slice(0, 64), String(v).slice(0, 1024)])) : null;
        hb.policyAckedAt = now;
        await this.audit.append(manager, {
          tenantId: device.tenantId, actor: `device:${device.deviceId}`,
          action: errorCount ? 'agent.policy_rejected' : 'agent.policy_applied',
          targetType: 'agent_policy', targetId: version,
          payload: { moduleErrors: hb.policyErrors ?? {} },
        });
      }
    }

    if (Array.isArray(body.update_status)) {
      const updates = body.update_status.filter(isObj).slice(0, MAX_UPDATES);
      const state = { ...(hb.updateStatus ?? {}) };
      for (const u of updates) {
        const kind = String(u.kind ?? '').slice(0, 64);
        if (!kind) continue;
        const entry = {
          version: String(u.version ?? '').slice(0, 64), state: String(u.state ?? '').slice(0, 32),
          detail: String(u.detail ?? '').slice(0, 1024), at: now.toISOString(),
        };
        state[kind] = entry;
        await this.audit.append(manager, {
          tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.update_status',
          targetType: 'agent_artifact', targetId: `${kind}/${entry.version}`, payload: entry,
        });
      }
      hb.updateStatus = state;
      // What the device holds per kind (re-signed after a key switch, SR-22).
      hb.artifactsHeld = heldFromStatus(hb.artifactsHeld, updates, now);
      if (this.resign) await this.resign.observeUpdates(manager, device, updates, now);
    }

    await manager.save(AgentHeartbeat, hb);
  }

  /** The outbound half: commands due, then a newer policy if there is one. */
  async collect(manager: EntityManager, device: AgentDeviceContext, withResign = true): Promise<ServerMessage[]> {
    const now = new Date();
    const messages: ServerMessage[] = (await this.commands.takeDeliverable(manager, device, now))
      .map((c) => ({ command: toWireCommand(c) }));

    let policySent = false;
    const noticeKinds: string[] = [];
    // The device's group policy if its group has one, else the tenant default
    // (wire/policy-target.ts).
    const agentRow = await manager.findOne(DeviceAgent, { where: { tenantId: device.tenantId, deviceId: device.deviceId } });
    const latest = await this.policies.targetFor(manager, device.tenantId, agentRow?.deviceGroup ?? null);
    if (latest) {
      const hb = await this.heartbeatRow(manager, device);
      const applied = hb.policyVersionApplied ? BigInt(hb.policyVersionApplied) : BigInt(0);
      const recentlySent = hb.policyVersionSent === String(latest.version) && hb.policySentAt
        && now.getTime() - new Date(hb.policySentAt).getTime() < POLICY_RESEND_MS;
      if (BigInt(latest.version) > applied && !recentlySent) {
        // Signed with THIS device's key (SR-22): re-signed when the stored
        // signature is by another key. Not sent at all if nothing may be
        // signed for the device (it must re-enrol).
        let policy: WirePolicy | null = null;
        try {
          policy = await this.policies.toWireForDevice(manager, latest, device.tenantId, device.deviceId, now);
        } catch (err) {
          if (!(err instanceof CommandKeyUnavailableError)) throw err;
          this.logger.warn(`policy ${latest.version} not sent to ${device.deviceId}: ${err.message}`);
        }
        if (policy) {
          policySent = true;
          messages.push({ policy });
          await manager.update(AgentHeartbeat, { id: hb.id }, { policyVersionSent: String(latest.version), policySentAt: now });
        }
      }
    }

    // Pushed artefacts (SR-07): the tenant's highest release per kind for the
    // device's platform, unless the device already reported it or newer.
    if (this.releases) {
      const agent = agentRow;
      let rows = agent?.platform ? await this.releases.forDevice(manager, device.tenantId, agent.platform) : [];
      if (this.releaseFilter && agent?.platform) {
        rows = await this.releaseFilter.filter(manager, device.tenantId, device.deviceId, agent.deviceGroup ?? null, agent.platform, rows);
      }
      if (rows.length) {
        const hb = await this.heartbeatRow(manager, device);
        const notices = selectUpdateNotices(rows, agent!.platform, (hb.updateStatus ?? {}) as any, hb.updateNotices ?? {}, now);
        if (notices.length) {
          const sent = { ...(hb.updateNotices ?? {}) };
          for (const n of notices) {
            noticeKinds.push(n.kind);
            messages.push({ update: n });
            sent[n.kind] = { version: n.version, at: now.toISOString() };
          }
          await manager.update(AgentHeartbeat, { id: hb.id }, { updateNotices: sent });
        }
      }
    }

    // SR-22: after a key switch, what the device holds again, signed by the
    // new key at the same version (spread, budgeted, bounded repeats).
    if (this.resign && withResign) {
      try {
        const r = await this.resign.messagesFor(manager, device, { policySent, noticeKinds }, now);
        if (r.policy) messages.push({ policy: r.policy });
        for (const update of r.notices) messages.push({ update });
      } catch (err) {
        if (!(err instanceof CommandKeyUnavailableError)) throw err;
        this.logger.warn(`re-sign for ${device.deviceId} not sent: ${err.message}`);
      }
    }
    return messages;
  }

  /** The device's heartbeat row, created on first contact. */
  private async heartbeatRow(manager: EntityManager, device: AgentDeviceContext): Promise<AgentHeartbeat> {
    await manager.createQueryBuilder().insert().into(AgentHeartbeat)
      .values({ tenantId: device.tenantId, deviceId: device.deviceId })
      .orIgnore()
      .execute();
    return manager.findOneOrFail(AgentHeartbeat, { where: { tenantId: device.tenantId, deviceId: device.deviceId } });
  }
}
