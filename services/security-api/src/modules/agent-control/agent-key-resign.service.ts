import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentHeartbeat, AgentPolicy, DeviceAgent, Tenant } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { AgentPolicyService, WirePolicy } from './agent-policy.service';
import { AgentDeviceContext, bindTenant, returningRows } from './agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import type { ReleaseRow, WireUpdateNotice } from './wire/artifact-version';
import { parseReportedKeySha256 } from './wire/key-rotation';
import {
  ResignBudget, ResignPlan, UpdateStatusIn, applyResignStatus, planResign, resignDueAt, resignFinished,
  resignMessages, resignSummary,
} from './wire/key-resign';
import {
  RESIGN_DUE_SQL, RESIGN_EXPIRE_SQL, RESIGN_FINISH_SQL, RESIGN_OPEN_SQL, RESIGN_PROGRESS_SQL, RESIGN_QUEUE_SQL, RESIGN_SAVE_SQL,
} from './wire/key-resign-sql';
import { RELEASE_VERSION_SQL } from './wire/artifact-release-sql';

/** Above this many abandoned jobs per sweep the audit lists only the first ones. */
const MAX_AUDITED_DEVICE_IDS = 500;

export interface ResignOutbound {
  policy?: WirePolicy;
  notices: WireUpdateNotice[];
}

/**
 * SR-22 follow-up: after a device switches to the rotated command key,
 * re-deliver what it holds signed by the NEW key, at the same version, so
 * its stored signatures still verify when the 24-hour grace period ends
 * (WIRE.md "What the server does after the switch"). Decisions are in
 * wire/key-resign.ts; this service stores them (agent_key_resign) and
 * audits the outcome.
 *
 * Budget: a job starts at a per-device spread time (default up to 6 h,
 * always ≥ 4 h before the grace end), deliveries ride the device's own poll
 * (no fan-out), a per-tenant token bucket caps starts per minute per
 * instance, the policy re-signature is cached per tenant/version/key
 * (AgentPolicyService), and artefacts are signed when downloaded.
 */
@Injectable()
export class AgentKeyResignService {
  private readonly logger = new Logger('agent-key-resign');
  private readonly budget: ResignBudget;

  constructor(
    private readonly keys: CommandKeyService,
    private readonly policies: AgentPolicyService,
    private readonly audit: AuditService,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
  ) {
    this.budget = new ResignBudget(config.keyResignPerMinute);
  }

  /**
   * A SessionRequest's `command_key_sha256`: when it is the active
   * rotation's NEW key and the device reported something else before, queue
   * the job (once per device and rotation). Call BEFORE the report is stored.
   */
  async queueOnSwitch(manager: EntityManager, tenantId: string, deviceId: string, reported: unknown, now = new Date()): Promise<boolean> {
    const sha = parseReportedKeySha256(reported);
    if (!sha) return false;
    const rotation = await this.keys.rotationFor(manager, tenantId);
    if (!rotation || rotation.state !== 'active' || rotation.newKeySha256 !== sha) return false;
    if (now < rotation.notBefore || now >= rotation.graceEndsAt) return false;
    const due = resignDueAt(rotation.id, deviceId, now, rotation.graceEndsAt, this.config.keyResignSpreadSeconds);
    const rows = returningRows(await manager.query(RESIGN_QUEUE_SQL, [
      tenantId, deviceId, rotation.id, sha, now.toISOString(), due.toISOString(), rotation.graceEndsAt.toISOString(),
    ]));
    return rows.length > 0;
  }

  /** Confirm a planned job's artefacts from the device's UpdateStatus entries. */
  async observeUpdates(manager: EntityManager, device: AgentDeviceContext, updates: UpdateStatusIn[], now = new Date()): Promise<void> {
    if (!updates.length) return;
    const [job] = (await manager.query(RESIGN_OPEN_SQL, [device.tenantId, device.deviceId])) ?? [];
    if (!job?.plan) return;
    const plan = applyResignStatus(job.plan as ResignPlan, updates);
    if (!plan) return;
    await this.saveOrFinish(manager, device, job, plan, now, false);
  }

  /**
   * The re-sign messages for this poll (empty when no job is due, the
   * tenant's budget is spent, or nothing is pending). `normal`: what the
   * normal path already put in this response.
   */
  async messagesFor(manager: EntityManager, device: AgentDeviceContext, normal: { policySent: boolean; noticeKinds: string[] }, now = new Date()): Promise<ResignOutbound> {
    const none: ResignOutbound = { notices: [] };
    const [job] = (await manager.query(RESIGN_DUE_SQL, [device.tenantId, device.deviceId, now.toISOString()])) ?? [];
    if (!job) return none;
    if (new Date(job.grace_ends_at) <= now || job.rotation_state !== 'active') {
      await this.finish(manager, device, job, 'abandoned', job.plan ?? null, now, 'the grace period ended first');
      return none;
    }
    // Everything here must be signed by the NEW key; anything else means the
    // device re-enrolled or stopped reporting it: nothing to do.
    let keySha: string;
    try {
      keySha = (await this.keys.signerForDevice(manager, device.tenantId, device.deviceId, now)).keySha256;
    } catch (err) {
      if (!(err instanceof CommandKeyUnavailableError)) throw err;
      this.logger.warn(`re-sign for ${device.deviceId} deferred: ${err.message}`);
      return none;
    }
    if (keySha !== job.new_key_sha256) {
      await this.finish(manager, device, job, 'abandoned', job.plan ?? null, now, 'the device no longer reports the rotated key');
      return none;
    }

    const hb = await manager.findOne(AgentHeartbeat, { where: { tenantId: device.tenantId, deviceId: device.deviceId } });
    let plan: ResignPlan = job.plan;
    if (!plan) {
      if (!this.budget.take(device.tenantId, now)) return none; // starts are rate-limited; deliveries of started jobs are not
      const agent = await manager.findOne(DeviceAgent, { where: { tenantId: device.tenantId, deviceId: device.deviceId } });
      const builds: ReleaseRow[] = [];
      for (const [kind, h] of Object.entries((hb?.artifactsHeld ?? {}) as Record<string, { version: string } | undefined>)) {
        if (!h?.version) continue;
        for (const r of (await manager.query(RELEASE_VERSION_SQL, [device.tenantId, kind, h.version])) ?? []) {
          builds.push({ kind: r.kind, version: r.version, platform: r.platform, arch: r.arch, sha256: r.sha256, size: Number(r.size) });
        }
      }
      plan = planResign({
        held: hb?.artifactsHeld, policyVersionApplied: hb?.policyVersionApplied ?? null, agentVersion: hb?.agentVersion ?? agent?.agentVersion,
        platform: agent?.platform ?? device.platform ?? '', builds, now,
      });
    }

    const d = resignMessages(plan, now, {
      skipPolicy: normal.policySent, skipKinds: normal.noticeKinds, policyVersionApplied: hb?.policyVersionApplied ?? null,
    });
    const out: ResignOutbound = { notices: d.notices };
    if (d.policyVersion) {
      const row = await manager.findOne(AgentPolicy, { where: { tenantId: device.tenantId, version: d.policyVersion } as any });
      if (row) {
        out.policy = await this.policies.toWireForDevice(manager, row, device.tenantId, device.deviceId, now);
      } else {
        d.plan.policy.state = 'none';
      }
    }
    const delivered = !!out.policy || out.notices.length > 0;
    await this.saveOrFinish(manager, device, job, d.plan, now, delivered);
    return out;
  }

  /** Progress of one rotation's re-sign jobs (for GET admin/command-key/rotations). */
  async progress(manager: EntityManager, tenantId: string, rotationId: string): Promise<Record<string, number>> {
    const [p] = (await manager.query(RESIGN_PROGRESS_SQL, [tenantId, rotationId])) ?? [];
    return {
      queued: Number(p?.queued ?? 0), inProgress: Number(p?.in_progress ?? 0), done: Number(p?.done ?? 0), abandoned: Number(p?.abandoned ?? 0),
    };
  }

  /** Abandon jobs whose grace period is over (audited, one row per tenant and sweep). Idempotent. */
  async expireTenant(manager: EntityManager, tenantId: string, now = new Date()): Promise<string[]> {
    const rows = returningRows<{ device_id: string; rotation_id: string }>(await manager.query(RESIGN_EXPIRE_SQL, [tenantId, now.toISOString()]));
    if (!rows.length) return [];
    const ids = rows.map((r) => r.device_id).sort();
    await this.audit.append(manager, {
      tenantId, actor: 'system', action: 'agent.command_key_resign_abandoned', targetType: 'agent_command_key_rotation', targetId: rows[0].rotation_id,
      payload: {
        reason: 'the grace period ended before every re-signed item was confirmed; these devices verify only what was re-signed',
        count: ids.length, deviceIds: ids.slice(0, MAX_AUDITED_DEVICE_IDS), truncated: ids.length > MAX_AUDITED_DEVICE_IDS,
      },
    });
    return ids;
  }

  @Cron('45 * * * * *')
  async expireAllTenants(): Promise<void> {
    if (!this.dataSource) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (manager) => {
          await bindTenant(manager, tenant.id);
          await this.expireTenant(manager, tenant.id);
        });
      } catch (err) {
        this.logger.error(`re-sign expiry sweep for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }

  private async saveOrFinish(manager: EntityManager, device: AgentDeviceContext, job: any, plan: ResignPlan, now: Date, delivered: boolean): Promise<void> {
    if (resignFinished(plan)) {
      if (delivered) {
        // Record the last delivery, then finish.
        await manager.query(RESIGN_SAVE_SQL, [device.tenantId, device.deviceId, job.rotation_id, JSON.stringify(plan), now.toISOString(), true]);
      }
      await this.finish(manager, device, job, 'done', plan, now, 'every held item re-sent with the rotated key');
      return;
    }
    await manager.query(RESIGN_SAVE_SQL, [device.tenantId, device.deviceId, job.rotation_id, JSON.stringify(plan), now.toISOString(), delivered]);
  }

  private async finish(manager: EntityManager, device: AgentDeviceContext, job: any, state: 'done' | 'abandoned', plan: ResignPlan | null, now: Date, outcome: string): Promise<void> {
    const rows = returningRows(await manager.query(RESIGN_FINISH_SQL, [
      device.tenantId, device.deviceId, job.rotation_id, state, plan ? JSON.stringify(plan) : null, now.toISOString(), outcome,
    ]));
    if (!rows.length) return;
    await this.audit.append(manager, {
      tenantId: device.tenantId, actor: 'system',
      action: state === 'done' ? 'agent.command_key_resign_completed' : 'agent.command_key_resign_abandoned',
      targetType: 'device_agent', targetId: device.deviceId,
      payload: { rotationId: job.rotation_id, outcome, ...resignSummary(plan) },
    });
  }
}
