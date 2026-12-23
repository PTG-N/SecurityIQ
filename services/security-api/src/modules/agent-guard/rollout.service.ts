import { BadRequestException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { ModuleRef } from '@nestjs/core';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Tenant } from '../../entities';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { bindTenant, returningRows } from '../agent-control/agent-tenancy';
import type { ReleaseFilter } from '../agent-control/wire/guard-hooks';
import type { ReleaseRow } from '../agent-control/wire/artifact-version';
import {
  DEFAULT_THRESHOLDS, Ring, RolloutThresholds, SYSTEM_ACTOR, evaluateHealth, inOpenRing, validateRings, validateThresholds,
} from './guard-core';
import { AgentGuardService } from './guard.service';
import * as Q from './guard-sql';

const VERSION_RE = /^[0-9][0-9.]{0,63}$/;
const GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AGENT_BINARY = 'ARTIFACT_KIND_AGENT_BINARY';
/** A device silent this long counts as a lost heartbeat for ring health. */
const SILENT_MINUTES = 15;

type Q = Record<string, unknown>;
const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

/**
 * Lane agentctl (AGENT-CONTROL-GUARDRAILS.md B.1): staged agent-binary
 * rollouts on top of the signed releases that already exist (SR-07).
 *
 * - Rings (pilot, early, broad by default) are cumulative percentages;
 *   membership is a stable hash of (rollout, device); pilot groups are
 *   always in the first ring.
 * - The session service asks filter() which builds a device may be
 *   offered: a version under a rollout only to devices in an open ring
 *   while running (or paused: no new ring opens); never when halted or
 *   rolled back. A group pin wins over everything.
 * - Every minute each running rollout's ring health is evaluated (crash
 *   rate, CPU over budget, heartbeats lost); a breach rolls back
 *   automatically: the version is no longer offered and every device that
 *   was offered or took it gets ROLLBACK_AGENT_UPDATE.
 */
@Injectable()
export class AgentRolloutService implements ReleaseFilter {
  private readonly logger = new Logger('agent-rollout');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly audit: AuditService,
    private readonly moduleRef: ModuleRef,
    private readonly guard: AgentGuardService,
  ) {}

  /** Resolved lazily: AgentCommandService itself takes this module's command guard. */
  private commandService(): AgentCommandService {
    return this.moduleRef.get(AgentCommandService, { strict: false });
  }

  // ── ReleaseFilter ─────────────────────────────────────────────────────

  async filter(m: EntityManager, t: string, deviceId: string, group: string | null, platform: string, rows: ReleaseRow[]): Promise<ReleaseRow[]> {
    const [pin] = (await m.query(Q.PIN_FOR_GROUP_SQL, [t, group ?? ''])) ?? [];
    let out = rows;
    if (pin?.version) {
      const builds = ((await m.query(Q.AGENT_BINARY_BUILDS_SQL, [t, pin.version])) ?? [])
        .filter((b: any) => b.arch === 'any' && (b.platform === platform || b.platform === 'any'))
        .map((b: any) => ({ kind: b.kind, version: b.version, platform: b.platform, arch: b.arch, sha256: b.sha256, size: Number(b.size) }));
      out = [...rows.filter((r) => r.kind !== AGENT_BINARY), ...builds];
    }
    const result: ReleaseRow[] = [];
    for (const r of out) {
      if (r.kind !== AGENT_BINARY || pin?.version) {
        result.push(r);
        continue;
      }
      const [ro] = (await m.query(Q.ROLLOUT_BY_VERSION_SQL, [t, r.version])) ?? [];
      if (!ro) {
        result.push(r);
        continue;
      }
      if (ro.state === 'completed') {
        result.push(r);
        continue;
      }
      if (ro.state === 'halted' || ro.state === 'rolled_back') continue;
      const forced = !!group && (ro.pilot_groups ?? []).includes(group);
      if (inOpenRing(ro.rings as Ring[], ro.current_ring, ro.id, deviceId, forced)) result.push(r);
    }
    return result;
  }

  // ── API ───────────────────────────────────────────────────────────────

  async list(m: EntityManager, t: string) {
    const rows = (await m.query(Q.ROLLOUTS_SQL, [t])) ?? [];
    const pins = (await m.query(Q.PINS_SQL, [t])) ?? [];
    return { items: rows.map((r: any) => this.view(r)), pins };
  }

  private view(r: any) {
    const rings = (r.rings ?? []) as Ring[];
    return { id: r.id, version: r.version, state: r.state, rings, current_ring: r.current_ring, current_ring_name: rings[r.current_ring]?.name ?? null,
      ring_opened_at: r.ring_opened_at, soak_minutes: r.soak_minutes, thresholds: r.thresholds, pilot_groups: r.pilot_groups ?? [],
      health: r.health ?? null, state_reason: r.state_reason ?? null, created_by: r.created_by, created_at: r.created_at, updated_at: r.updated_at };
  }

  async create(m: EntityManager, t: string, actor: string, b: Q) {
    const version = str(b.version, 64);
    if (!VERSION_RE.test(version)) throw new BadRequestException('version must be a published agent-binary version (dotted numeric).');
    const builds = (await m.query(Q.AGENT_BINARY_BUILDS_SQL, [t, version])) ?? [];
    if (!builds.length) throw new NotFoundException(`No agent-binary release ${version} published by this tenant (POST agent-control/releases).`);
    const rings = validateRings(b.rings);
    if (typeof rings === 'string') throw new BadRequestException(rings);
    const thresholds = validateThresholds(b.thresholds);
    if (typeof thresholds === 'string') throw new BadRequestException(thresholds);
    const soak = b.soak_minutes === undefined ? 60 : Number(b.soak_minutes);
    if (!Number.isInteger(soak) || soak < 1 || soak > 10080) throw new BadRequestException('soak_minutes must be 1-10080.');
    const pilot = Array.isArray(b.pilot_groups) ? b.pilot_groups.map((g) => str(g, 64)) : [];
    if (pilot.length > 32 || pilot.some((g) => !GROUP_RE.test(g))) throw new BadRequestException('pilot_groups must be up to 32 group names.');
    const [exists] = (await m.query(Q.ROLLOUT_BY_VERSION_SQL, [t, version])) ?? [];
    if (exists) throw new BadRequestException(`Version ${version} already has a rollout (${exists.state}).`);
    const [row] = returningRows(await m.query(Q.INSERT_ROLLOUT_SQL, [t, version, JSON.stringify(rings), soak, JSON.stringify(thresholds), pilot, actor]));
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.rollout_created', targetType: 'agent_rollout', targetId: row.id,
      payload: { version, rings, soak, thresholds, pilot } });
    await this.guard.decide(m, t, actor, 'rollout', 'recorded', null, null, { rollout: row.id, version, rings, state: 'running' });
    return this.view(row);
  }

  async transition(m: EntityManager, t: string, actor: string, id: string, action: string, b: Q) {
    if (!UUID_RE.test(id)) throw new BadRequestException('id must be a rollout id.');
    const [r] = (await m.query(Q.ROLLOUT_SQL, [t, id])) ?? [];
    if (!r) throw new NotFoundException('No such rollout.');
    const reason = str(b.reason, 500) || `${action} by ${actor}`;
    const allowed: Record<string, string[]> = {
      pause: ['running'], resume: ['paused', 'halted'], halt: ['running', 'paused'], rollback: ['running', 'paused', 'halted', 'completed'],
    };
    if (!allowed[action]) throw new BadRequestException('action is pause|resume|halt|rollback.');
    if (!allowed[action].includes(r.state)) throw new BadRequestException(`A ${r.state} rollout cannot be ${action}d.`);
    if (action === 'rollback') return this.view(await this.rollback(m, t, r, actor, reason));
    const state = { pause: 'paused', resume: 'running', halt: 'halted' }[action] as string;
    const [row] = returningRows(await m.query(Q.UPDATE_ROLLOUT_SQL, [t, id, state, r.current_ring,
      action === 'resume' ? new Date() : r.ring_opened_at, JSON.stringify(r.health ?? null), reason]));
    await this.audit.append(m, { tenantId: t, actor, action: `agent_guard.rollout_${action}`, targetType: 'agent_rollout', targetId: id, payload: { reason } });
    await this.guard.decide(m, t, actor, 'rollout', 'recorded', null, null, { rollout: id, version: r.version, state, reason });
    return this.view(row);
  }

  async setPin(m: EntityManager, t: string, actor: string, b: Q) {
    const group = str(b.device_group, 64);
    if (group && !GROUP_RE.test(group)) throw new BadRequestException('device_group must be a group name ("" = tenant default).');
    if (b.version === null) {
      await m.query(Q.DELETE_PIN_SQL, [t, group]);
      await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.pin_removed', targetType: 'device_group', targetId: group || '(default)', payload: {} });
      return this.list(m, t);
    }
    const version = str(b.version, 64);
    if (!VERSION_RE.test(version)) throw new BadRequestException('version must be dotted numeric, or null to unpin.');
    const builds = (await m.query(Q.AGENT_BINARY_BUILDS_SQL, [t, version])) ?? [];
    if (!builds.length) throw new NotFoundException(`No agent-binary release ${version}.`);
    await m.query(Q.UPSERT_PIN_SQL, [t, group, version, str(b.reason, 500), actor]);
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.pin_set', targetType: 'device_group', targetId: group || '(default)', payload: { version } });
    await this.guard.decide(m, t, actor, 'version_pin', 'recorded', null, null, { device_group: group || null, version });
    return this.list(m, t);
  }

  // ── Health monitor and rollback ───────────────────────────────────────

  /** Health of the devices that were offered or took the version since the ring opened. */
  async ringHealth(m: EntityManager, t: string, r: any) {
    const since = new Date(r.ring_opened_at);
    const devices = (await m.query(Q.ROLLOUT_DEVICES_SQL, [t, r.version, since])) ?? [];
    const now = Date.now();
    const hours = Math.max((now - since.getTime()) / 3_600_000, 0);
    const h = {
      devices: devices.length,
      crashes: devices.reduce((n: number, d: any) => n + Number(d.crashes) + Number(d.module_crashes), 0),
      hours,
      cpu_over: devices.filter((d: any) => Number(d.cpu_percent) > 2).length,
      silent: devices.filter((d: any) => !d.last_heartbeat_at || now - new Date(d.last_heartbeat_at).getTime() > SILENT_MINUTES * 60_000).length,
    };
    const thresholds = { ...DEFAULT_THRESHOLDS, ...(r.thresholds ?? {}) } as RolloutThresholds;
    return { ...evaluateHealth(h, thresholds), ...h, evaluated_at: new Date().toISOString(), devices_list: devices };
  }

  /** One tenant's running rollouts: evaluate, advance rings, roll back. Exposed for specs and the e2e. */
  async evaluate(m: EntityManager, t: string): Promise<Array<{ id: string; state: string; reason?: string }>> {
    const out: Array<{ id: string; state: string; reason?: string }> = [];
    for (const r of (await m.query(Q.RUNNING_ROLLOUTS_SQL, [t])) ?? []) {
      const h = await this.ringHealth(m, t, r);
      const { devices_list, ...health } = h;
      if (h.devices > 0 && !h.healthy) {
        await this.rollback(m, t, r, SYSTEM_ACTOR, `automatic rollback: ${h.breaches.join('; ')}`, health);
        out.push({ id: r.id, state: 'rolled_back', reason: h.breaches.join('; ') });
        continue;
      }
      const rings = r.rings as Ring[];
      const soaked = Date.now() - new Date(r.ring_opened_at).getTime() >= r.soak_minutes * 60_000;
      let state = r.state;
      let ring = r.current_ring;
      let opened = r.ring_opened_at;
      if (soaked) {
        if (ring < rings.length - 1) {
          ring += 1;
          opened = new Date();
          await this.audit.append(m, { tenantId: t, actor: SYSTEM_ACTOR, action: 'agent_guard.rollout_ring_opened', targetType: 'agent_rollout', targetId: r.id,
            payload: { ring: rings[ring].name, percent: rings[ring].percent } });
        } else {
          state = 'completed';
        }
      }
      await m.query(Q.UPDATE_ROLLOUT_SQL, [t, r.id, state, ring, opened, JSON.stringify(health), r.state_reason ?? null]);
      out.push({ id: r.id, state });
    }
    return out;
  }

  private async rollback(m: EntityManager, t: string, r: any, actor: string, reason: string, health?: unknown) {
    const [row] = returningRows(await m.query(Q.UPDATE_ROLLOUT_SQL, [t, r.id, 'rolled_back', r.current_ring, r.ring_opened_at,
      JSON.stringify(health ?? r.health ?? null), reason]));
    const builds = (await m.query(Q.AGENT_BINARY_BUILDS_SQL, [t, r.version])) ?? [];
    const devices = (await m.query(Q.ROLLOUT_DEVICES_SQL, [t, r.version, new Date(0)])) ?? [];
    const issued: string[] = [];
    const failed: Array<{ device_id: string; error: string }> = [];
    for (const d of devices) {
      const b = builds.find((x: any) => x.platform === d.platform && x.arch === 'any') ?? builds.find((x: any) => x.platform === 'any');
      if (!b) continue;
      try {
        const c = await this.commandService().issue(m, { tenantId: t, deviceId: d.device_id, type: 'ROLLBACK_AGENT_UPDATE',
          params: { version: r.version, sha256: b.sha256 }, actor: SYSTEM_ACTOR });
        issued.push(c.id);
      } catch (err) {
        failed.push({ device_id: d.device_id, error: String((err as Error)?.message ?? err).slice(0, 300) });
      }
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.rollout_rolled_back', targetType: 'agent_rollout', targetId: r.id,
      payload: { version: r.version, reason, commands: issued.length, failed } });
    await this.guard.decide(m, t, actor, 'rollout_rollback', 'recorded', 'ROLLBACK_AGENT_UPDATE', null,
      { rollout: r.id, version: r.version, reason, commands: issued, failed });
    this.logger.warn(`rollout ${r.id} (${r.version}) rolled back: ${reason}; ${issued.length} ROLLBACK_AGENT_UPDATE`);
    return row;
  }

  @Cron('15 * * * * *')
  async sweep(): Promise<void> {
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, tenant.id);
          await this.evaluate(m, tenant.id);
        });
      } catch (err) {
        this.logger.warn(`rollout sweep for ${tenant.id}: ${(err as Error)?.message ?? err}`);
      }
    }
  }
}
