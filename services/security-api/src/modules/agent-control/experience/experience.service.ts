import { BadRequestException, Injectable, Logger, NotFoundException, Optional } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { AgentPolicyService } from '../agent-policy.service';
import { bindTenant, returningRows } from '../agent-tenancy';
import { PolicyGroupError, parsePolicyGroup } from '../wire/policy-target';
import {
  APP_HOURLY_SQL, DEVICE_PROBES_SQL, DEVICE_SAMPLES_SQL, FLEET_HOURLY_SQL, LATEST_PROBES_SQL, LIST_ALERTS_SQL, OPEN_ALERTS_SQL,
  PROBE_HOURLY_SQL, PROBE_INPUTS_SQL, RESOLVE_ALERT_SQL, RETENTION_SQL, SCORE_INPUTS_SQL, UPSERT_ALERT_SQL,
} from './experience-sql';
import {
  GroupScore, LatestProbe, OpenAlert, Score, computeScore, desiredAlerts, groupKey, summariseExperiencePolicy, validateExperiencePolicy,
} from './experience-wire';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const n = (v: unknown): number | null => (v === null || v === undefined || v === '' ? null : Number.isFinite(Number(v)) ? Number(v) : null);
const clampHours = (h: unknown, def: number) => Math.min(Math.max(Math.floor(Number(h) || def), 1), 24 * 90);

export interface DeviceScore {
  device_id: string; hostname: string; platform: string; device_group: string | null; site: string;
  os_build: string | null; gateway_subnet: string | null; network_kind: string | null;
  last_sample_at: string | null; samples_last_hour: number; score: number | null; band: Score['band'];
  components: Score['components']; missing: string[];
}

/** Group rows by a key and average their scores (devices without a score are counted but not averaged). */
function groupBy(list: DeviceScore[], key: (d: DeviceScore) => string) {
  const m = new Map<string, { key: string; devices: number; scored: number; sum: number; poor: number }>();
  for (const d of list) {
    const k = key(d) || 'unknown';
    const g = m.get(k) ?? { key: k, devices: 0, scored: 0, sum: 0, poor: 0 };
    g.devices++;
    if (d.score !== null) { g.scored++; g.sum += d.score; if (d.band === 'poor') g.poor++; }
    m.set(k, g);
  }
  return [...m.values()].map((g) => ({ key: g.key, devices: g.devices, avg_score: g.scored ? Math.round(g.sum / g.scored) : null, poor: g.poor }))
    .sort((a, b) => (a.avg_score ?? 101) - (b.avg_score ?? 101) || a.key.localeCompare(b.key));
}

/**
 * Digital experience monitoring (decision 14, batch D1;
 * docs/agent/EXPERIENCE.md): scores, fleet views, alerts, the policy
 * editor and retention.
 */
@Injectable()
export class ExperienceService {
  private readonly logger = new Logger('experience');

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── Scores and views ────────────────────────────────────────────────────

  async scores(m: EntityManager, tenantId: string, device = '', group = ''): Promise<DeviceScore[]> {
    const rows: any[] = (await m.query(SCORE_INPUTS_SQL, [tenantId, device, group])) ?? [];
    const probes: any[] = (await m.query(PROBE_INPUTS_SQL, [tenantId, device])) ?? [];
    const byDevice = new Map<string, Array<{ target_id: string; n: number; ok: number; slow: number }>>();
    for (const p of probes) {
      byDevice.set(p.device_id, [...(byDevice.get(p.device_id) ?? []), { target_id: p.target_id, n: Number(p.n), ok: Number(p.ok), slow: Number(p.slow) }]);
    }
    return rows.map((r) => {
      const hasRecent = Number(r.samples) > 0;
      const s = computeScore(hasRecent ? {
        cpu_avg: n(r.cpu_avg), mem_avg: n(r.mem_avg), disk_used: n(r.disk_used), disk_queue: n(r.disk_queue),
        crashes_24h: n(r.crashes_24h), boot_ms: n(r.boot_ms), battery_health: n(r.battery_health),
        gateway_rtt: n(r.gateway_rtt), gateway_loss: n(r.gateway_loss), dns_ms: n(r.dns_ms), dns_checks: Number(r.dns_checks) || 0,
        dns_failures: Number(r.dns_failures) || 0, wifi_signal: n(r.wifi_signal), probes: byDevice.get(r.device_id) ?? [],
      } : { probes: byDevice.get(r.device_id) ?? [] });
      return {
        device_id: r.device_id, hostname: r.hostname, platform: r.platform, device_group: r.device_group ?? null,
        site: r.device_group ?? 'default', os_build: r.os_build ?? null, gateway_subnet: r.gateway_subnet ?? null,
        network_kind: r.network_kind ?? null, last_sample_at: r.last_window_end ? new Date(r.last_window_end).toISOString() : null,
        samples_last_hour: Number(r.samples) || 0, score: s.score, band: s.band, components: s.components, missing: s.missing,
      };
    });
  }

  async overview(m: EntityManager, tenantId: string) {
    const devices = await this.scores(m, tenantId);
    const scored = devices.filter((d) => d.score !== null);
    const bands = { good: 0, fair: 0, poor: 0, no_data: 0 };
    for (const d of devices) bands[d.band]++;
    const probes = ((await m.query(PROBE_HOURLY_SQL, [tenantId, 1, ''])) ?? []) as any[];
    const targets = new Map<string, { target_id: string; n: number; ok: number; slow: number }>();
    for (const p of probes) {
      const t = targets.get(p.target_id) ?? { target_id: p.target_id, n: 0, ok: 0, slow: 0 };
      t.n += Number(p.n); t.ok += Number(p.ok); t.slow += Number(p.slow);
      targets.set(p.target_id, t);
    }
    const apps = ((await m.query(APP_HOURLY_SQL, [tenantId, 24])) ?? []) as any[];
    const appTotals = new Map<string, { app: string; crashes: number; hangs: number }>();
    for (const a of apps) {
      const t = appTotals.get(a.app) ?? { app: a.app, crashes: 0, hangs: 0 };
      t.crashes += Number(a.crashes); t.hangs += Number(a.hangs);
      appTotals.set(a.app, t);
    }
    const alerts = ((await m.query(OPEN_ALERTS_SQL, [tenantId])) ?? []) as any[];
    return {
      fleet: { devices: devices.length, scored: scored.length,
        avg_score: scored.length ? Math.round(scored.reduce((a, d) => a + (d.score as number), 0) / scored.length) : null, bands },
      worst: [...scored].sort((a, b) => (a.score as number) - (b.score as number)).slice(0, 10),
      by_site: groupBy(devices, (d) => d.site),
      by_network: groupBy(devices, (d) => d.gateway_subnet ?? ''),
      by_os_build: groupBy(devices, (d) => (d.os_build ? `${d.platform} ${d.os_build}` : d.platform)),
      targets: [...targets.values()].map((t) => ({ ...t, success_pct: t.n ? Math.round((1000 * t.ok) / t.n) / 10 : null }))
        .sort((a, b) => (a.success_pct ?? 101) - (b.success_pct ?? 101)),
      apps: [...appTotals.values()].sort((a, b) => b.crashes + b.hangs - (a.crashes + a.hangs)).slice(0, 20),
      open_alerts: alerts.length,
    };
  }

  async device(m: EntityManager, tenantId: string, deviceId: string, hours: unknown) {
    const h = clampHours(hours, 24);
    const [score] = await this.scores(m, tenantId, deviceId);
    if (!score) throw new NotFoundException(`No experience data for device ${deviceId}.`);
    return {
      ...score,
      samples: (await m.query(DEVICE_SAMPLES_SQL, [tenantId, deviceId, h])) ?? [],
      probes: (await m.query(DEVICE_PROBES_SQL, [tenantId, deviceId, h])) ?? [],
    };
  }

  async probesHourly(m: EntityManager, tenantId: string, hours: unknown, group: unknown) {
    const g = typeof group === 'string' ? group.slice(0, 64) : '';
    return (await m.query(PROBE_HOURLY_SQL, [tenantId, clampHours(hours, 24), g])) ?? [];
  }

  async appsHourly(m: EntityManager, tenantId: string, hours: unknown) {
    return (await m.query(APP_HOURLY_SQL, [tenantId, clampHours(hours, 24)])) ?? [];
  }

  async fleetHourly(m: EntityManager, tenantId: string, hours: unknown) {
    return (await m.query(FLEET_HOURLY_SQL, [tenantId, clampHours(hours, 24)])) ?? [];
  }

  async alerts(m: EntityManager, tenantId: string, state: unknown, limit: unknown) {
    const st = state === 'open' || state === 'resolved' ? state : '';
    return (await m.query(LIST_ALERTS_SQL, [tenantId, st, Math.min(Math.max(Number(limit) || 100, 1), 500)])) ?? [];
  }

  // ── Policy (config:write, audited) ──────────────────────────────────────

  private group(v: unknown): string | null {
    try {
      return parsePolicyGroup(v);
    } catch (err) {
      if (err instanceof PolicyGroupError) throw new BadRequestException(err.message);
      throw err;
    }
  }

  async getPolicy(m: EntityManager, tenantId: string, groupInput: unknown) {
    const group = this.group(groupInput ?? null);
    const current = await this.policies.targetFor(m, tenantId, group);
    const text = current?.sections?.experience;
    let section: unknown = null;
    try { section = text ? JSON.parse(text) : null; } catch { section = null; }
    return { device_group: group, policy_version: current ? String(current.version) : null, section, summary: summariseExperiencePolicy(section) };
  }

  /**
   * Publish the group's policy with the `experience` section replaced
   * (every other section kept byte for byte). Validated as the agent
   * validates it; audited.
   */
  async publishPolicy(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    if (!isObj(b.policy)) throw new BadRequestException('policy must be the experience section object');
    const errs = validateExperiencePolicy(b.policy);
    if (errs.length) throw new BadRequestException(`experience policy: ${errs.slice(0, 10).join('; ')}`);
    const group = this.group(b.device_group ?? null);
    const current = await this.policies.targetFor(m, p.tenantId, group);
    const sections: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
    sections.experience = JSON.stringify(b.policy);
    const pol = await this.policies.publish(m, p.tenantId, p.userId, sections, group);
    const summary = summariseExperiencePolicy(b.policy);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'experience.policy_published', targetType: 'agent_policy', targetId: String(pol.version),
      payload: { deviceGroup: group, enabled: summary.enabled, targets: summary.targets.map((t) => ({ id: t.id, host: t.host, via_access: t.via_access })),
        intervals: { sample: summary.sample_interval, report: summary.report_interval, probe: summary.probe_interval } },
    });
    return { device_group: group, version: String(pol.version), sections: Object.keys(sections), summary };
  }

  // ── Alerts ──────────────────────────────────────────────────────────────

  async evaluateAlerts(m: EntityManager, tenantId: string): Promise<{ opened: number; resolved: number; open: number }> {
    const latest: LatestProbe[] = (((await m.query(LATEST_PROBES_SQL, [tenantId])) ?? []) as any[]).map((r) => ({
      group_key: r.group_key, target_id: r.target_id, device_id: r.device_id, ok: r.ok === true, slow: r.slow === true,
      error: r.error ?? null, status: Number(r.status) || 0,
    }));
    const scores = (await this.scores(m, tenantId)).filter((d) => d.score !== null && d.samples_last_hour > 0);
    const byGroup = new Map<string, GroupScore>();
    for (const d of scores) {
      const k = groupKey(d.device_group);
      const g = byGroup.get(k) ?? { group_key: k, devices: 0, avg_score: 0 };
      g.avg_score = (g.avg_score * g.devices + (d.score as number)) / (g.devices + 1);
      g.devices++;
      byGroup.set(k, g);
    }
    const open: Array<OpenAlert & { id: string }> = ((await m.query(OPEN_ALERTS_SQL, [tenantId])) ?? []) as any[];
    const want = desiredAlerts(latest, [...byGroup.values()], open);
    let opened = 0;
    let resolved = 0;
    const keep = new Set<string>();
    for (const a of want) {
      const [row] = returningRows(await m.query(UPSERT_ALERT_SQL, [tenantId, a.kind, a.group_key, a.subject, JSON.stringify(a.detail)]));
      if (row?.opened) {
        opened++;
        this.logger.warn(`tenant ${tenantId}: ${a.kind} opened for group '${a.group_key || 'default'}' ${a.subject} ${JSON.stringify(a.detail)}`);
      }
      keep.add(`${a.kind}\u0000${a.group_key}\u0000${a.subject}`);
    }
    const reported = new Set(latest.map((p) => `${p.group_key}\u0000${p.target_id}`));
    for (const o of open) {
      if (keep.has(`${o.kind}\u0000${o.group_key}\u0000${o.subject}`)) continue;
      const noData = o.kind === 'score_degraded' ? !byGroup.has(o.group_key) : !reported.has(`${o.group_key}\u0000${o.subject}`);
      if (returningRows(await m.query(RESOLVE_ALERT_SQL, [tenantId, o.id, noData ? 'no_data' : 'recovered'])).length) resolved++;
    }
    return { opened, resolved, open: want.length };
  }

  private async eachTenant(what: string, fn: (m: EntityManager, tenantId: string) => Promise<unknown>) {
    if (!this.dataSource) return;
    const tenants: Array<{ id: string }> = await this.dataSource.query('SELECT id FROM tenant');
    for (const t of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, t.id);
          await fn(m, t.id);
        });
      } catch (err) {
        this.logger.error(`${what} for tenant ${t.id} failed: ${err}`);
      }
    }
  }

  /** Twice a minute: probe and score alerts for every tenant. */
  @Cron('20,50 * * * * *')
  async evaluateAllTenants(): Promise<void> {
    await this.eachTenant('alert evaluation', (m, id) => this.evaluateAlerts(m, id));
  }

  async retention(m: EntityManager, tenantId: string) {
    for (const sql of RETENTION_SQL) await m.query(sql, [tenantId]);
  }

  /** Daily retention (EXPERIENCE.md section 6). */
  @Cron('0 17 3 * * *')
  async retentionAllTenants(): Promise<void> {
    await this.eachTenant('retention', (m, id) => this.retention(m, id));
  }
}
