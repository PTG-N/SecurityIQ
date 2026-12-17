import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { NetworkScanService, newJobKey } from '../network-scan/network-scan.service';
import { checkScope, parseJobSettings, parsePrefix, prefixContains } from '../network-scan/wire/scan-job';
import * as SQL from '../network-scan/wire/sql';
import { requestView } from './scans.service';
import { lockAuditChain, sq } from './sql-rows';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');

/** Fields whose change needs a new approval (they decide what is probed, how hard and when). */
export const SCAN_FIELDS = ['scanner_id', 'targets', 'profile', 'max_probes_per_second', 'max_probes_per_host_per_second', 'max_concurrency',
  'top_ports', 'allow_anonymous_ftp', 'interval_hours', 'window_minutes'] as const;

export function scheduleView(s: any) {
  return {
    id: s.id, name: s.name, scanner_id: s.scanner_device_id, targets: s.targets, profile: s.profile,
    rate: { max_probes_per_second: s.max_probes_per_second, max_probes_per_host_per_second: s.max_probes_per_host_per_second, max_concurrency: s.max_concurrency },
    top_ports: s.top_ports, allow_anonymous_ftp: s.allow_anonymous_ftp, interval_hours: s.interval_hours, window_minutes: s.window_minutes,
    status: s.status, reason: s.reason, requested_by: s.created_by, created_at: s.created_at, approved_by: s.approved_by, approved_at: s.approved_at,
    decided_note: s.decided_note, next_run_at: s.next_run_at, last_run_at: s.last_run_at, paused_at: s.paused_at ?? null,
    deleted_at: s.deleted_at ?? null, updated_at: s.updated_at,
  };
}

/**
 * Scan schedules (decision 15) over network-scan schedules. Creation and
 * approval are network-scan's (two people); here: edit (scan parameters
 * need a new approval), pause, resume, soft delete, run now, and which
 * schedules cover each endpoint.
 */
@Injectable()
export class SchedulesService {
  constructor(private readonly netscan: NetworkScanService, private readonly audit: AuditService) {}

  private async locked(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new NotFoundException('No such schedule.');
    const [s] = await sq(m, SQL.SCHEDULE_FOR_UPDATE_SQL, [tenantId, id]);
    if (!s || s.status === 'deleted') throw new NotFoundException('No such schedule.');
    return s;
  }

  async list(m: EntityManager, tenantId: string, q: Record<string, unknown> = {}) {
    const status = text(q.status, 20);
    const rows = await sq(m, 
      `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 AND (($2::text = '' AND status <> 'deleted') OR status = $2) ORDER BY created_at DESC`,
      [tenantId, status]);
    return { items: rows.map(scheduleView) };
  }

  async create(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const row = await this.netscan.createSchedule(m, p, body ?? {});
    return scheduleView(row);
  }

  async detail(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new NotFoundException('No such schedule.');
    const [s] = await sq(m, `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 AND id = $2`, [tenantId, id]);
    if (!s) throw new NotFoundException('No such schedule.');
    const runs = await sq(m, 
      `SELECT j.*, $3::text AS schedule_name FROM network_scan_job j WHERE j.tenant_id = $1 AND j.schedule_id = $2 ORDER BY j.created_at DESC LIMIT 100`,
      [tenantId, id, s.name]);
    return { schedule: scheduleView(s), runs: runs.map(requestView) };
  }

  async edit(m: EntityManager, p: Principal, id: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const s = await this.locked(m, p.tenantId, id);
    const b = body ?? {};
    const unknown = Object.keys(b).filter((k) => !['name', 'reason', ...SCAN_FIELDS].includes(k));
    if (unknown.length) throw new BadRequestException(`unknown field(s): ${unknown.join(', ')}`);
    const name = b.name === undefined ? s.name : text(b.name, 100);
    if (!name) throw new BadRequestException('name cannot be empty.');
    const reason = b.reason === undefined ? s.reason : (text(b.reason, 500) || null);
    const scanChange = SCAN_FIELDS.some((k) => b[k] !== undefined);
    if (!scanChange) {
      const [row] = await sq(m, `UPDATE network_scan_schedule SET name = $3, reason = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2 RETURNING *`,
        [p.tenantId, id, name, reason]);
      await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_edited', targetType: 'network_scan_schedule',
        targetId: id, payload: { name, reason, approvalKept: true } });
      return { ...scheduleView(row), needs_approval: false };
    }
    // Scan parameters: validated as a new schedule would be, then back to approval.
    const merged: Record<string, unknown> = {
      scanner_id: s.scanner_device_id, targets: s.targets, profile: s.profile, max_probes_per_second: s.max_probes_per_second,
      max_probes_per_host_per_second: s.max_probes_per_host_per_second, max_concurrency: s.max_concurrency, top_ports: s.top_ports,
      allow_anonymous_ftp: s.allow_anonymous_ftp, interval_hours: s.interval_hours, window_minutes: s.window_minutes,
    };
    for (const k of SCAN_FIELDS) if (b[k] !== undefined) merged[k] = b[k];
    const [scanner] = await sq(m, SQL.SCANNER_SQL, [p.tenantId, merged.scanner_id]);
    if (!scanner || scanner.status !== 'active') throw new BadRequestException(`${String(merged.scanner_id)} is not an active scanner of this tenant.`);
    const ranges = (await sq(m, SQL.ACTIVE_RANGES_SQL, [p.tenantId])).map((r: any) => r.cidr);
    const sc = checkScope(merged.targets, ranges, scanner.allow_ranges?.length ? scanner.allow_ranges : null);
    if (sc.errors.length) throw new BadRequestException({ title: 'Targets outside the approved scope', status: 400, errors: sc.errors });
    const settings = parseJobSettings(merged);
    if ('errors' in settings) throw new BadRequestException(settings.errors.join('; '));
    const st = settings.settings;
    const interval = Number(merged.interval_hours);
    if (!Number.isInteger(interval) || interval < 1 || interval > 2160) throw new BadRequestException('interval_hours must be 1..2160.');
    const [row] = await sq(m, 
      `UPDATE network_scan_schedule SET name = $3, reason = $4, scanner_device_id = $5, targets = $6, profile = $7, max_probes_per_second = $8,
              max_probes_per_host_per_second = $9, max_concurrency = $10, top_ports = $11, allow_anonymous_ftp = $12, interval_hours = $13,
              window_minutes = $14, status = 'pending_approval', created_by = $15, approved_by = NULL, approved_at = NULL, next_run_at = NULL,
              paused_at = NULL, decided_note = 'edited: waiting for approval of the new parameters', updated_at = now()
        WHERE tenant_id = $1 AND id = $2 RETURNING *`,
      [p.tenantId, id, name, reason, scanner.device_id, sc.targets, st.profile, st.rate.max_probes_per_second, st.rate.max_probes_per_host_per_second,
        st.rate.max_concurrency, st.topPorts, st.allowAnonymousFtp, interval, st.windowMinutes, p.userId]);
    // Jobs of the old parameters not yet sent are cancelled.
    const cancelled = await sq(m, 
      `UPDATE network_scan_job SET status = 'cancelled', decided_note = 'schedule edited', updated_at = now()
        WHERE tenant_id = $1 AND schedule_id = $2 AND status IN ('pending_approval', 'approved') RETURNING job_key`, [p.tenantId, id]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_edited', targetType: 'network_scan_schedule',
      targetId: id, payload: { before: scheduleView(s), after: scheduleView(row), approvalReset: true, jobsCancelled: cancelled.map((c: any) => c.job_key) } });
    return { ...scheduleView(row), needs_approval: true };
  }

  async remove(m: EntityManager, p: Principal, id: string, reason?: string) {
    await lockAuditChain(m, p.tenantId);
    const s = await this.locked(m, p.tenantId, id);
    const [row] = await sq(m, 
      `UPDATE network_scan_schedule SET status = 'deleted', deleted_at = now(), deleted_by = $3, next_run_at = NULL, updated_at = now(),
              decided_note = $4 WHERE tenant_id = $1 AND id = $2 RETURNING *`, [p.tenantId, id, p.userId, text(reason, 500) || 'deleted']);
    const cancelled = await sq(m, 
      `UPDATE network_scan_job SET status = 'cancelled', decided_note = 'schedule deleted', updated_at = now()
        WHERE tenant_id = $1 AND schedule_id = $2 AND status IN ('pending_approval', 'approved') RETURNING job_key`, [p.tenantId, id]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_deleted', targetType: 'network_scan_schedule',
      targetId: id, payload: { name: s.name, previousStatus: s.status, jobsCancelled: cancelled.map((c: any) => c.job_key) } });
    return { ...scheduleView(row), jobs_cancelled: cancelled.length };
  }

  async pause(m: EntityManager, p: Principal, id: string) {
    await lockAuditChain(m, p.tenantId);
    const s = await this.locked(m, p.tenantId, id);
    if (s.status !== 'active') throw new ConflictException(`Schedule ${id} is ${s.status}; only an active schedule can be paused.`);
    const [row] = await sq(m, 
      `UPDATE network_scan_schedule SET status = 'paused', paused_at = now(), next_run_at = NULL, updated_at = now() WHERE tenant_id = $1 AND id = $2 RETURNING *`,
      [p.tenantId, id]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_paused', targetType: 'network_scan_schedule', targetId: id, payload: {} });
    return scheduleView(row);
  }

  async resume(m: EntityManager, p: Principal, id: string) {
    await lockAuditChain(m, p.tenantId);
    const s = await this.locked(m, p.tenantId, id);
    if (s.status !== 'paused') throw new ConflictException(`Schedule ${id} is ${s.status}; only a paused schedule can be resumed.`);
    if (!s.approved_by) throw new ConflictException('This schedule has no approval; it cannot run.');
    // Next run: the regular interval from the last run, or now if that has passed.
    const [row] = await sq(m, 
      `UPDATE network_scan_schedule SET status = 'active', paused_at = NULL, updated_at = now(),
              next_run_at = GREATEST(now(), coalesce(last_run_at + make_interval(hours => interval_hours), now()))
        WHERE tenant_id = $1 AND id = $2 RETURNING *`, [p.tenantId, id]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_resumed', targetType: 'network_scan_schedule', targetId: id, payload: {} });
    return scheduleView(row);
  }

  /** One job now, carrying the schedule's own approval (the parameters are the approved ones). */
  async runNow(m: EntityManager, p: Principal, id: string) {
    await lockAuditChain(m, p.tenantId);
    const s = await this.locked(m, p.tenantId, id);
    if (s.status !== 'active') throw new ConflictException(`Schedule ${id} is ${s.status}; only an active (approved) schedule can run now.`);
    const [running] = await sq(m, 
      `SELECT job_key FROM network_scan_job WHERE tenant_id = $1 AND schedule_id = $2 AND status IN ('approved', 'dispatched', 'running') LIMIT 1`, [p.tenantId, id]);
    if (running) throw new ConflictException(`A job of this schedule (${running.job_key}) has not finished yet.`);
    const [scanner] = await sq(m, SQL.SCANNER_SQL, [p.tenantId, s.scanner_device_id]);
    const ranges = (await sq(m, SQL.ACTIVE_RANGES_SQL, [p.tenantId])).map((r: any) => r.cidr);
    const sc = checkScope(s.targets, ranges, scanner?.allow_ranges?.length ? scanner.allow_ranges : null);
    if (!scanner || scanner.status !== 'active' || sc.errors.length) {
      throw new ConflictException(!scanner || scanner.status !== 'active' ? 'The schedule\'s scanner is not active.' : sc.errors.join('; '));
    }
    const key = newJobKey();
    const now = new Date();
    const [job] = await sq(m, SQL.INSERT_JOB_SQL, [
      p.tenantId, key, s.scanner_device_id, s.id, s.profile, sc.targets, sc.approvedRanges, s.max_probes_per_second,
      s.max_probes_per_host_per_second, s.max_concurrency, s.top_ports, s.allow_anonymous_ftp,
      now, new Date(now.getTime() + s.window_minutes * 60_000), 'approved', `schedule ${s.name} (run now by ${p.userId})`.slice(0, 500),
      `schedule:${s.created_by}`.slice(0, 200), `schedule:${s.id}`, s.approved_by, s.approved_at,
    ]);
    await sq(m, `UPDATE network_scan_schedule SET last_run_at = now(), updated_at = now() WHERE tenant_id = $1 AND id = $2`, [p.tenantId, id]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'network_scan.job_scheduled', targetType: 'network_scan_job', targetId: key,
      payload: { scheduleId: s.id, approvedBy: s.approved_by, targets: sc.targets, profile: s.profile, runNow: true } });
    return requestView({ ...job, schedule_name: s.name });
  }

  /** Per endpoint: its scan target and the active schedules whose targets cover it. */
  async perEndpoint(m: EntityManager, tenantId: string, q: Record<string, unknown> = {}) {
    const device = text(q.device_id, 256);
    const endpoints = await sq(m, 
      `SELECT e.device_id, e.hostname, e.scan_target, host(e.ip_address) AS ip FROM endpoint e
        WHERE e.tenant_id = $1 AND ($2::text = '' OR e.device_id = $2) ORDER BY e.hostname LIMIT 2000`, [tenantId, device]);
    const schedules = await sq(m, `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 AND status IN ('active', 'paused', 'pending_approval')`, [tenantId]);
    const lastRun = new Map<string, any>();
    for (const r of await sq(m, 
      `SELECT DISTINCT ON (address) address, observed_at, j.job_key FROM network_scan_host h JOIN network_scan_job j ON j.id = h.job_id AND j.tenant_id = h.tenant_id
        WHERE h.tenant_id = $1 ORDER BY address, observed_at DESC`, [tenantId])) lastRun.set(r.address, r);
    const items = endpoints.map((e: any) => {
      const target: string | null = e.scan_target ?? e.ip ?? null;
      const addr = target ? parsePrefix(target) : null;
      const covering = schedules.filter((s: any) => (s.targets as string[]).some((t) => {
        if (!target) return false;
        if (t === target) return true;
        const tp = parsePrefix(t);
        return !!addr && 'prefix' in addr && 'prefix' in tp && prefixContains(tp.prefix, addr.prefix);
      }));
      const active = covering.filter((s: any) => s.status === 'active');
      const next = active.map((s: any) => s.next_run_at).filter(Boolean).sort()[0] ?? null;
      const seen = target ? lastRun.get(target) : undefined;
      return {
        device_id: e.device_id, hostname: e.hostname, scan_target: e.scan_target, address: e.ip, target, target_source: e.scan_target ? 'scan_target' : e.ip ? 'ip_address' : null,
        schedules: covering.map((s: any) => ({ id: s.id, name: s.name, status: s.status, profile: s.profile, interval_hours: s.interval_hours, next_run_at: s.next_run_at, last_run_at: s.last_run_at })),
        covered: active.length > 0, next_run_at: next, last_scanned_at: seen?.observed_at ?? null, last_job: seen?.job_key ?? null,
        note: target ? undefined : 'No scan target: set one with PATCH /api/v1/endpoint-management/endpoints/:deviceId/scan-target.',
      };
    });
    return { items, covered: items.filter((i: any) => i.covered).length, total: items.length };
  }
}
