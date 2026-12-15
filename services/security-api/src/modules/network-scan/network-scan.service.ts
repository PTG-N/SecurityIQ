import {
  BadRequestException, ConflictException, Injectable, Logger, NotFoundException, Optional,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { randomBytes } from 'node:crypto';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { SelfApprovalError } from '../../common/auth/separation-of-duties';
import { AgentEnrolmentService } from '../agent-control/agent-enrolment.service';
import { checkScope, formatPrefix, JOB_KEY_RE, parseJobSettings, parsePrefix } from './wire/scan-job';
import { NETSCAN_SOURCE } from './wire/results';
import * as SQL from './wire/sql';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_RE = /^DEV-[0-9A-F]{16}$/;
/** A scanner that has not been seen for this long is shown offline. */
export const SCANNER_OFFLINE_SECONDS = 180;
export const SCANNER_DEVICE_GROUP = 'network-scanners';

function rows<T = any>(r: any): T[] {
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && typeof r[1] === 'number') return r[0];
  return Array.isArray(r) ? r : [];
}

function text(v: unknown, max: number): string {
  return typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '';
}

export function newJobKey(): string {
  return `nsj-${randomBytes(12).toString('hex')}`;
}

/** Wire-safe view of a job row. */
export function jobView(j: any) {
  return {
    id: j.job_key, scanner_id: j.scanner_device_id, schedule_id: j.schedule_id ?? null, schedule_name: j.schedule_name ?? null,
    profile: j.profile, targets: j.targets, approved_ranges: j.approved_ranges,
    rate: { max_probes_per_second: j.max_probes_per_second, max_probes_per_host_per_second: j.max_probes_per_host_per_second, max_concurrency: j.max_concurrency },
    top_ports: j.top_ports, allow_anonymous_ftp: j.allow_anonymous_ftp,
    not_before: j.not_before, not_after: j.not_after, issued_at: j.issued_at ?? null, expires_at: j.expires_at ?? null,
    status: j.status, reason: j.reason ?? null, requested_by: j.requested_by, approved_by: j.approved_by ?? null,
    approved_at: j.approved_at ?? null, approval_ref: j.approval_ref ?? null, decided_note: j.decided_note ?? null,
    dispatched_at: j.dispatched_at ?? null, acknowledged_at: j.acknowledged_at ?? null, finished_at: j.finished_at ?? null,
    refusal_reason: j.refusal_reason ?? null, hosts_up: j.hosts_up, findings_count: j.findings_count,
    probe_count: j.probe_count, probe_log_sha256: j.probe_log_sha256 ?? null, result_summary: j.result_summary ?? null,
    created_at: j.created_at,
  };
}

/**
 * Operator side of the network scanner (docs/agent/SCANNER.md): approved
 * ranges, scanner enrolment tokens, scanners, jobs with their approval,
 * schedules, and the host and findings views. Every change is audited.
 *
 * Approval model:
 *  - ranges: `config:write` (platform configuration), audited;
 *  - a job or a schedule: requested with `scan:execute`, approved by a
 *    DIFFERENT person with `response:approve` (also enforced by a table
 *    CHECK); jobs created by an approved schedule carry it as approval;
 *  - nothing reaches a scanner without an approval reference.
 */
@Injectable()
export class NetworkScanService {
  private readonly logger = new Logger('network-scan');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly audit: AuditService,
    @Optional() private readonly enrolment?: AgentEnrolmentService,
  ) {}

  // ── Approved ranges ──────────────────────────────────────────────────

  async listRanges(m: EntityManager, tenantId: string) {
    return { items: rows(await m.query(SQL.LIST_RANGES_SQL, [tenantId])) };
  }

  async addRange(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    const parsed = parsePrefix(text(body?.cidr, 64));
    if ('error' in parsed) throw new BadRequestException(`cidr: ${parsed.error}`);
    const label = text(body?.label, 200);
    if (!label) throw new BadRequestException('label is required: say what the range is (site, VLAN, owner).');
    const cidr = formatPrefix(parsed.prefix, false);
    const [row] = rows(await m.query(SQL.INSERT_RANGE_SQL, [p.tenantId, cidr, label, p.userId]));
    if (!row) throw new ConflictException(`${cidr} is already an approved range.`);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.range_approved', targetType: 'network_scan_range', targetId: row.id,
      payload: { cidr, label },
    });
    return row;
  }

  async retireRange(m: EntityManager, p: Principal, id: string, body: Record<string, unknown>) {
    if (!UUID_RE.test(id)) throw new NotFoundException('No such active range.');
    const reason = text(body?.reason, 500) || 'retired';
    const [row] = rows(await m.query(SQL.RETIRE_RANGE_SQL, [p.tenantId, id, p.userId, reason]));
    if (!row) throw new NotFoundException('No such active range.');
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.range_retired', targetType: 'network_scan_range', targetId: id,
      payload: { cidr: row.cidr, reason },
    });
    return { id, cidr: row.cidr, status: 'retired' };
  }

  // ── Scanners ─────────────────────────────────────────────────────────

  /**
   * A single-use enrolment token for one scanner node (7 days). The device
   * that enrols with it may register as a scanner; nothing else can.
   */
  async createScannerToken(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    if (!this.enrolment) throw new BadRequestException('Agent enrolment is not available on this server.');
    const name = text(body?.name, 100);
    if (!name) throw new BadRequestException('name is required (for example the site the scanner sits in).');
    const token = await this.enrolment.createToken(m, p.tenantId, p.userId, {
      kind: 'single_use', label: `network scanner: ${name}`.slice(0, 200), device_group: SCANNER_DEVICE_GROUP, expires_in_days: 7,
    });
    await m.query(SQL.INSERT_SCANNER_TOKEN_SQL, [p.tenantId, token.id, name, p.userId]);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.scanner_token_created', targetType: 'agent_enrolment_token', targetId: token.id,
      payload: { name, expiresAt: token.expires_at },
    });
    return { token: token.token, token_id: token.id, name, expires_at: token.expires_at };
  }

  async listScanners(m: EntityManager, tenantId: string) {
    const now = Date.now();
    return {
      items: rows(await m.query(SQL.LIST_SCANNERS_SQL, [tenantId])).map((s) => ({
        ...s,
        online: s.status === 'active' && !!s.last_seen_at && now - new Date(s.last_seen_at).getTime() < SCANNER_OFFLINE_SECONDS * 1000,
      })),
    };
  }

  async revokeScanner(m: EntityManager, p: Principal, deviceId: string, body: Record<string, unknown>) {
    if (!DEVICE_RE.test(deviceId)) throw new NotFoundException('No such active scanner.');
    const reason = text(body?.reason, 500) || 'revoked';
    const [row] = rows(await m.query(SQL.REVOKE_SCANNER_SQL, [p.tenantId, deviceId, p.userId]));
    if (!row) throw new NotFoundException('No such active scanner.');
    const cancelled = rows(await m.query(SQL.CANCEL_SCANNER_JOBS_SQL, [p.tenantId, deviceId, ' [scanner revoked]']));
    // The device identity and its certificates go too (SR-09).
    let certificates = 0;
    if (this.enrolment) {
      try {
        certificates = (await this.enrolment.revokeDevice(m, p.tenantId, p.userId, deviceId, `network scanner revoked: ${reason}`)).certificates;
      } catch (err) {
        if (!(err instanceof NotFoundException)) throw err;
      }
    }
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.scanner_revoked', targetType: 'network_scanner', targetId: deviceId,
      payload: { reason, jobsCancelled: cancelled.map((c) => c.job_key), certificatesRevoked: certificates },
    });
    return { device_id: deviceId, status: 'revoked', jobs_cancelled: cancelled.length };
  }

  private async activeScanner(m: EntityManager, tenantId: string, deviceId: unknown) {
    if (typeof deviceId !== 'string' || !DEVICE_RE.test(deviceId)) throw new BadRequestException('scanner_id must be a scanner device id (DEV-…).');
    const [s] = rows(await m.query(SQL.SCANNER_SQL, [tenantId, deviceId]));
    if (!s || s.status !== 'active') throw new BadRequestException(`${deviceId} is not an active scanner of this tenant.`);
    return s;
  }

  private async scope(m: EntityManager, tenantId: string, targets: unknown, scanner: any) {
    const ranges = rows<{ cidr: string }>(await m.query(SQL.ACTIVE_RANGES_SQL, [tenantId])).map((r) => r.cidr);
    const allow = Array.isArray(scanner?.allow_ranges) && scanner.allow_ranges.length ? scanner.allow_ranges : null;
    const sc = checkScope(targets, ranges, allow);
    if (sc.errors.length) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/scan-scope', title: 'Targets outside the approved scope', status: 400,
        detail: sc.errors.join('; '), errors: sc.errors,
      });
    }
    return sc;
  }

  // ── Jobs ─────────────────────────────────────────────────────────────

  /**
   * Request an ad-hoc scan (scan:execute). It waits for an approval by
   * someone else; nothing is sent to the scanner before.
   */
  async createJob(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    const b = body ?? {};
    const scanner = await this.activeScanner(m, p.tenantId, b.scanner_id);
    const sc = await this.scope(m, p.tenantId, b.targets, scanner);
    const settings = parseJobSettings(b);
    if ('errors' in settings) throw new BadRequestException(settings.errors.join('; '));
    const s = settings.settings;
    const reason = text(b.reason, 500);
    if (!reason) throw new BadRequestException('reason is required: why this scan, outside the schedules?');
    let start = new Date();
    if (b.starts_at !== undefined) {
      start = new Date(String(b.starts_at));
      if (Number.isNaN(start.getTime()) || start.getTime() < Date.now() - 60_000 || start.getTime() > Date.now() + 30 * 86_400_000) {
        throw new BadRequestException('starts_at must be an RFC 3339 time from now to 30 days ahead.');
      }
    }
    const notAfter = new Date(start.getTime() + s.windowMinutes * 60_000);
    const key = newJobKey();
    const [job] = rows(await m.query(SQL.INSERT_JOB_SQL, [
      p.tenantId, key, scanner.device_id, null, s.profile, sc.targets, sc.approvedRanges,
      s.rate.max_probes_per_second, s.rate.max_probes_per_host_per_second, s.rate.max_concurrency, s.topPorts, s.allowAnonymousFtp,
      start, notAfter, 'pending_approval', reason, p.userId, null, null, null,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.job_requested', targetType: 'network_scan_job', targetId: key,
      payload: { scanner: scanner.device_id, profile: s.profile, targets: sc.targets, hosts: sc.hosts, rate: s.rate, windowMinutes: s.windowMinutes, reason },
    });
    return jobView(job);
  }

  private async lockedJob(m: EntityManager, tenantId: string, key: string) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan job.');
    const [job] = rows(await m.query(SQL.JOB_FOR_UPDATE_SQL, [tenantId, key]));
    if (!job) throw new NotFoundException('No such scan job.');
    return job;
  }

  /** Approve (response:approve) by someone other than the requester. */
  async approveJob(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    const job = await this.lockedJob(m, p.tenantId, key);
    if (job.requested_by === p.userId) throw new SelfApprovalError('scan job', key);
    if (job.status !== 'pending_approval') throw new ConflictException(`Scan job ${key} is ${job.status}, not waiting for approval.`);
    if (new Date(job.not_after).getTime() <= Date.now()) throw new ConflictException(`The window of scan job ${key} has already closed.`);
    // The scope is checked again: a range may have been retired since.
    const scanner = await this.activeScanner(m, p.tenantId, job.scanner_device_id);
    const sc = await this.scope(m, p.tenantId, job.targets, scanner);
    const ref = `approval:${job.id}`;
    const note = text(body?.note, 500) || null;
    const [row] = rows(await m.query(SQL.DECIDE_JOB_SQL, [p.tenantId, key, 'approved', p.userId, ref, note, sc.approvedRanges]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.job_approved', targetType: 'network_scan_job', targetId: key,
      payload: { requestedBy: job.requested_by, approvalRef: ref, targets: job.targets, profile: job.profile, note },
    });
    return jobView(row);
  }

  async rejectJob(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    const job = await this.lockedJob(m, p.tenantId, key);
    if (job.status !== 'pending_approval') throw new ConflictException(`Scan job ${key} is ${job.status}, not waiting for approval.`);
    const note = text(body?.note, 500) || 'rejected';
    // approved_by is set only when the decider is not the requester (CHECK).
    const [row] = rows(await m.query(SQL.DECIDE_JOB_SQL, [p.tenantId, key, 'rejected', job.requested_by === p.userId ? null : p.userId, null, note, job.approved_ranges]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.job_rejected', targetType: 'network_scan_job', targetId: key, payload: { note },
    });
    return jobView(row);
  }

  async cancelJob(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan job.');
    const note = text(body?.note, 500) || 'cancelled';
    const [row] = rows(await m.query(SQL.CANCEL_JOB_SQL, [p.tenantId, key, note]));
    if (!row) throw new ConflictException(`Scan job ${key} cannot be cancelled: only jobs not yet sent to the scanner can.`);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.job_cancelled', targetType: 'network_scan_job', targetId: key, payload: { note },
    });
    return jobView(row);
  }

  async listJobs(m: EntityManager, tenantId: string, status?: string, limit = 100) {
    const st = status && /^[a-z_]{3,20}$/.test(status) ? status : null;
    return { items: rows(await m.query(SQL.LIST_JOBS_SQL, [tenantId, st, Math.min(Math.max(limit, 1), 500)])).map(jobView) };
  }

  async getJob(m: EntityManager, tenantId: string, key: string) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan job.');
    const [job] = rows(await m.query(SQL.JOB_SQL, [tenantId, key]));
    if (!job) throw new NotFoundException('No such scan job.');
    return {
      job: jobView(job),
      hosts: rows(await m.query(SQL.JOB_HOSTS_SQL, [tenantId, job.id])),
      findings: rows(await m.query(SQL.JOB_FINDINGS_SQL, [tenantId, NETSCAN_SOURCE, key])),
    };
  }

  // ── Schedules ────────────────────────────────────────────────────────

  async createSchedule(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    const b = body ?? {};
    const name = text(b.name, 100);
    if (!name) throw new BadRequestException('name is required.');
    const scanner = await this.activeScanner(m, p.tenantId, b.scanner_id);
    const sc = await this.scope(m, p.tenantId, b.targets, scanner);
    const settings = parseJobSettings(b);
    if ('errors' in settings) throw new BadRequestException(settings.errors.join('; '));
    const s = settings.settings;
    const interval = Number(b.interval_hours ?? 168);
    if (!Number.isInteger(interval) || interval < 1 || interval > 2160) throw new BadRequestException('interval_hours must be 1..2160.');
    const [row] = rows(await m.query(SQL.INSERT_SCHEDULE_SQL, [
      p.tenantId, name, scanner.device_id, sc.targets, s.profile, s.rate.max_probes_per_second, s.rate.max_probes_per_host_per_second,
      s.rate.max_concurrency, s.topPorts, s.allowAnonymousFtp, interval, s.windowMinutes, text(b.reason, 500) || null, p.userId,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_requested', targetType: 'network_scan_schedule', targetId: row.id,
      payload: { name, scanner: scanner.device_id, targets: sc.targets, profile: s.profile, intervalHours: interval, windowMinutes: s.windowMinutes },
    });
    return row;
  }

  async decideSchedule(m: EntityManager, p: Principal, id: string, approve: boolean, body: Record<string, unknown>) {
    if (!UUID_RE.test(id)) throw new NotFoundException('No such schedule.');
    const [s] = rows(await m.query(SQL.SCHEDULE_FOR_UPDATE_SQL, [p.tenantId, id]));
    if (!s) throw new NotFoundException('No such schedule.');
    if (approve && s.created_by === p.userId) throw new SelfApprovalError('scan schedule', id);
    if (s.status !== 'pending_approval') throw new ConflictException(`Schedule ${id} is ${s.status}, not waiting for approval.`);
    if (approve) await this.scope(m, p.tenantId, s.targets, await this.activeScanner(m, p.tenantId, s.scanner_device_id));
    const note = text(body?.note, 500) || null;
    const [row] = rows(await m.query(SQL.DECIDE_SCHEDULE_SQL, [
      p.tenantId, id, approve ? 'active' : 'rejected', approve || s.created_by !== p.userId ? p.userId : null, note,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: approve ? 'network_scan.schedule_approved' : 'network_scan.schedule_rejected',
      targetType: 'network_scan_schedule', targetId: id, payload: { requestedBy: s.created_by, note },
    });
    return row;
  }

  async disableSchedule(m: EntityManager, p: Principal, id: string, body: Record<string, unknown>) {
    if (!UUID_RE.test(id)) throw new NotFoundException('No such schedule.');
    const note = text(body?.note, 500) || 'disabled';
    const [row] = rows(await m.query(SQL.DISABLE_SCHEDULE_SQL, [p.tenantId, id, note]));
    if (!row) throw new NotFoundException('No such pending or active schedule.');
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'network_scan.schedule_disabled', targetType: 'network_scan_schedule', targetId: id, payload: { note },
    });
    return row;
  }

  async listSchedules(m: EntityManager, tenantId: string) {
    return { items: rows(await m.query(SQL.LIST_SCHEDULES_SQL, [tenantId])) };
  }

  // ── Views ────────────────────────────────────────────────────────────

  async hosts(m: EntityManager, tenantId: string, limit = 500) {
    return { items: rows(await m.query(SQL.HOSTS_VIEW_SQL, [tenantId, NETSCAN_SOURCE, Math.min(Math.max(limit, 1), 2000)])) };
  }

  async hostFindings(m: EntityManager, tenantId: string, address: string) {
    const p = parsePrefix(address);
    if (!('prefix' in p) || p.prefix.bits !== (p.prefix.family === 4 ? 32 : 128)) throw new BadRequestException('address must be one IP address.');
    return { address: formatPrefix(p.prefix), items: rows(await m.query(SQL.HOST_FINDINGS_SQL, [tenantId, NETSCAN_SOURCE, formatPrefix(p.prefix)])) };
  }

  // ── Schedules and expiry (background) ────────────────────────────────

  /**
   * Every minute: jobs for due schedules (approved by the schedule's own
   * approval), and expiry of jobs whose window closed. Each tenant in its
   * own transaction with its tenant bound (forced RLS).
   */
  @Cron('30 * * * * *')
  async tick(): Promise<void> {
    if (process.env.NETWORK_SCAN_SCHEDULER === 'false') return;
    let tenants: Array<{ id: string }> = [];
    try {
      tenants = await this.dataSource.query('SELECT id FROM tenant');
    } catch (err) {
      this.logger.warn(`scheduler: ${(err as Error).message}`);
      return;
    }
    for (const t of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', t.id]);
          await this.runTenant(m, t.id);
        });
      } catch (err) {
        this.logger.error(`scheduler for tenant ${t.id}: ${(err as Error).message}`);
      }
    }
  }

  async runTenant(m: EntityManager, tenantId: string): Promise<{ expired: string[]; created: string[] }> {
    const expired = rows(await m.query(SQL.EXPIRE_JOBS_SQL, [tenantId])).map((r) => r.job_key as string);
    for (const key of expired) {
      await this.audit.append(m, { tenantId, actor: 'system:network-scan', action: 'network_scan.job_expired', targetType: 'network_scan_job', targetId: key, payload: {} });
    }
    const created: string[] = [];
    for (const s of rows(await m.query(SQL.DUE_SCHEDULES_SQL, [tenantId]))) {
      const [scanner] = rows(await m.query(SQL.SCANNER_SQL, [tenantId, s.scanner_device_id]));
      const ranges = rows<{ cidr: string }>(await m.query(SQL.ACTIVE_RANGES_SQL, [tenantId])).map((r) => r.cidr);
      const sc = checkScope(s.targets, ranges, scanner?.allow_ranges?.length ? scanner.allow_ranges : null);
      if (!scanner || scanner.status !== 'active' || sc.errors.length) {
        const why = !scanner || scanner.status !== 'active' ? 'scanner is not active' : sc.errors.join('; ');
        await m.query(SQL.DISABLE_SCHEDULE_SQL, [tenantId, s.id, `disabled automatically: ${why}`.slice(0, 500)]);
        await this.audit.append(m, {
          tenantId, actor: 'system:network-scan', action: 'network_scan.schedule_disabled', targetType: 'network_scan_schedule', targetId: s.id,
          payload: { reason: why },
        });
        continue;
      }
      const key = newJobKey();
      const now = new Date();
      await m.query(SQL.INSERT_JOB_SQL, [
        tenantId, key, s.scanner_device_id, s.id, s.profile, sc.targets, sc.approvedRanges, s.max_probes_per_second,
        s.max_probes_per_host_per_second, s.max_concurrency, s.top_ports, s.allow_anonymous_ftp,
        now, new Date(now.getTime() + s.window_minutes * 60_000), 'approved', `schedule ${s.name}`, `schedule:${s.created_by}`.slice(0, 200),
        `schedule:${s.id}`, s.approved_by, s.approved_at,
      ]);
      await m.query(SQL.ADVANCE_SCHEDULE_SQL, [tenantId, s.id]);
      await this.audit.append(m, {
        tenantId, actor: 'system:network-scan', action: 'network_scan.job_scheduled', targetType: 'network_scan_job', targetId: key,
        payload: { scheduleId: s.id, approvedBy: s.approved_by, targets: sc.targets, profile: s.profile },
      });
      created.push(key);
    }
    return { expired, created };
  }
}
