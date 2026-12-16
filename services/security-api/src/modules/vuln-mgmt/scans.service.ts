import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { NetworkScanService, jobView } from '../network-scan/network-scan.service';
import { NETSCAN_SOURCE } from '../network-scan/wire/results';
import { JOB_KEY_RE, LIMITS, parseTarget } from '../network-scan/wire/scan-job';
import * as SQL from '../network-scan/wire/sql';
import { FindingsService } from './findings.service';
import { lockAuditChain, sq } from './sql-rows';

const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,256}$/;

/** A scan request as the API shows it: the network-scan job plus progress and completeness. */
export function requestView(j: any) {
  const v = jobView(j);
  return {
    request_key: v.id, ...v,
    stage: ({ pending_approval: 'waiting for a second person to start it', approved: 'started; waiting for its window and the scanner',
      dispatched: 'sent to the scanner', running: 'running on the scanner', completed: 'finished', partial: 'finished, incomplete',
      failed: 'failed', refused: 'refused by the scanner', expired: 'expired', cancelled: 'cancelled', rejected: 'rejected' } as Record<string, string>)[v.status] ?? v.status,
    completeness: FindingsService.networkCompleteness(j),
  };
}

/**
 * Scan requests (decision 15) are network-scan jobs: the same scope check,
 * signed dispatch, rate limits and two-person approval
 * (docs/agent/SCANNER.md). "start" is the second person's approval;
 * "poll" reports progress and expires lapsed windows; findings are ingested
 * when the scanner uploads its result.
 */
@Injectable()
export class ScansService {
  constructor(private readonly netscan: NetworkScanService, private readonly audit: AuditService) {}

  async list(m: EntityManager, tenantId: string, q: Record<string, unknown> = {}) {
    const status = text(q.status, 20);
    const profile = text(q.profile, 20);
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 500);
    const rows = await sq(m, 
      `SELECT j.*, s.name AS schedule_name FROM network_scan_job j
         LEFT JOIN network_scan_schedule s ON s.id = j.schedule_id AND s.tenant_id = j.tenant_id
        WHERE j.tenant_id = $1 AND ($2::text = '' OR j.status = $2) AND ($3::text = '' OR j.profile = $3)
        ORDER BY j.created_at DESC LIMIT ${limit}`, [tenantId, status, profile]);
    return { items: rows.map(requestView) };
  }

  async request(m: EntityManager, p: Principal, body: Record<string, unknown>, forceProfile?: 'web') {
    await lockAuditChain(m, p.tenantId);
    const b = { ...(body ?? {}) };
    if (forceProfile) {
      if (b.profile !== undefined && b.profile !== forceProfile) throw new BadRequestException(`web scans always use the ${forceProfile} profile`);
      b.profile = forceProfile;
      if (b.top_ports === undefined) b.top_ports = 1; // ignored by the web profile, required by the job format
    }
    const job = await this.netscan.createJob(m, p, b);
    const [row] = await sq(m, SQL.JOB_SQL, [p.tenantId, job.id]);
    return requestView(row);
  }

  async report(m: EntityManager, tenantId: string, key: string) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan request.');
    const r = await this.netscan.getJob(m, tenantId, key);
    const [row] = await sq(m, SQL.JOB_SQL, [tenantId, key]);
    const bySeverity: Record<string, number> = {};
    for (const f of r.findings as any[]) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    return { request: requestView(row), hosts: r.hosts, findings: r.findings, findings_by_severity: bySeverity };
  }

  /** The second person's approval releases the job to its scanner. */
  async start(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    await this.netscan.approveJob(m, p, key, body ?? {});
    const [row] = await sq(m, SQL.JOB_SQL, [p.tenantId, key]);
    return requestView(row);
  }

  async poll(m: EntityManager, tenantId: string, key: string) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan request.');
    const expired = await sq(m, SQL.EXPIRE_JOBS_SQL, [tenantId]);
    const [row] = await sq(m, SQL.JOB_SQL, [tenantId, key]);
    if (!row) throw new NotFoundException('No such scan request.');
    const [scanner] = await sq(m, SQL.SCANNER_SQL, [tenantId, row.scanner_device_id]);
    const [f] = await sq(m, 
      `SELECT count(*)::int AS findings, count(*) FILTER (WHERE status = 'open')::int AS open
         FROM vulnerability WHERE tenant_id = $1 AND source_system = $2 AND scan_report_id = $3`, [tenantId, NETSCAN_SOURCE, key]);
    const finished = ['completed', 'partial', 'failed', 'refused', 'expired', 'cancelled', 'rejected'].includes(row.status);
    return {
      request: requestView(row), finished, expired_now: expired.some((e: any) => e.job_key === key),
      scanner: scanner ? { device_id: scanner.device_id, state: scanner.state, current_job: scanner.current_job, last_seen_at: scanner.last_seen_at } : null,
      ingested: { findings: f?.findings ?? 0, open: f?.open ?? 0, summary: row.result_summary ?? null },
      poll_after_seconds: finished ? null : 10,
    };
  }

  async cancel(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    await this.netscan.cancelJob(m, p, key, { note: body?.reason ?? body?.note });
    const [row] = await sq(m, SQL.JOB_SQL, [p.tenantId, key]);
    return requestView(row);
  }

  /** A device's scan target: its configured scan_target, else its recorded IP address. */
  static async targets(m: EntityManager, tenantId: string, deviceIds: string[]) {
    const rows = await sq(m, 
      `SELECT a.device_id, coalesce(e.hostname, a.hostname) AS hostname, e.scan_target, host(e.ip_address) AS ip
         FROM device_agent a LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.device_id = ANY($2::text[])
       UNION
       SELECT e.device_id, e.hostname, e.scan_target, host(e.ip_address) FROM endpoint e
        WHERE e.tenant_id = $1 AND e.device_id = ANY($2::text[])
          AND NOT EXISTS (SELECT 1 FROM device_agent a WHERE a.tenant_id = e.tenant_id AND a.device_id = e.device_id)`, [tenantId, deviceIds]);
    const by = new Map<string, any>(rows.map((r: any) => [r.device_id, r]));
    return deviceIds.map((id) => {
      const r = by.get(id);
      if (!r) return { device_id: id, target: null, source: null, reason: 'unknown device' };
      if (r.scan_target) return { device_id: id, hostname: r.hostname, target: r.scan_target, source: 'scan_target' };
      if (r.ip) return { device_id: id, hostname: r.hostname, target: r.ip, source: 'ip_address' };
      return { device_id: id, hostname: r.hostname, target: null, source: null, reason: 'no scan target and no recorded IP address: set one (PATCH scan-target)' };
    });
  }

  /** One job for the devices' scan targets; devices without one are listed, never guessed. */
  async perEndpoint(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const ids = Array.isArray(body?.device_ids) ? [...new Set((body.device_ids as unknown[]).filter((d): d is string => typeof d === 'string' && DEVICE_RE.test(d)))] : [];
    if (ids.length === 0 || ids.length > LIMITS.maxTargets) throw new BadRequestException(`device_ids: give 1..${LIMITS.maxTargets} device ids`);
    const resolved = await ScansService.targets(m, p.tenantId, ids);
    const ok = resolved.filter((r) => r.target);
    if (ok.length === 0) {
      throw new BadRequestException({ title: 'No device has a scan target', status: 400, devices: resolved });
    }
    const reason = text(body?.reason, 500) || `per-endpoint scan of ${ok.length} device(s)`;
    const request = await this.request(m, p, { ...body, reason, targets: [...new Set(ok.map((r) => r.target as string))] });
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'vulnerability.per_endpoint_scan_requested', targetType: 'network_scan_job', targetId: request.request_key,
      payload: { devices: resolved },
    });
    return { request, devices: resolved, skipped: resolved.filter((r) => !r.target) };
  }

  async setScanTarget(m: EntityManager, p: Principal, deviceId: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const id = text(deviceId, 256);
    const raw = body?.scan_target;
    let target: string | null = null;
    if (raw !== null && raw !== '') {
      const t = parseTarget(text(raw, 253));
      if ('error' in t) throw new BadRequestException(`scan_target: ${t.error}`);
      if ('prefix' in t.target && t.target.prefix.bits !== (t.target.prefix.family === 4 ? 32 : 128)) {
        throw new BadRequestException('scan_target must be one address or a DNS name, not a range');
      }
      target = t.target.raw;
    }
    const [e] = await sq(m, `SELECT device_id, scan_target FROM endpoint WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, id]);
    if (!e) throw new NotFoundException('No such endpoint.');
    await sq(m, `UPDATE endpoint SET scan_target = $3 WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, id, target]);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'endpoint.scan_target_set', targetType: 'endpoint', targetId: id,
      payload: { from: e.scan_target, to: target },
    });
    return { device_id: id, scan_target: target, previous: e.scan_target };
  }
}
