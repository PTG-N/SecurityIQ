import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException, OnModuleDestroy } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { NetworkScanService } from '../network-scan/network-scan.service';
import { JOB_KEY_RE } from '../network-scan/wire/scan-job';
import { bindTenant } from '../vuln-intel/matching/matcher';
import { ContainersService } from './containers/containers.service';
import { SCAN_KEY_RE } from './containers/inventory';
import { DEFAULT_SLA_HOURS, SlaHours, slaFor } from './sla';
import { lockAuditChain, sq } from './sql-rows';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const DISPOSITIONS = ['accepted_risk', 'false_positive', 'fixed', 'open'] as const;
export type Disposition = (typeof DISPOSITIONS)[number];
const MAX_EXPIRY_DAYS = 730;

export type Store = 'agent_cve' | 'scanner';
export interface Resolved { store: Store; ref: string; row: any }

const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');
const num = (v: unknown) => (v === null || v === undefined ? null : Number(v));

/** The new store state for a disposition, or the reason it cannot be set. */
export function transition(store: Store, current: string, d: Disposition): { state: string } | { error: string } {
  if (store === 'scanner') {
    if (current === 'resolved') return { error: 'this finding was validated closed by a rescan; a new observation reopens it' };
    const to = { accepted_risk: 'accepted', false_positive: 'false_positive', fixed: 'pending_validation', open: 'open' }[d];
    if (to === current && d !== 'fixed') return { error: `the finding is already ${current}` };
    return { state: to };
  }
  if (current === 'fixed') return { error: 'this finding was fixed by a newer inventory; a new match reopens it' };
  if (d === 'fixed') {
    if (current !== 'open') return { error: 'only an open finding can be claimed fixed' };
    return { state: 'open' }; // stays open until a newer inventory proves it
  }
  if (d === 'open') return current === 'accepted' ? { state: 'open' } : { error: `the finding is already ${current}` };
  return current === 'open' || current === 'accepted' ? { state: 'accepted' } : { error: `the finding is ${current}` };
}

/** Normalised status shown for either store. */
export function displayStatus(store: Store, row: any, disposition: any | null): string {
  if (store === 'scanner') return row.status;
  if (row.state === 'accepted') return disposition?.disposition === 'false_positive' ? 'false_positive' : 'accepted';
  if (row.state === 'open' && disposition?.disposition === 'fixed') return 'pending_validation';
  return row.state === 'fixed' ? 'resolved' : row.state;
}

/**
 * Findings across both stores (decision 15): agent CVE matches
 * (`vuln_finding`) and scanner and container findings (`vulnerability`).
 * Detail, dispositions with history and expiry, observations, and scan-run
 * completeness.
 */
@Injectable()
export class FindingsService implements OnModuleDestroy {
  private readonly logger = new Logger('vuln-mgmt/findings');
  private stopped = false;
  private sweeping = false;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly audit: AuditService,
    private readonly netscan: NetworkScanService,
    private readonly containers: ContainersService,
  ) {}

  onModuleDestroy() { this.stopped = true; }

  async resolve(m: EntityManager, tenantId: string, key: string): Promise<Resolved> {
    const k = text(key, 500);
    if (!k) throw new NotFoundException('No such finding.');
    if (UUID_RE.test(k)) {
      const [f] = await sq(m, `SELECT * FROM vuln_finding WHERE tenant_id = $1 AND id = $2::uuid`, [tenantId, k]);
      if (f) return { store: 'agent_cve', ref: f.id, row: f };
      const [v] = await sq(m, `SELECT * FROM vulnerability WHERE tenant_id = $1 AND id = $2::uuid`, [tenantId, k]);
      if (v) return { store: 'scanner', ref: v.finding_key, row: v };
    }
    const [v] = await sq(m, `SELECT * FROM vulnerability WHERE tenant_id = $1 AND finding_key = $2`, [tenantId, k]);
    if (v) return { store: 'scanner', ref: v.finding_key, row: v };
    throw new NotFoundException('No such finding.');
  }

  private async latestDisposition(m: EntityManager, tenantId: string, store: Store, ref: string) {
    const [d] = await sq(m, 
      `SELECT * FROM vuln_disposition WHERE tenant_id = $1 AND store = $2 AND finding_ref = $3 ORDER BY set_at DESC, id LIMIT 1`, [tenantId, store, ref]);
    return d ?? null;
  }

  async slaHours(m: EntityManager, tenantId: string): Promise<SlaHours & { configured: boolean }> {
    const [r] = await sq(m, `SELECT * FROM vuln_validation_sla WHERE tenant_id = $1`, [tenantId]);
    return r ? { critical: r.critical_hours, high: r.high_hours, medium: r.medium_hours, low: r.low_hours, configured: true }
      : { ...DEFAULT_SLA_HOURS, configured: false };
  }

  view(r: Resolved, disposition: any | null, sla: SlaHours, epss: number | null) {
    const f = r.row;
    const base = r.store === 'agent_cve' ? {
      title: `${f.vuln_id}: ${f.component} ${f.installed_version ?? ''}`.trim(), cve: f.cve_id, severity: f.severity, cvss: num(f.cvss_score),
      kev: f.kev, kev_due_date: f.kev_due_date, source_system: 'securityiq-agent-cve', component: f.component,
      installed_version: f.installed_version, fixed_version: f.fixed_version ?? f.fixed_kb, description: f.summary,
      solution: f.fixed_kb ? `Install ${f.fixed_kb}.` : f.fixed_version ? `Upgrade ${f.component} to ${f.fixed_version} or later.` : null,
      confidence: f.confidence, match_source: f.match_source, evidence: f.evidence, hostname: f.hostname,
      risk: f.risk_score == null ? null : { score: Number(f.risk_score), band: f.risk_band, reasons: f.risk_reasons ?? [] },
      validated_at: f.fixed_at, validation_evidence: f.fixed_evidence,
    } : {
      title: f.name, cve: f.cve, severity: f.severity, cvss: num(f.cvss), kev: f.kev_listed, kev_due_date: f.kev_due_date,
      source_system: f.source_system, component: f.affected_component, installed_version: null, fixed_version: null,
      description: f.description, solution: f.solution, finding_type: f.finding_type, host_address: f.host_address, port: f.port,
      service: f.service, cpe: f.cpe, detection_method: f.detection_method, scan_report_id: f.scan_report_id, hostname: null,
      risk: f.risk_score == null ? null : { score: Number(f.risk_score), band: f.risk_band, reasons: f.risk_reasons ?? [] },
      validated_at: f.validated_at, validation_report_id: f.validation_report_id,
    };
    const status = displayStatus(r.store, f, disposition);
    return {
      finding_key: r.store === 'agent_cve' ? f.id : f.finding_key, id: f.id, store: r.store, device_id: f.device_id, status,
      store_state: r.store === 'agent_cve' ? f.state : f.status, ...base, epss,
      first_seen_at: f.first_seen_at, last_seen_at: f.last_seen_at,
      disposition: disposition ? {
        disposition: disposition.disposition, reason: disposition.reason, expires_at: disposition.expires_at, set_by: disposition.set_by,
        set_at: disposition.set_at,
      } : null,
      validation: disposition?.disposition === 'fixed' ? slaFor(disposition, base.severity, sla, status === 'resolved' ? base.validated_at : null, status) : null,
    };
  }

  async detail(m: EntityManager, tenantId: string, key: string) {
    const r = await this.resolve(m, tenantId, key);
    const d = await this.latestDisposition(m, tenantId, r.store, r.ref);
    const sla = await this.slaHours(m, tenantId);
    const cve = r.store === 'agent_cve' ? r.row.cve_id : r.row.cve;
    const [e] = cve ? await sq(m, `SELECT epss, percentile, score_date FROM vuln_epss WHERE cve_id = $1`, [cve]) : [];
    const [dev] = await sq(m, 
      `SELECT a.device_id, coalesce(e.hostname, a.hostname) AS hostname, a.status AS agent_status FROM device_agent a
         LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id WHERE a.tenant_id = $1 AND a.device_id = $2`,
      [tenantId, r.row.device_id]);
    const v = this.view(r, d, sla, e ? Number(e.epss) : null);
    return { ...v, epss_detail: e ? { score: Number(e.epss), percentile: Number(e.percentile), date: e.score_date } : null, device: dev ?? null };
  }

  async setDisposition(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const d = text(body?.disposition, 32) as Disposition;
    if (!DISPOSITIONS.includes(d)) throw new BadRequestException(`disposition must be one of ${DISPOSITIONS.join(', ')}`);
    const reason = text(body?.reason, 2048);
    if (reason.length < 5) throw new BadRequestException('a reason (at least 5 characters) is required');
    let expires: Date | null = null;
    if (body?.expires_at !== undefined && body?.expires_at !== null && body?.expires_at !== '') {
      expires = new Date(String(body.expires_at));
      if (Number.isNaN(expires.getTime()) || expires.getTime() <= Date.now() || expires.getTime() > Date.now() + MAX_EXPIRY_DAYS * 86_400_000) {
        throw new BadRequestException(`expires_at must be a future time within ${MAX_EXPIRY_DAYS} days`);
      }
    }
    if (d === 'accepted_risk' && !expires) throw new BadRequestException('accepting a risk needs expires_at: an accepted risk is reviewed again when it expires');
    if ((d === 'fixed' || d === 'open') && expires) throw new BadRequestException(`expires_at does not apply to ${d}`);
    const r = await this.resolve(m, p.tenantId, key);
    const current = r.store === 'agent_cve' ? r.row.state : r.row.status;
    const t = transition(r.store, current, d);
    if ('error' in t) throw new ConflictException(t.error);
    if (r.store === 'scanner') {
      await sq(m, 
        `UPDATE vulnerability SET status = $3, updated_at = now(), remediated_at = CASE WHEN $3 = 'pending_validation' THEN now() ELSE remediated_at END
          WHERE tenant_id = $1 AND finding_key = $2`, [p.tenantId, r.ref, t.state]);
    } else if (t.state === 'accepted') {
      await sq(m, 
        `UPDATE vuln_finding SET state = 'accepted', accepted_at = now(), accepted_by = $3, accepted_reason = $4, accepted_until = $5, updated_at = now()
          WHERE tenant_id = $1 AND id = $2`, [p.tenantId, r.ref, p.userId, (d === 'false_positive' ? `false positive: ${reason}` : reason).slice(0, 2048), expires]);
    } else if (t.state !== current) {
      await sq(m, `UPDATE vuln_finding SET state = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`, [p.tenantId, r.ref, t.state]);
    }
    const [row] = await sq(m, 
      `INSERT INTO vuln_disposition (tenant_id, store, finding_ref, device_id, disposition, reason, expires_at, previous_state, new_state, severity, set_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *`,
      [p.tenantId, r.store, r.ref, r.row.device_id, d, reason, expires, current, t.state, r.row.severity, p.userId]);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'vulnerability.finding_disposition_set', targetType: r.store === 'agent_cve' ? 'vuln_finding' : 'vulnerability',
      targetId: r.ref, payload: { disposition: d, reason, expiresAt: expires, from: current, to: t.state, deviceId: r.row.device_id },
    });
    return { finding_key: key, store: r.store, disposition: row, ...(await this.detail(m, p.tenantId, key)) };
  }

  async dispositions(m: EntityManager, tenantId: string, key: string) {
    const r = await this.resolve(m, tenantId, key);
    const rows = await sq(m, 
      `SELECT id, disposition, reason, expires_at, previous_state, new_state, set_by, set_at FROM vuln_disposition
        WHERE tenant_id = $1 AND store = $2 AND finding_ref = $3 ORDER BY set_at DESC, id LIMIT 500`, [tenantId, r.store, r.ref]);
    return { finding_key: key, store: r.store, items: rows };
  }

  async observations(m: EntityManager, tenantId: string, key: string, q: Record<string, unknown> = {}) {
    const r = await this.resolve(m, tenantId, key);
    const limit = Math.min(Math.max(Number(q.limit) || 200, 1), 1000);
    const rows = await sq(m, 
      `SELECT event, state_before, state_after, source_ref, source_system, observed_at FROM vuln_observation
        WHERE tenant_id = $1 AND store = $2 AND finding_ref = $3 ORDER BY observed_at DESC, id DESC LIMIT ${limit}`, [tenantId, r.store, r.ref]);
    return {
      finding_key: key, store: r.store, first_seen_at: r.row.first_seen_at, last_seen_at: r.row.last_seen_at, items: rows,
      note: rows.length ? undefined : 'No observation was recorded since observation history started (migration 1736090000000); first and last seen are from the finding itself.',
    };
  }

  // ── Expiry of dispositions (background) ──────────────────────────────────

  @Interval(60_000)
  async sweep(): Promise<void> {
    if (this.sweeping || this.stopped || process.env.VULN_DISPOSITION_SWEEP === 'false') return;
    this.sweeping = true;
    try {
      for (const t of await this.ds.query('SELECT id FROM tenant')) {
        try {
          await this.ds.transaction(async (m) => { await bindTenant(m, t.id); await this.expire(m, t.id); });
        } catch (err) {
          this.logger.error(`tenant ${t.id}: ${(err as Error).message}`);
        }
      }
    } catch (err) {
      this.logger.warn(`sweep: ${(err as Error).message}`);
    } finally {
      this.sweeping = false;
    }
  }

  /** Expired accepted risks and false positives open again (both stores), audited. */
  async expire(m: EntityManager, tenantId: string): Promise<number> {
    const due = await sq(m, 
      `SELECT DISTINCT ON (store, finding_ref) store, finding_ref, disposition, expires_at, device_id
         FROM vuln_disposition WHERE tenant_id = $1 ORDER BY store, finding_ref, set_at DESC, id`, [tenantId]);
    let n = 0;
    for (const d of due) {
      if (!d.expires_at || new Date(d.expires_at).getTime() > Date.now() || !['accepted_risk', 'false_positive'].includes(d.disposition)) continue;
      const res = d.store === 'scanner'
        ? await sq(m, `UPDATE vulnerability SET status = 'open', updated_at = now() WHERE tenant_id = $1 AND finding_key = $2 AND status IN ('accepted', 'false_positive') RETURNING id`, [tenantId, d.finding_ref])
        : await sq(m, `UPDATE vuln_finding SET state = 'open', updated_at = now() WHERE tenant_id = $1 AND id = $2::uuid AND state = 'accepted' RETURNING id`, [tenantId, d.finding_ref]);
      const changed = res.length > 0;
      await sq(m, 
        `INSERT INTO vuln_disposition (tenant_id, store, finding_ref, device_id, disposition, reason, previous_state, new_state, set_by)
         VALUES ($1, $2, $3, $4, 'open', $5, $6, 'open', 'system:vuln-mgmt')`,
        [tenantId, d.store, d.finding_ref, d.device_id, `${d.disposition} expired at ${new Date(d.expires_at).toISOString()}`, changed ? d.disposition : 'unchanged']);
      await lockAuditChain(m, tenantId);
      await this.audit.append(m, { tenantId, actor: 'system:vuln-mgmt', action: 'vulnerability.finding_disposition_expired',
        targetType: d.store === 'agent_cve' ? 'vuln_finding' : 'vulnerability', targetId: d.finding_ref, payload: { disposition: d.disposition, expiresAt: d.expires_at } });
      n++;
    }
    return n;
  }

  // ── Scan runs ─────────────────────────────────────────────────────────────

  static networkCompleteness(j: any) {
    const s = j.result_summary ?? {};
    const reasons: string[] = [];
    if (j.status === 'partial') reasons.push(s.detail ?? 'the scan window closed before every host was scanned');
    if (Number(s.out_of_scope_dropped) > 0) reasons.push(`${s.out_of_scope_dropped} result(s) outside the approved ranges dropped`);
    if (Number(s.probes_refused_scope) > 0) reasons.push(`${s.probes_refused_scope} probe(s) refused by the scope check`);
    if (Array.isArray(s.refused) && s.refused.length) reasons.push(`${s.refused.length} name(s) resolved outside the scope`);
    const ran = ['completed', 'partial', 'failed'].includes(j.status);
    return {
      state: !ran ? (['pending_approval', 'approved', 'dispatched', 'running'].includes(j.status) ? 'not_finished' : 'not_run')
        : j.status === 'completed' && reasons.length === 0 ? 'complete' : j.status === 'failed' ? 'failed' : 'incomplete',
      hosts_tried: s.hosts_tried ?? null, hosts_up: j.hosts_up, findings: j.findings_count, reasons,
    };
  }

  async scanRuns(m: EntityManager, tenantId: string, q: Record<string, unknown> = {}) {
    const kind = text(q.kind, 20);
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 500);
    const out: any[] = [];
    if (!kind || kind === 'network' || kind === 'web') {
      const jobs = await sq(m, 
        `SELECT job_key, profile, status, created_at, finished_at, hosts_up, findings_count, result_summary, refusal_reason, targets, schedule_id
           FROM network_scan_job WHERE tenant_id = $1 AND ($2::text = '' OR ($2 = 'web') = (profile = 'web'))
          ORDER BY created_at DESC LIMIT ${limit}`, [tenantId, kind]);
      for (const j of jobs) {
        out.push({ id: j.job_key, kind: j.profile === 'web' ? 'web' : 'network', profile: j.profile, status: j.status, started_at: j.created_at,
          finished_at: j.finished_at, targets: j.targets, schedule_id: j.schedule_id, completeness: FindingsService.networkCompleteness(j),
          detail: j.refusal_reason ?? null });
      }
    }
    if (!kind || kind === 'container') {
      for (const s of (await this.containers.listScans(m, tenantId, { limit })).items) {
        const missing = s.summary?.images_missing_parts ?? 0;
        out.push({ id: s.request_key, kind: 'container', status: s.status, started_at: s.created_at, finished_at: s.finished_at, device_id: s.device_id,
          completeness: {
            state: s.status === 'completed' ? 'complete' : s.status === 'partial' ? 'incomplete' : ['queued', 'collecting'].includes(s.status) ? 'not_finished'
              : s.status === 'failed' || s.status === 'expired' ? 'failed' : 'not_run',
            images_found: s.images_found, images_scanned: s.images_scanned, findings: s.findings,
            reasons: [...(missing ? [`${missing} image(s) arrived incomplete`] : []), ...((s.summary?.errors ?? []) as string[]),
              ...((s.summary?.stores ?? []) as any[]).filter((x) => x.state === 'unreadable' || x.state === 'not_supported').map((x) => `${x.store}: ${x.state}`)],
          }, detail: s.detail });
      }
    }
    if (!kind || kind === 'agent_inventory') {
      const inv = await sq(m, 
        `SELECT device_id, hostname, snapshot_id, collected_at, row_count, complete, errors, matched_at, matched_snapshot_id, match_error
           FROM vuln_device_inventory WHERE tenant_id = $1 ORDER BY collected_at DESC LIMIT ${limit}`, [tenantId]);
      for (const i of inv) out.push(FindingsService.inventoryRun(i));
    }
    out.sort((a, b) => new Date(b.started_at).getTime() - new Date(a.started_at).getTime());
    return { items: out.slice(0, limit) };
  }

  static inventoryRun(i: any) {
    const reasons: string[] = [];
    if (!i.complete) reasons.push('the agent reported an incomplete software inventory');
    if (Array.isArray(i.errors) && i.errors.length) reasons.push(...i.errors.slice(0, 5).map((e: any) => String(e?.message ?? e)));
    if (i.match_error) reasons.push(`matching: ${i.match_error}`);
    const current = !!i.matched_at && i.matched_snapshot_id === i.snapshot_id;
    if (!current) reasons.push('the newest inventory has not been matched yet');
    return {
      id: `inv:${i.device_id}`, kind: 'agent_inventory', status: current ? 'matched' : 'pending', started_at: i.collected_at, finished_at: i.matched_at,
      device_id: i.device_id, hostname: i.hostname, snapshot_id: i.snapshot_id,
      completeness: { state: reasons.length ? (current ? 'incomplete' : 'not_finished') : 'complete', packages: i.row_count, reasons },
    };
  }

  async scanRun(m: EntityManager, tenantId: string, id: string) {
    const k = text(id, 300);
    if (JOB_KEY_RE.test(k)) {
      const j = await this.netscan.getJob(m, tenantId, k);
      const [raw] = await sq(m, `SELECT * FROM network_scan_job WHERE tenant_id = $1 AND job_key = $2`, [tenantId, k]);
      return { id: k, kind: j.job.profile === 'web' ? 'web' : 'network', completeness: FindingsService.networkCompleteness(raw), ...j };
    }
    if (SCAN_KEY_RE.test(k)) return { id: k, kind: 'container', ...(await this.containers.getScan(m, tenantId, k)) };
    if (k.startsWith('inv:')) {
      const dev = k.slice(4);
      const [i] = await sq(m, 
        `SELECT device_id, hostname, snapshot_id, collected_at, row_count, complete, errors, matched_at, matched_snapshot_id, match_error, os, platform
           FROM vuln_device_inventory WHERE tenant_id = $1 AND device_id = $2`, [tenantId, dev]);
      if (!i) throw new NotFoundException('No such scan run.');
      const [c] = await sq(m, 
        `SELECT count(*) FILTER (WHERE state = 'open')::int AS open, count(*) FILTER (WHERE state = 'fixed')::int AS fixed,
                count(*) FILTER (WHERE state = 'accepted')::int AS accepted FROM vuln_finding WHERE tenant_id = $1 AND device_id = $2`, [tenantId, dev]);
      return { ...FindingsService.inventoryRun(i), os: i.os, platform: i.platform, findings: c };
    }
    throw new NotFoundException('No such scan run.');
  }
}
