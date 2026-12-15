/**
 * SPEC HELPER (never imported by production code): an in-memory stand-in
 * for the network-scan tables that answers exactly the module's SQL
 * constants, and fails on any other statement or on a statement that does
 * not filter on the bound tenant.
 */
import { randomUUID } from 'node:crypto';
import * as SQL from './wire/sql';

export const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

export class FakeNetworkScanDb {
  ranges: any[] = [];
  scanners: any[] = [];
  scannerTokens: any[] = [];
  tokenUses: any[] = [];
  jobs: any[] = [];
  schedules: any[] = [];
  hosts: any[] = [];
  vulns: any[] = [];
  endpoints: Array<{ device_id: string; ip: string }> = [];
  audit: any[] = [];
  boundTenant: string | null = null;

  readonly manager = { query: (sql: string, p: any[] = []) => this.query(sql, p) };
  readonly dataSource = {
    transaction: async (fn: (m: any) => Promise<any>) => fn(this.manager),
    query: async (sql: string) => (sql.startsWith('SELECT id FROM tenant') ? [{ id: TENANT }] : []),
  };
  readonly auditService = { append: async (_m: unknown, e: any) => { this.audit.push(e); return e; } };

  actions(): string[] {
    return this.audit.map((a) => a.action);
  }

  private job(key: string) {
    return this.jobs.find((j) => j.job_key === key);
  }

  async query(sql: string, p: any[]): Promise<any> {
    if (sql.startsWith('SELECT set_config')) { this.boundTenant = p[1]; return []; }
    if (p[0] !== TENANT) throw new Error(`statement without the tenant: ${sql.slice(0, 60)}`);
    const now = new Date();
    switch (sql) {
      case SQL.ACTIVE_RANGES_SQL: return this.ranges.filter((r) => r.status === 'active').map((r) => ({ cidr: r.cidr }));
      case SQL.LIST_RANGES_SQL: return this.ranges;
      case SQL.INSERT_RANGE_SQL: {
        if (this.ranges.some((r) => r.cidr === p[1] && r.status === 'active')) return [];
        const row = { id: randomUUID(), cidr: p[1], label: p[2], status: 'active', created_by: p[3], created_at: now };
        this.ranges.push(row);
        return [row];
      }
      case SQL.RETIRE_RANGE_SQL: {
        const r = this.ranges.find((x) => x.id === p[1] && x.status === 'active');
        if (!r) return [[], 0];
        Object.assign(r, { status: 'retired', retired_by: p[2], retire_reason: p[3] });
        return [[{ id: r.id, cidr: r.cidr }], 1];
      }
      case SQL.INSERT_SCANNER_TOKEN_SQL: this.scannerTokens.push({ token_id: p[1], name: p[2] }); return [];
      case SQL.SCANNER_TOKEN_FOR_DEVICE_SQL: {
        const use = [...this.tokenUses].reverse().find((u) => u.device_id === p[1]);
        const t = use && this.scannerTokens.find((x) => x.token_id === use.token_id);
        return t ? [{ name: t.name }] : [];
      }
      case SQL.SCANNER_SQL: return this.scanners.filter((s) => s.device_id === p[1]);
      case SQL.UPSERT_SCANNER_SQL: {
        let s = this.scanners.find((x) => x.device_id === p[1]);
        if (s && s.status !== 'active') return [];
        if (!s) {
          s = { id: randomUUID(), device_id: p[1], name: p[2], status: 'active', state: 'idle', current_job: null, registered_at: now };
          this.scanners.push(s);
        }
        Object.assign(s, { hostname: p[3], version: p[4], allow_ranges: p[5], profiles: p[6], icmp: p[7], last_seen_at: now });
        return [s];
      }
      case SQL.HEARTBEAT_SQL: {
        const s = this.scanners.find((x) => x.device_id === p[1] && x.status === 'active');
        if (s) Object.assign(s, { last_seen_at: now, version: p[2], state: p[3], current_job: p[4], allow_ranges: p[5] });
        return s ? [{ id: s.id }] : [];
      }
      case SQL.SCANNER_STATE_SQL: {
        const s = this.scanners.find((x) => x.device_id === p[1] && x.status === 'active');
        if (s) Object.assign(s, { state: p[2], current_job: p[3], last_seen_at: now });
        return [];
      }
      case SQL.LIST_SCANNERS_SQL: return this.scanners;
      case SQL.REVOKE_SCANNER_SQL: {
        const s = this.scanners.find((x) => x.device_id === p[1] && x.status === 'active');
        if (!s) return [[], 0];
        Object.assign(s, { status: 'revoked', revoked_by: p[2] });
        return [[{ id: s.id }], 1];
      }
      case SQL.CANCEL_SCANNER_JOBS_SQL: {
        const hit = this.jobs.filter((j) => j.scanner_device_id === p[1] && ['pending_approval', 'approved'].includes(j.status));
        hit.forEach((j) => { j.status = 'cancelled'; });
        return [hit.map((j) => ({ job_key: j.job_key })), hit.length];
      }
      case SQL.INSERT_JOB_SQL: {
        const cols = ['tenant_id', 'job_key', 'scanner_device_id', 'schedule_id', 'profile', 'targets', 'approved_ranges', 'max_probes_per_second',
          'max_probes_per_host_per_second', 'max_concurrency', 'top_ports', 'allow_anonymous_ftp', 'not_before', 'not_after', 'status', 'reason',
          'requested_by', 'approval_ref', 'approved_by', 'approved_at'];
        const row: any = { id: randomUUID(), created_at: now, hosts_up: 0, findings_count: 0, probe_count: 0 };
        cols.forEach((c, i) => { row[c] = p[i]; });
        if (row.approved_by && row.approved_by === row.requested_by) throw new Error('network_scan_job_sod_ck');
        if (!['pending_approval', 'rejected', 'cancelled'].includes(row.status) && !row.approval_ref) throw new Error('network_scan_job_approval_ck');
        this.jobs.push(row);
        return [row];
      }
      case SQL.JOB_SQL: case SQL.JOB_FOR_UPDATE_SQL: return this.jobs.filter((j) => j.job_key === p[1]);
      case SQL.LIST_JOBS_SQL: return this.jobs.filter((j) => !p[1] || j.status === p[1]);
      case SQL.DECIDE_JOB_SQL: {
        const j = this.job(p[1]);
        if (!j || j.status !== 'pending_approval') return [[], 0];
        if (p[3] && p[3] === j.requested_by) throw new Error('network_scan_job_sod_ck');
        Object.assign(j, { status: p[2], approved_by: p[3], approved_at: now, approval_ref: p[4], decided_note: p[5], approved_ranges: p[6] });
        return [[j], 1];
      }
      case SQL.CANCEL_JOB_SQL: {
        const j = this.job(p[1]);
        if (!j || !['pending_approval', 'approved'].includes(j.status)) return [[], 0];
        Object.assign(j, { status: 'cancelled', decided_note: p[2] });
        return [[j], 1];
      }
      case SQL.EXPIRE_JOBS_SQL: {
        const hit = this.jobs.filter((j) => (j.status === 'approved' && j.not_after <= now) || (j.status === 'dispatched' && j.expires_at <= now));
        hit.forEach((j) => { j.status = 'expired'; });
        return [hit.map((j) => ({ job_key: j.job_key })), hit.length];
      }
      case SQL.NEXT_JOB_SQL: {
        const j = this.jobs.filter((x) => x.scanner_device_id === p[1] && x.status === 'approved' && x.not_before <= now && x.not_after > now)[0];
        return j ? [j] : [];
      }
      case SQL.DISPATCH_JOB_SQL: {
        const j = this.jobs.find((x) => x.id === p[1] && x.status === 'approved');
        if (j) Object.assign(j, { status: 'dispatched', issued_at: p[2], expires_at: p[3], dispatched_at: now });
        return [];
      }
      case SQL.ACK_JOB_SQL: {
        const j = this.job(p[1]);
        if (!j || j.scanner_device_id !== p[2] || j.status !== 'dispatched') return [[], 0];
        Object.assign(j, { status: p[3], refusal_reason: p[4], acknowledged_at: now });
        return [[{ id: j.id }], 1];
      }
      case SQL.FINISH_JOB_SQL: {
        const j = this.job(p[1]);
        if (!j || !['dispatched', 'running'].includes(j.status)) return [[], 0];
        Object.assign(j, { status: p[3], finished_at: p[4], hosts_up: p[5], findings_count: p[6], probe_count: p[7], probe_log_sha256: p[8], result_summary: JSON.parse(p[9]) });
        return [[{ id: j.id }], 1];
      }
      case SQL.INSERT_HOST_SQL: this.hosts.push({ job_id: p[1], address: p[2], name: p[3], device_id: p[4], method: p[5], ports: JSON.parse(p[6]), observed_at: p[7] }); return [];
      case SQL.ENDPOINT_BY_ADDRESS_SQL: return this.endpoints.filter((e) => e.ip === p[1]).map((e) => ({ device_id: e.device_id }));
      case SQL.FINDING_BY_KEY_SQL: return this.vulns.filter((v) => v.finding_key === p[1]);
      case SQL.INSERT_FINDING_SQL: {
        const [, key, device, cve, name, cvss, severity, description, component, port, source, report, scannedAt, solution, method, service, type, cpe, host] = p;
        this.vulns.push({ finding_key: key, device_id: device, cve, name, cvss, severity, description, affected_component: component, port,
          source_system: source, scan_report_id: report, scanned_at: scannedAt, status: 'open', solution, detection_method: method, service,
          finding_type: type, cpe, host_address: host });
        return [];
      }
      case SQL.REOBSERVE_FINDING_SQL: {
        const v = this.vulns.find((x) => x.finding_key === p[1]);
        if (v) Object.assign(v, { last_seen_at: p[2], scan_report_id: p[3], severity: p[4], status: ['pending_validation', 'remediating', 'resolved'].includes(v.status) ? 'open' : v.status });
        return [];
      }
      case SQL.OPEN_HOST_FINDINGS_SQL:
        return this.vulns.filter((v) => v.source_system === p[1] && v.host_address === p[2] && ['open', 'remediating', 'pending_validation'].includes(v.status))
          .map((v) => ({ finding_key: v.finding_key, detection_method: v.detection_method }));
      case SQL.RESOLVE_FINDING_SQL: {
        const v = this.vulns.find((x) => x.finding_key === p[1]);
        if (v) Object.assign(v, { status: 'resolved', validated_at: p[2], validation_report_id: p[3] });
        return [];
      }
      case SQL.INSERT_SCHEDULE_SQL: {
        const cols = ['tenant_id', 'name', 'scanner_device_id', 'targets', 'profile', 'max_probes_per_second', 'max_probes_per_host_per_second',
          'max_concurrency', 'top_ports', 'allow_anonymous_ftp', 'interval_hours', 'window_minutes', 'reason', 'created_by'];
        const row: any = { id: randomUUID(), status: 'pending_approval', created_at: now };
        cols.forEach((c, i) => { row[c] = p[i]; });
        this.schedules.push(row);
        return [row];
      }
      case SQL.SCHEDULE_FOR_UPDATE_SQL: return this.schedules.filter((s) => s.id === p[1]);
      case SQL.DECIDE_SCHEDULE_SQL: {
        const s = this.schedules.find((x) => x.id === p[1] && x.status === 'pending_approval');
        if (!s) return [[], 0];
        Object.assign(s, { status: p[2], approved_by: p[3], approved_at: now, decided_note: p[4], next_run_at: p[2] === 'active' ? now : null });
        return [[s], 1];
      }
      case SQL.DISABLE_SCHEDULE_SQL: {
        const s = this.schedules.find((x) => x.id === p[1] && ['pending_approval', 'active'].includes(x.status));
        if (!s) return [[], 0];
        Object.assign(s, { status: 'disabled', decided_note: p[2], next_run_at: null });
        return [[s], 1];
      }
      case SQL.DUE_SCHEDULES_SQL: return this.schedules.filter((s) => s.status === 'active' && s.next_run_at && s.next_run_at <= now);
      case SQL.ADVANCE_SCHEDULE_SQL: {
        const s = this.schedules.find((x) => x.id === p[1]);
        if (s) Object.assign(s, { last_run_at: now, next_run_at: new Date(now.getTime() + s.interval_hours * 3600_000) });
        return [];
      }
      case SQL.LIST_SCHEDULES_SQL: return this.schedules;
      case SQL.JOB_HOSTS_SQL: return this.hosts.filter((h) => h.job_id === p[1]);
      case SQL.JOB_FINDINGS_SQL: return this.vulns.filter((v) => v.scan_report_id === p[2]);
      case SQL.HOST_FINDINGS_SQL: return this.vulns.filter((v) => v.host_address === p[2]);
      case SQL.HOSTS_VIEW_SQL: return this.hosts;
    }
    throw new Error(`unexpected SQL: ${sql.slice(0, 80)}`);
  }
}
