import { BadRequestException, Injectable } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { view as cveView, VulnIntelService } from '../vuln-intel/vuln-intel.service';
import { FindingsService } from './findings.service';
import { hoursFor, parseSla, slaFor } from './sla';
import { lockAuditChain, sq } from './sql-rows';

const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');

/**
 * Validation SLA, software-CVE feed status and sync, and one endpoint's
 * vulnerabilities across every SecurityIQ source (decision 15).
 */
@Injectable()
export class ExposureService {
  constructor(private readonly findings: FindingsService, private readonly intel: VulnIntelService, private readonly audit: AuditService) {}

  // ── Validation SLA ───────────────────────────────────────────────────────

  async sla(m: EntityManager, tenantId: string) {
    const hours = await this.findings.slaHours(m, tenantId);
    const claims = await sq(m, 
      `SELECT DISTINCT ON (d.store, d.finding_ref) d.store, d.finding_ref, d.device_id, d.set_at, d.set_by, d.reason, d.disposition,
              coalesce(v.severity, f.severity, d.severity) AS severity,
              coalesce(v.status, f.state) AS state, coalesce(v.validated_at, f.fixed_at) AS validated_at, coalesce(v.name, f.vuln_id || ' ' || f.component) AS title
         FROM vuln_disposition d
         LEFT JOIN vulnerability v ON d.store = 'scanner' AND v.tenant_id = d.tenant_id AND v.finding_key = d.finding_ref
         LEFT JOIN vuln_finding f ON d.store = 'agent_cve' AND f.tenant_id = d.tenant_id AND f.id::text = d.finding_ref
        WHERE d.tenant_id = $1 AND d.set_by NOT LIKE 'system:%'
        ORDER BY d.store, d.finding_ref, d.set_at DESC`, [tenantId]);
    const items = claims.filter((c: any) => c.disposition === 'fixed').map((c: any) => {
      const status = c.store === 'scanner' ? c.state : c.state === 'fixed' ? 'resolved' : c.state === 'open' ? 'pending_validation' : c.state;
      const reopened = c.store === 'scanner' ? c.state === 'open' : false;
      const s = slaFor(c, c.severity, hours, status === 'resolved' ? c.validated_at : null, reopened ? 'open' : status);
      return { finding_key: c.finding_ref, store: c.store, device_id: c.device_id, title: c.title, severity: c.severity, claimed_by: c.set_by, ...s };
    });
    const count = (st: string) => items.filter((i: any) => i.state === st).length;
    return {
      sla_hours: { critical: hours.critical, high: hours.high, medium: hours.medium, low: hours.low }, configured: hours.configured,
      summary: { claimed: items.length, pending: count('pending'), overdue: count('overdue'), validated: count('validated'),
        validated_late: count('validated_late'), reopened: count('reopened') },
      items: items.sort((a: any, b: any) => a.due_at.localeCompare(b.due_at)).slice(0, 500),
      meaning: 'A finding marked fixed is a claim until a rescan (network, web or container scan) or a newer agent inventory no longer finds it. '
        + 'The SLA is the time allowed, by severity, from the claim to that proof.',
    };
  }

  async setSla(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const parsed = parseSla(body ?? {});
    if ('error' in parsed) throw new BadRequestException(parsed.error);
    const before = await this.findings.slaHours(m, p.tenantId);
    await sq(m, 
      `INSERT INTO vuln_validation_sla (tenant_id, critical_hours, high_hours, medium_hours, low_hours, updated_by) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (tenant_id) DO UPDATE SET critical_hours = EXCLUDED.critical_hours, high_hours = EXCLUDED.high_hours,
              medium_hours = EXCLUDED.medium_hours, low_hours = EXCLUDED.low_hours, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [p.tenantId, parsed.critical, parsed.high, parsed.medium, parsed.low, p.userId]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'vulnerability.validation_sla_set', targetType: 'tenant', targetId: p.tenantId,
      payload: { before, after: parsed } });
    return this.sla(m, p.tenantId);
  }

  // ── Software CVE feeds ───────────────────────────────────────────────────

  async feeds(m: EntityManager, tenantId: string) {
    const status = await this.intel.feedStatus();
    const summary = await this.intel.summary(m, tenantId);
    return { ...status, coverage: summary.coverage, findings: summary.findings };
  }

  async sync(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    return this.intel.requestImport(m, p.tenantId, p.userId, body ?? {});
  }

  // ── One endpoint ─────────────────────────────────────────────────────────

  async endpoint(m: EntityManager, tenantId: string, deviceId: string, q: Record<string, unknown> = {}) {
    const id = text(deviceId, 256);
    const includeClosed = q.include_closed === 'true';
    const [dev] = await sq(m, 
      `SELECT e.device_id, e.hostname, e.scan_target, host(e.ip_address) AS ip, a.status AS agent_status FROM endpoint e
         LEFT JOIN device_agent a ON a.tenant_id = e.tenant_id AND a.device_id = e.device_id WHERE e.tenant_id = $1 AND e.device_id = $2`, [tenantId, id]);
    const hours = await this.findings.slaHours(m, tenantId);
    const disp = new Map<string, any>();
    for (const d of await sq(m, 
      `SELECT DISTINCT ON (store, finding_ref) * FROM vuln_disposition WHERE tenant_id = $1 AND device_id = $2 ORDER BY store, finding_ref, set_at DESC, id`, [tenantId, id])) {
      disp.set(`${d.store}|${d.finding_ref}`, d);
    }
    const agent = await sq(m, 
      `SELECT * FROM vuln_finding WHERE tenant_id = $1 AND device_id = $2 ${includeClosed ? '' : `AND state <> 'fixed'`}
        ORDER BY kev DESC, cvss_score DESC NULLS LAST LIMIT 1000`, [tenantId, id]);
    const addresses = [dev?.scan_target, dev?.ip].filter(Boolean);
    const scanner = await sq(m, 
      `SELECT * FROM vulnerability WHERE tenant_id = $1 AND source_system LIKE 'securityiq-%'
          AND (device_id = $2 OR (host_address IS NOT NULL AND host_address = ANY($3::text[])))
          ${includeClosed ? '' : `AND status <> 'resolved'`}
        ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, cvss DESC LIMIT 1000`,
      [tenantId, id, addresses]);
    const items = [
      ...agent.map((f: any) => {
        const d = disp.get(`agent_cve|${f.id}`) ?? null;
        return { ...this.findings.view({ store: 'agent_cve', ref: f.id, row: f }, d, hours, f.epss_score == null ? null : Number(f.epss_score)),
          source: 'agent CVE matching', cve_detail: cveView(f) };
      }),
      ...scanner.map((v: any) => {
        const d = disp.get(`scanner|${v.finding_key}`) ?? null;
        return { ...this.findings.view({ store: 'scanner', ref: v.finding_key, row: v }, d, hours, v.epss_score == null ? null : Number(v.epss_score)),
          source: v.source_system === 'securityiq-container' ? 'container image scan' : v.detection_method?.startsWith('netscan:http') ? 'network scan (web check)' : 'network scan' };
      }),
    ];
    const open = items.filter((i) => !['resolved', 'accepted', 'false_positive'].includes(i.status));
    const by = (s: string) => open.filter((i) => i.severity === s).length;
    return {
      device_id: id, device: dev ?? null,
      summary: { total: items.length, open: open.length, critical: by('critical'), high: by('high'), medium: by('medium'), low: by('low'),
        kev: open.filter((i) => i.kev).length,
        sources: { agent_cve: agent.length, network: scanner.filter((v: any) => v.source_system === 'securityiq-netscan').length,
          container: scanner.filter((v: any) => v.source_system === 'securityiq-container').length } },
      items, sla_hours: { critical: hoursFor(hours, 'critical'), high: hoursFor(hours, 'high'), medium: hoursFor(hours, 'medium'), low: hoursFor(hours, 'low') },
      note: dev ? undefined : 'This device is not a known endpoint; only findings recorded against its id are shown.',
    };
  }
}
