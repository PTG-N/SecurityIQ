import { EntityManager } from 'typeorm';
import { AlertsService } from '../alerts/alerts.service';
import { Detection, Severity } from '../../entities';

/**
 * The one way the soc module raises alerts. It checks the tenant's alert
 * generation switch first (scope `all`, then the rule): when generation is
 * off, the would-be alert is recorded in `soc_alert_suppressed` and nothing
 * is raised. Alerts themselves are written by AlertsService so deduplication
 * and severity escalation stay in one place.
 */
export type RaiseOutcome = 'raised' | 'suppressed';

export async function generationBlock(m: EntityManager, tenantId: string, ruleId: string | null): Promise<string | null> {
  const rows: Array<{ scope: string; scope_key: string }> = await m.query(
    `SELECT scope, scope_key FROM soc_alert_generation
      WHERE tenant_id = $1 AND enabled = false AND (scope = 'all' OR (scope = 'rule' AND scope_key = $2))
      ORDER BY scope`, [tenantId, ruleId ?? '']);
  if (!rows.length) return null;
  return rows[0].scope === 'all' ? 'all' : `rule:${rows[0].scope_key}`;
}

export async function recordSuppressed(m: EntityManager, tenantId: string, s: {
  alertKey: string; title: string; severity: string; ruleId: string | null; deviceId: string | null; by: string; at: Date; count?: boolean;
}) {
  await m.query(
    `INSERT INTO soc_alert_suppressed (tenant_id, alert_key, title, severity, rule_id, device_id, suppressed_by, first_seen_at, last_seen_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
     ON CONFLICT (tenant_id, alert_key) DO UPDATE SET last_seen_at = GREATEST(soc_alert_suppressed.last_seen_at, EXCLUDED.last_seen_at),
       suppressed_by = EXCLUDED.suppressed_by,
       occurrences = soc_alert_suppressed.occurrences + CASE WHEN $9 THEN 1 ELSE 0 END`,
    [tenantId, s.alertKey, s.title.slice(0, 300), s.severity, s.ruleId, s.deviceId, s.by, s.at, s.count !== false]);
}

/** A detection row as returned by `SELECT * FROM detection`, as the entity shape AlertsService expects. */
export function detectionFromRow(r: any): Detection {
  return {
    id: r.id, tenantId: r.tenant_id, detectionKey: r.detection_key, ruleId: r.rule_id, ruleVersion: r.rule_version, name: r.name,
    deviceId: r.device_id, severity: r.severity, technique: r.technique, mitreTechnique: r.mitre_technique ?? null,
    mitreTactic: r.mitre_tactic ?? null, confidence: Number(r.confidence), explanation: r.explanation, evidence: r.evidence ?? [],
    processChain: r.process_chain ?? null, actionable: r.actionable, status: r.status, detectedAt: new Date(r.detected_at),
  } as unknown as Detection;
}

export async function raiseForDetection(alerts: AlertsService, m: EntityManager, tenantId: string, row: any, eventId?: string): Promise<RaiseOutcome> {
  const alertKey = `AGENT:${row.detection_key}`;
  const block = await generationBlock(m, tenantId, row.rule_id);
  if (block) {
    await recordSuppressed(m, tenantId, { alertKey, title: row.name, severity: row.severity, ruleId: row.rule_id, deviceId: row.device_id, by: block, at: new Date(row.detected_at) });
    return 'suppressed';
  }
  const alert = await alerts.raiseFromDetection(m, tenantId, detectionFromRow(row));
  if (eventId) {
    await m.query(
      `UPDATE alert SET event_ids = event_ids || $3::uuid, updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND NOT ($3::uuid = ANY(event_ids)) AND cardinality(event_ids) < 200`,
      [tenantId, alert.id, eventId]);
  }
  return 'raised';
}

export async function raiseForVulnerability(alerts: AlertsService, m: EntityManager, tenantId: string, f: any): Promise<RaiseOutcome> {
  const ruleId = 'SIQ.VULN.POLICY';
  const sourceEventId = `VULN:${f.device_id}:${f.vuln_id}`;
  const title = `${f.vuln_id} on ${f.hostname ?? f.device_id}: ${f.component}`;
  const block = await generationBlock(m, tenantId, ruleId);
  if (block) {
    await recordSuppressed(m, tenantId, { alertKey: `AGENT:${sourceEventId}`, title, severity: f.severity, ruleId, deviceId: f.device_id, by: block, at: new Date(), count: false });
    return 'suppressed';
  }
  const sev: Severity = (['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : 'low') as Severity;
  await alerts.raiseFromSource(m, tenantId, {
    source: 'AGENT', sourceEventId, sourceRuleId: ruleId, title: title.slice(0, 300),
    description: `${f.kev ? 'Known exploited. ' : ''}${f.summary ?? ''}`.slice(0, 2000) || null,
    severity: sev, deviceId: f.device_id, occurredAt: new Date(f.first_seen_at),
    metadata: { kind: 'vulnerability', vuln_id: f.vuln_id, cve_id: f.cve_id ?? null, kev: !!f.kev, cvss: f.cvss_score === null ? null : Number(f.cvss_score), component: f.component },
  });
  return 'raised';
}
