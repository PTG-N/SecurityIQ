import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AGENT_STATUS_COUNTS_SQL, AgentStatus, statusParams, thresholdsFromEnv } from '../endpoint-management/agent-status';
import { EdrResponseService } from './edr-response.service';
import { HONEST_GAPS, assessEdr, assessPrevention } from './prevention-posture';

/**
 * Every detection the console shows: the SecurityIQ agent's own detections
 * (`security_event`, source AGENT, type `detection`: prevent hash sets, YARA,
 * archives, canaries) and the SecurityIQ detection engine's (`detection`).
 * An agent detection has no triage state; it counts as open for 7 days.
 * $1 tenant.
 */
export const DETECTIONS_CTE = `
  WITH det AS (
    SELECT 'engine'::text AS origin, d.detection_key AS key, d.name, d.severity, d.status,
           d.mitre_technique, d.mitre_tactic, d.device_id, d.detected_at, d.confidence::float8 AS confidence, d.actionable
      FROM detection d WHERE d.tenant_id = $1
    UNION ALL
    SELECT 'agent'::text, s.event_key, coalesce(s.rule_id, s.rule_description, 'detection'), s.severity,
           CASE WHEN s.occurred_at >= now() - interval '7 days' THEN 'new' ELSE 'reported' END,
           s.mitre_technique, s.mitre_tactic, s.device_id, s.occurred_at, NULL::float8, true
      FROM security_event s WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'detection'
  )`;

/**
 * Endpoint Security overview, on the SecurityIQ agent's data (decision 13).
 *
 * ── ONE RULE GOVERNS EVERY COUNT HERE ────────────────────────────────────────
 * A security console must never render a number it cannot substantiate. Device
 * counts come from enrolled agents and their heartbeats (endpoint-management
 * agent-status.ts); a device with no agent is counted as such, never as clean.
 */
@Injectable()
export class EndpointSecurityService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly edr: EdrResponseService,
  ) {}

  async overview(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;
    const t = thresholdsFromEnv();

    const [
      statusRows, bandRows, severityRows, alertRows, patchRows,
      trendRows, techniqueRows, topEndpointRows, recentDetections, preventRows, aqRows,
    ] = await Promise.all([
      m.query(AGENT_STATUS_COUNTS_SQL, statusParams(tenantId, t)),
      m.query(`SELECT confidence_band AS band, COUNT(*)::int AS count FROM endpoint WHERE tenant_id = $1 GROUP BY 1`, [tenantId]),
      m.query(`${DETECTIONS_CTE} SELECT severity, status, origin, COUNT(*)::int AS count FROM det GROUP BY 1, 2, 3`, [tenantId]),
      m.query(`SELECT severity, status, COUNT(*)::int AS count FROM alert WHERE tenant_id = $1 GROUP BY severity, status`, [tenantId]),
      // Devices whose latest patch assessment reports missing updates.
      m.query(
        `SELECT COUNT(*) FILTER (WHERE missing > 0)::int AS devices_missing, COALESCE(SUM(missing), 0)::int AS missing_total,
                COUNT(*)::int AS devices_assessed
           FROM (SELECT DISTINCT ON (device_id) device_id,
                        CASE WHEN raw_event ->> 'missing_total' ~ '^[0-9]{1,9}$' THEN (raw_event ->> 'missing_total')::int ELSE 0 END AS missing
                   FROM security_event
                  WHERE tenant_id = $1 AND source = 'AGENT' AND event_type = 'patch_status' AND raw_event ->> 'kind' = 'assessment'
                  ORDER BY device_id, occurred_at DESC) x`, [tenantId]),
      // 14-day detection trend from a date series, so a quiet day is a zero, not a gap.
      m.query(
        `${DETECTIONS_CTE}
         SELECT to_char(d.day, 'YYYY-MM-DD') AS day,
                COALESCE(x.critical, 0)::int AS critical, COALESCE(x.high, 0)::int AS high,
                COALESCE(x.medium, 0)::int AS medium, COALESCE(x.low, 0)::int AS low, COALESCE(x.total, 0)::int AS total
           FROM generate_series((now() AT TIME ZONE 'UTC')::date - interval '13 days', (now() AT TIME ZONE 'UTC')::date, interval '1 day') AS d(day)
           LEFT JOIN (
             SELECT date_trunc('day', detected_at)::date AS day,
                    COUNT(*) FILTER (WHERE severity = 'critical') AS critical, COUNT(*) FILTER (WHERE severity = 'high') AS high,
                    COUNT(*) FILTER (WHERE severity = 'medium') AS medium, COUNT(*) FILTER (WHERE severity = 'low') AS low,
                    COUNT(*) AS total
               FROM det WHERE detected_at >= now() - interval '14 days' GROUP BY 1
           ) x ON x.day = d.day
          ORDER BY d.day`, [tenantId]),
      m.query(
        `${DETECTIONS_CTE}
         SELECT mitre_technique AS technique, mitre_tactic AS tactic, COUNT(*)::int AS detections, COUNT(DISTINCT device_id)::int AS endpoints
           FROM det WHERE mitre_technique IS NOT NULL
          GROUP BY 1, 2 ORDER BY detections DESC LIMIT 10`, [tenantId]),
      m.query(
        `${DETECTIONS_CTE}
         SELECT det.device_id, coalesce(e.hostname, a.hostname) AS hostname, e.business_criticality,
                COUNT(*)::int AS detections, COUNT(*) FILTER (WHERE det.severity IN ('critical', 'high'))::int AS severe,
                MAX(det.detected_at) AS last_detection
           FROM det
           LEFT JOIN endpoint e ON e.tenant_id = $1 AND e.device_id = det.device_id
           LEFT JOIN device_agent a ON a.tenant_id = $1 AND a.device_id = det.device_id
          WHERE det.detected_at >= now() - interval '30 days'
          GROUP BY 1, 2, 3 ORDER BY severe DESC, detections DESC LIMIT 10`, [tenantId]),
      m.query(
        `${DETECTIONS_CTE}
         SELECT det.origin, det.key AS detection_key, det.name, det.severity, det.mitre_technique, det.mitre_tactic,
                det.confidence, det.status, det.actionable, det.detected_at, det.device_id, coalesce(e.hostname, a.hostname) AS hostname
           FROM det
           LEFT JOIN endpoint e ON e.tenant_id = $1 AND e.device_id = det.device_id
           LEFT JOIN device_agent a ON a.tenant_id = $1 AND a.device_id = det.device_id
          ORDER BY det.detected_at DESC LIMIT 20`, [tenantId]),
      m.query(
        `SELECT COUNT(*) FILTER (WHERE event_type = 'scan_result')::int AS scan_results,
                COUNT(*) FILTER (WHERE event_type = 'detection')::int AS detections,
                COUNT(DISTINCT device_id) FILTER (WHERE event_type IN ('scan_result', 'detection'))::int AS devices
           FROM security_event
          WHERE tenant_id = $1 AND source = 'AGENT' AND metadata -> 'agent' ->> 'module' = 'prevent' AND occurred_at >= now() - interval '7 days'`, [tenantId]),
      m.query(
        `SELECT outcome, COUNT(*)::int AS n FROM agent_auto_quarantine
          WHERE tenant_id = $1 AND occurred_at >= now() - interval '24 hours' GROUP BY 1`, [tenantId]),
    ]);

    const status = (s: AgentStatus) => Number(statusRows.find((r: any) => r.agent_status === s)?.count ?? 0);
    const totalEndpoints = statusRows.reduce((n: number, r: any) => n + Number(r.count), 0);
    const sum = (rows: any[], f: (r: any) => boolean) => rows.filter(f).reduce((n: number, r: any) => n + Number(r.count), 0);
    const severe = (r: any) => ['critical', 'high'].includes(r.severity);
    const openSevere = (r: any) => severe(r) && ['new', 'triaged', 'investigating'].includes(r.status);
    const aq = (o: string) => Number(aqRows.find((r: any) => r.outcome === o)?.n ?? 0);
    const prevent = preventRows?.[0] ?? {};
    const patch = patchRows?.[0] ?? {};

    return {
      summary: {
        totalEndpoints,
        healthy: status('healthy'),
        isolated: status('isolated'),
        outdated: status('outdated'),
        // Offline: enrolled, not revoked, no heartbeat within the threshold.
        disconnected: status('offline'),
        revoked: status('revoked'),
        noAgent: status('no_agent'),
        offlineAfterMinutes: t.offlineAfterMinutes,
        critical: topEndpointRows.filter((r: any) => Number(r.severe) > 0).length,
        highRisk: sum(bandRows, (r) => ['UNRESOLVED', 'LOW'].includes(r.band)),
        activeThreats: sum(severityRows, openSevere),
        openIncidents: sum(alertRows, (r) => ['new', 'acknowledged', 'investigating'].includes(r.status)),
        devicesMissingPatches: Number(patch.devices_missing ?? 0),
        missingPatches: Number(patch.missing_total ?? 0),
        devicesPatchAssessed: Number(patch.devices_assessed ?? 0),
        autoQuarantined24h: aq('quarantined'),
        autoQuarantineFailed24h: aq('failed'),
      },

      detectionTrend: trendRows,
      threatSeverity: severityRows,
      topTechniques: techniqueRows,
      topAffectedEndpoints: topEndpointRows,
      recentDetections,

      prevent: {
        scanResults7d: Number(prevent.scan_results ?? 0),
        detections7d: Number(prevent.detections ?? 0),
        devicesReporting7d: Number(prevent.devices ?? 0),
        autoQuarantined24h: aq('quarantined'),
        autoQuarantineFailed24h: aq('failed'),
        label: 'SecurityIQ agent prevent module (signed hash sets, YARA subset, archives, canaries)',
      },

      capability: { edr: assessEdr(), prevention: assessPrevention(), gaps: HONEST_GAPS },
      responseCapability: this.edr.capabilityReport(),

      dataState: {
        endpoints: totalEndpoints ? 'LIVE' : 'NO DATA',
        detections: recentDetections.length ? 'LIVE' : 'NO DATA',
        mitre: techniqueRows.length ? 'LIVE' : 'NO DATA',
        patches: Number(patch.devices_assessed ?? 0) ? 'LIVE' : 'NO DATA',
      },
      notes: {
        mitre: techniqueRows.length ? null
          : 'No MITRE-mapped detections. Only detections whose rule carries an ATT&CK technique tag are mapped; none are inferred.',
        detections: 'Agent detections have no triage state; they count as open for 7 days.',
      },
    };
  }

  /** Enrolled agents and their status (the same records as Endpoint Management). */
  async agents(principal: Principal) {
    const t = thresholdsFromEnv();
    const rows = await this.ctx.manager.query(AGENT_STATUS_COUNTS_SQL, statusParams(principal.tenantId, t));
    return { byStatus: rows, offlineAfterMinutes: t.offlineAfterMinutes, dataState: rows.length ? 'LIVE' : 'NO DATA' };
  }

  /** The paired capability indicators (Phase 12). */
  capability() {
    return {
      edr: assessEdr(),
      prevention: assessPrevention(),
      gaps: HONEST_GAPS,
      statement:
        'The SecurityIQ agent provides telemetry, detection (prevent: signatures, a YARA subset, archives, hash sets), '
        + 'response (isolate, kill, block, quarantine and automatic quarantine) and investigation (collect: approved queries '
        + 'and evidence bundles), all through signed commands and the eight decision gates.',
      disclaimer: 'SecurityIQ is NOT CrowdStrike Falcon and does not claim equivalence with it.',
    };
  }
}
