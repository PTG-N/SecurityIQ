import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ConnectorsService } from '../connectors/connectors.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';
import { MalwareService } from './malware.service';
import { EdrResponseService } from './edr-response.service';
import { assessEdr, assessPrevention } from './prevention-posture';

/**
 * Endpoint Security overview (Phase 5).
 *
 * ── ONE RULE GOVERNS EVERY COUNT HERE ────────────────────────────────────────
 * A security console must never render a number it cannot substantiate. Where
 * a source is unreachable the field carries `null` and a matching entry appears
 * in `dataState`, so the UI can say "Wazuh unreachable" instead of drawing a
 * zero. Zero endpoints and cannot-count-endpoints are different facts, and the
 * existing Overview page already makes exactly this distinction for permissions.
 */
@Injectable()
export class EndpointSecurityService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly connectors: ConnectorsService,
    private readonly malware: MalwareService,
    private readonly edr: EdrResponseService,
  ) {}

  async overview(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;

    const [
      endpointRows, agentRows, detectionRows, alertRows, vulnRows,
      trendRows, techniqueRows, topEndpointRows, recentDetections,
      malwareSummary, wazuhStatus,
    ] = await Promise.all([
      m.query(
        `SELECT confidence_band AS band, identity_state AS state, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY confidence_band, identity_state`,
        [tenantId]),
      m.query(
        `SELECT status, COUNT(*)::int AS count
           FROM device_agent WHERE tenant_id = $1 GROUP BY status`,
        [tenantId]),
      m.query(
        `SELECT severity, status, COUNT(*)::int AS count
           FROM detection WHERE tenant_id = $1 GROUP BY severity, status`,
        [tenantId]),
      m.query(
        `SELECT severity, status, COUNT(*)::int AS count
           FROM alert WHERE tenant_id = $1 GROUP BY severity, status`,
        [tenantId]),
      m.query(
        `SELECT COUNT(DISTINCT device_id)::int AS vulnerable_endpoints,
                COUNT(*) FILTER (WHERE severity IN ('critical','high'))::int AS severe
           FROM vulnerability WHERE tenant_id = $1`,
        [tenantId]),
      // 14-day detection trend. Generated from a date series so days with no
      // detections appear as zero rather than being absent — a gap in a trend
      // line reads as missing data, not as a quiet day.
      m.query(
        `SELECT to_char(d.day, 'YYYY-MM-DD') AS day,
                COALESCE(x.critical, 0)::int AS critical,
                COALESCE(x.high, 0)::int     AS high,
                COALESCE(x.medium, 0)::int   AS medium,
                COALESCE(x.low, 0)::int      AS low,
                COALESCE(x.total, 0)::int    AS total
           FROM generate_series(
                  (now() AT TIME ZONE 'UTC')::date - interval '13 days',
                  (now() AT TIME ZONE 'UTC')::date, interval '1 day') AS d(day)
           LEFT JOIN (
             SELECT date_trunc('day', detected_at)::date AS day,
                    COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
                    COUNT(*) FILTER (WHERE severity = 'high')     AS high,
                    COUNT(*) FILTER (WHERE severity = 'medium')   AS medium,
                    COUNT(*) FILTER (WHERE severity = 'low')      AS low,
                    COUNT(*) AS total
               FROM detection
              WHERE tenant_id = $1 AND detected_at >= now() - interval '14 days'
              GROUP BY 1
           ) x ON x.day = d.day
          ORDER BY d.day`,
        [tenantId]),
      m.query(
        `SELECT mitre_technique AS technique, mitre_tactic AS tactic,
                COUNT(*)::int AS detections,
                COUNT(DISTINCT device_id)::int AS endpoints
           FROM detection
          WHERE tenant_id = $1 AND mitre_technique IS NOT NULL
          GROUP BY mitre_technique, mitre_tactic
          ORDER BY detections DESC LIMIT 10`,
        [tenantId]),
      m.query(
        `SELECT d.device_id, e.hostname, e.business_criticality,
                COUNT(*)::int AS detections,
                COUNT(*) FILTER (WHERE d.severity IN ('critical','high'))::int AS severe,
                MAX(d.detected_at) AS last_detection
           FROM detection d
           LEFT JOIN endpoint e
             ON e.device_id = d.device_id AND e.tenant_id = d.tenant_id
          WHERE d.tenant_id = $1
          GROUP BY d.device_id, e.hostname, e.business_criticality
          ORDER BY severe DESC, detections DESC LIMIT 10`,
        [tenantId]),
      m.query(
        `SELECT d.detection_key, d.name, d.severity, d.technique,
                d.mitre_technique, d.mitre_tactic, d.confidence, d.status,
                d.actionable, d.detected_at, d.device_id, e.hostname
           FROM detection d
           LEFT JOIN endpoint e
             ON e.device_id = d.device_id AND e.tenant_id = d.tenant_id
          WHERE d.tenant_id = $1
          ORDER BY d.detected_at DESC LIMIT 20`,
        [tenantId]),
      this.malware.summary(principal),
      this.wazuhStatus(),
    ]);

    const totalEndpoints = endpointRows.reduce((t: number, r: any) => t + Number(r.count), 0);
    const retired = endpointRows
      .filter((r: any) => ['retired', 'stale'].includes(r.state))
      .reduce((t: number, r: any) => t + Number(r.count), 0);
    // `device_agent.status` is 'active' | 'silent' | 'revoked'. A silent agent
    // is the strongest tamper signal available without OS-enforced anti-tamper,
    // so it is counted as a finding rather than folded into "healthy".
    const silentAgents = agentRows
      .filter((r: any) => r.status === 'silent')
      .reduce((t: number, r: any) => t + Number(r.count), 0);

    const openDetections = detectionRows
      .filter((r: any) => ['new', 'triaged', 'investigating'].includes(r.status));
    const activeThreats = openDetections
      .filter((r: any) => ['critical', 'high'].includes(r.severity))
      .reduce((t: number, r: any) => t + Number(r.count), 0);
    const openIncidents = alertRows
      .filter((r: any) => ['new', 'acknowledged', 'investigating'].includes(r.status))
      .reduce((t: number, r: any) => t + Number(r.count), 0);

    const criticalEndpoints = topEndpointRows
      .filter((r: any) => Number(r.severe) > 0).length;

    return {
      summary: {
        totalEndpoints,
        // Healthy = enrolled, not stale/retired, and its agent is reporting.
        healthy: Math.max(totalEndpoints - retired - silentAgents, 0),
        // NULL, not 0, when Wazuh cannot be reached — the UI must say so.
        disconnected: wazuhStatus ? wazuhStatus.disconnected : null,
        critical: criticalEndpoints,
        highRisk: endpointRows
          .filter((r: any) => ['UNRESOLVED', 'LOW'].includes(r.band))
          .reduce((t: number, r: any) => t + Number(r.count), 0),
        activeThreats,
        openIncidents,
        vulnerableEndpoints: Number(vulnRows?.[0]?.vulnerable_endpoints ?? 0),
        silentAgents,
        malwareDetections: malwareSummary.infected,
        malwareScanErrors: malwareSummary.errored,
      },

      detectionTrend: trendRows,
      threatSeverity: detectionRows,
      topTechniques: techniqueRows,
      topAffectedEndpoints: topEndpointRows,
      recentDetections,

      malware: {
        ...malwareSummary,
        // Repeated at every surface that shows a malware number.
        label: 'Open-source malware prevention (signature-based)',
      },

      capability: {
        edr: assessEdr(),
        prevention: assessPrevention(),
      },

      responseCapability: this.edr.capabilityReport(),

      dataState: {
        endpoints: totalEndpoints ? 'LIVE' : 'NO DATA',
        detections: recentDetections.length ? 'LIVE' : 'NO DATA',
        wazuh: wazuhStatus ? 'LIVE' : 'UNAVAILABLE',
        malware: malwareSummary.breakdown.length ? 'LIVE' : 'NO DATA',
      },
      wazuh: wazuhStatus,
      wazuhNote: wazuhStatus ? null
        : 'The Wazuh manager did not answer. Agent connection counts are unavailable — this is NOT '
          + 'a report that zero agents are connected.',
    };
  }

  /** Fleet-wide Wazuh agent status, or null when the manager is unreachable. */
  private async wazuhStatus() {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) return null;
    return wazuh.getAgentStatus();
  }

  /**
   * Wazuh agent inventory, joined to SecurityIQ endpoint identity.
   *
   * The join is on the `WAZUH-<id>` device key the connector already mints, so
   * this reuses the existing identity resolution rather than inventing a second
   * one keyed on hostname.
   */
  async agents(principal: Principal) {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) {
      return { items: [], dataState: 'UNAVAILABLE',
        note: 'No Wazuh connector is registered.' };
    }

    const agents = await wazuh.getAgents({ limit: 1000 });
    if (!agents.length) {
      return { items: [], dataState: 'UNAVAILABLE',
        note: 'Wazuh returned no agents. Either none are enrolled or the manager is unreachable — '
          + 'check Integration health to tell which.' };
    }

    const endpoints = await this.ctx.manager.query(
      `SELECT device_id, hostname, identity_confidence, confidence_band,
              business_criticality, last_seen_at
         FROM endpoint WHERE tenant_id = $1`,
      [principal.tenantId],
    );
    const byKey = new Map(endpoints.map((e: any) => [e.device_id, e]));

    return {
      items: agents.map((a: any) => {
        const endpoint = byKey.get(`WAZUH-${a.id}`) ?? null;
        return {
          agentId: a.id,
          name: a.name,
          ip: a.ip,
          status: a.status,
          version: a.version ?? null,
          os: a.os?.name ? `${a.os.name} ${a.os.version ?? ''}`.trim() : null,
          platform: a.os?.platform ?? null,
          lastKeepAlive: a.lastKeepAlive ?? null,
          dateAdd: a.dateAdd ?? null,
          groups: a.group ?? [],
          deviceId: endpoint ? (endpoint as any).device_id : null,
          identityConfidence: endpoint ? (endpoint as any).identity_confidence : null,
          confidenceBand: endpoint ? (endpoint as any).confidence_band : null,
          businessCriticality: endpoint ? (endpoint as any).business_criticality : null,
          // A Wazuh agent with no SecurityIQ endpoint has not been ingested yet.
          resolved: !!endpoint,
        };
      }),
      dataState: 'LIVE',
      note: null,
    };
  }

  /** The paired capability indicators (Phase 12). */
  capability() {
    return {
      edr: assessEdr(),
      prevention: assessPrevention(),
      statement:
        'SecurityIQ integrates open-source endpoint-security technologies to provide substantial EDR, '
        + 'detection, investigation and response capabilities, while next-generation ML-based '
        + 'prevention and advanced exploit prevention remain partially covered.',
      disclaimer:
        'SecurityIQ is NOT CrowdStrike Falcon and does not claim equivalence with it.',
    };
  }
}
