import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { thresholdsFromEnv } from './agent-lifecycle';

/**
 * The endpoint report set (§10).
 *
 * Follows the existing `ReportingService` shape — parameterised SQL rollups
 * through the tenant-bound manager, returning plain rows. No new reporting
 * engine, no new export pipeline.
 *
 * Every report carries a `meaning` line. A coverage number without a stated
 * denominator is a number somebody will quote in a board pack having guessed
 * what it counts.
 */
@Injectable()
export class EndpointReportsService {
  constructor(private readonly ctx: TenantContext) {}

  /** 1 — Endpoint coverage: how much of the estate is actually protected. */
  async coverage(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT COALESCE(p.department, e.business_unit, 'Unassigned') AS department,
              COUNT(*)::int AS devices,
              COUNT(*) FILTER (WHERE e.management_state = 'managed')::int AS managed,
              COUNT(*) FILTER (WHERE e.management_state = 'unmanaged')::int AS unmanaged,
              COUNT(*) FILTER (WHERE e.management_state = 'unknown')::int AS unassessed,
              COUNT(*) FILTER (WHERE e.agent_lifecycle_state = 'ACTIVE')::int AS protected
         FROM endpoint e
         LEFT JOIN identity_principal p ON p.id = e.owner_principal_id
        WHERE e.tenant_id = $1 AND e.identity_state <> 'retired'
        GROUP BY 1 ORDER BY devices DESC`,
      [principal.tenantId],
    );

    const totals = rows.reduce(
      (t: any, r: any) => ({
        devices: t.devices + Number(r.devices),
        managed: t.managed + Number(r.managed),
        unmanaged: t.unmanaged + Number(r.unmanaged),
        unassessed: t.unassessed + Number(r.unassessed),
        protected: t.protected + Number(r.protected),
      }),
      { devices: 0, managed: 0, unmanaged: 0, unassessed: 0, protected: 0 },
    );

    return {
      report: 'endpoint-coverage',
      rows: rows.map((r: any) => ({
        ...r,
        coveragePercent: Number(r.devices)
          ? Math.round((Number(r.managed) / Number(r.devices)) * 1000) / 10
          : null,
      })),
      totals: {
        ...totals,
        coveragePercent: totals.devices
          ? Math.round((totals.managed / totals.devices) * 1000) / 10
          : null,
        // Coverage and protection are different questions: an endpoint can be
        // managed and still be offline, in which case it is covered on paper
        // and unprotected in fact.
        protectedPercent: totals.devices
          ? Math.round((totals.protected / totals.devices) * 1000) / 10
          : null,
      },
      meaning:
        'Denominator is every non-retired device known to SecurityIQ, not only those with an '
        + 'agent. `managed` means an agent is enrolled; `protected` means that agent is currently '
        + 'reporting. Unassessed devices are excluded from neither and counted separately.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 2 — Device inventory. */
  async inventory(principal: Principal) {
    const [byClass, byPlatform, byOs, byLocation] = await Promise.all([
      this.ctx.manager.query(
        `SELECT device_class AS "deviceClass", COUNT(*)::int AS count,
                COUNT(*) FILTER (WHERE management_state = 'managed')::int AS managed
           FROM endpoint WHERE tenant_id = $1 GROUP BY 1 ORDER BY count DESC`,
        [principal.tenantId]),
      this.ctx.manager.query(
        `SELECT platform, COUNT(*)::int AS count,
                COUNT(*) FILTER (WHERE management_state = 'managed')::int AS managed
           FROM endpoint WHERE tenant_id = $1 GROUP BY 1 ORDER BY count DESC`,
        [principal.tenantId]),
      this.ctx.manager.query(
        `SELECT COALESCE(os_version, 'Unknown') AS "osVersion", platform, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY 1, 2 ORDER BY count DESC LIMIT 50`,
        [principal.tenantId]),
      this.ctx.manager.query(
        `SELECT COALESCE(l.name, 'Unassigned') AS location, COUNT(*)::int AS count
           FROM endpoint e LEFT JOIN location l ON l.id = e.location_id
          WHERE e.tenant_id = $1 GROUP BY 1 ORDER BY count DESC LIMIT 50`,
        [principal.tenantId]),
    ]);

    return {
      report: 'device-inventory',
      byDeviceClass: byClass, byPlatform, byOsVersion: byOs, byLocation,
      meaning: 'Every device SecurityIQ knows about, whether or not it carries an agent.',
      dataState: byClass.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 3 — Agent health. */
  async agentHealth(principal: Principal) {
    const thresholds = thresholdsFromEnv();
    const [byState, silence] = await Promise.all([
      this.ctx.manager.query(
        `SELECT COALESCE(agent_lifecycle_state, 'NO_AGENT') AS state,
                COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY 1 ORDER BY count DESC`,
        [principal.tenantId]),
      this.ctx.manager.query(
        `SELECT
           COUNT(*) FILTER (WHERE wazuh_last_keepalive > now() - interval '1 hour')::int  AS "within1h",
           COUNT(*) FILTER (WHERE wazuh_last_keepalive <= now() - interval '1 hour'
                              AND wazuh_last_keepalive > now() - interval '1 day')::int   AS "within1d",
           COUNT(*) FILTER (WHERE wazuh_last_keepalive <= now() - interval '1 day'
                              AND wazuh_last_keepalive > now() - interval '7 days')::int  AS "within7d",
           COUNT(*) FILTER (WHERE wazuh_last_keepalive <= now() - interval '7 days')::int AS "over7d",
           COUNT(*) FILTER (WHERE wazuh_agent_id IS NOT NULL
                              AND wazuh_last_keepalive IS NULL)::int                      AS "never"
         FROM endpoint WHERE tenant_id = $1`,
        [principal.tenantId]),
    ]);

    return {
      report: 'agent-health',
      byLifecycleState: byState,
      heartbeatAge: silence?.[0] ?? null,
      offlineAfterMinutes: thresholds.offlineAfterMinutes,
      meaning:
        `An agent is OFFLINE once ${thresholds.offlineAfterMinutes} minutes pass with no heartbeat. `
        + 'Sustained silence is the strongest tamper signal available without OS-enforced '
        + 'anti-tamper, so it is reported as a finding rather than as an outage.',
      dataState: byState.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 4 — Unmanaged devices. */
  async unmanaged(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT e.device_id AS "deviceId", e.hostname, e.platform,
              e.device_class AS "deviceClass", e.management_state AS "managementState",
              COALESCE(p.display_name, e.primary_owner) AS owner,
              COALESCE(p.department, e.business_unit) AS department,
              e.business_criticality AS "businessCriticality",
              e.data_classification AS "dataClassification",
              e.last_seen_at AS "lastSeenAt"
         FROM endpoint e
         LEFT JOIN identity_principal p ON p.id = e.owner_principal_id
        WHERE e.tenant_id = $1
          AND e.management_state IN ('unmanaged','unknown')
          AND e.identity_state <> 'retired'
        ORDER BY
          -- Highest business impact first: an unmanaged device holding
          -- restricted data is a different problem from an unmanaged spare.
          CASE e.business_criticality WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
          CASE e.data_classification WHEN 'restricted' THEN 0 WHEN 'confidential' THEN 1 ELSE 2 END,
          e.hostname
        LIMIT 500`,
      [principal.tenantId],
    );

    return {
      report: 'unmanaged-devices',
      rows, count: rows.length,
      meaning:
        'Devices with no enrolled agent, ordered by business impact. `unknown` rows have never '
        + 'been assessed and are shown here as candidates, not as confirmed gaps.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 5 — Offline devices. */
  async offline(principal: Principal) {
    const thresholds = thresholdsFromEnv();
    const rows = await this.ctx.manager.query(
      `SELECT e.device_id AS "deviceId", e.hostname, e.platform,
              e.wazuh_agent_id AS "wazuhAgentId",
              e.wazuh_last_keepalive AS "lastKeepalive",
              e.agent_lifecycle_state AS "lifecycle",
              COALESCE(p.display_name, e.primary_owner) AS owner,
              COALESCE(p.department, e.business_unit) AS department,
              EXTRACT(EPOCH FROM (now() - e.wazuh_last_keepalive))/3600 AS "hoursSilent"
         FROM endpoint e
         LEFT JOIN identity_principal p ON p.id = e.owner_principal_id
        WHERE e.tenant_id = $1 AND e.agent_lifecycle_state = 'OFFLINE'
        ORDER BY e.wazuh_last_keepalive NULLS FIRST
        LIMIT 500`,
      [principal.tenantId],
    );

    return {
      report: 'offline-devices',
      rows: rows.map((r: any) => ({
        ...r,
        hoursSilent: r.hoursSilent === null ? null : Math.round(Number(r.hoursSilent) * 10) / 10,
      })),
      count: rows.length,
      offlineAfterMinutes: thresholds.offlineAfterMinutes,
      meaning: 'Longest-silent first. A NULL heartbeat means nothing has ever been received.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 6 — Agent version compliance. */
  async versionCompliance(principal: Principal) {
    const thresholds = thresholdsFromEnv();
    const rows = await this.ctx.manager.query(
      `SELECT COALESCE(wazuh_agent_version, 'Unknown') AS version,
              COUNT(*)::int AS count,
              COUNT(*) FILTER (WHERE agent_lifecycle_state = 'ACTIVE')::int AS active
         FROM endpoint
        WHERE tenant_id = $1 AND wazuh_agent_id IS NOT NULL
        GROUP BY 1 ORDER BY count DESC`,
      [principal.tenantId],
    );
    const outdated = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS count FROM endpoint
        WHERE tenant_id = $1 AND agent_lifecycle_state = 'UPGRADE_REQUIRED'`,
      [principal.tenantId],
    );

    return {
      report: 'agent-version-compliance',
      byVersion: rows,
      outdated: Number(outdated?.[0]?.count ?? 0),
      minimumVersion: thresholds.minimumWazuhVersion || null,
      // Unmeasured and compliant are different, and only one of them is good news.
      configured: !!thresholds.minimumWazuhVersion,
      meaning: thresholds.minimumWazuhVersion
        ? `Agents below ${thresholds.minimumWazuhVersion} are counted as outdated.`
        : 'No minimum version is configured (ENDPOINT_MIN_AGENT_VERSION). Version compliance is '
          + 'UNMEASURED — the zero below means "not checked", not "all compliant".',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 7 — Endpoint security posture. */
  async securityPosture(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT e.device_id AS "deviceId", e.hostname, e.platform,
              e.management_state AS "managementState",
              e.agent_lifecycle_state AS "lifecycle",
              e.identity_confidence AS "identityConfidence",
              e.confidence_band AS "confidenceBand",
              e.business_criticality AS "businessCriticality",
              COALESCE(v.critical, 0)::int AS "criticalVulns",
              COALESCE(v.high, 0)::int     AS "highVulns",
              COALESCE(d.open_detections, 0)::int AS "openDetections",
              COALESCE(a.open_alerts, 0)::int     AS "openAlerts"
         FROM endpoint e
         LEFT JOIN (
           SELECT device_id,
                  COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
                  COUNT(*) FILTER (WHERE severity = 'high')     AS high
             FROM vulnerability WHERE tenant_id = $1 GROUP BY device_id
         ) v ON v.device_id = e.device_id
         LEFT JOIN (
           SELECT device_id, COUNT(*) AS open_detections
             FROM detection
            WHERE tenant_id = $1 AND status IN ('new','triaged','investigating')
            GROUP BY device_id
         ) d ON d.device_id = e.device_id
         LEFT JOIN (
           SELECT device_id, COUNT(*) AS open_alerts
             FROM alert
            WHERE tenant_id = $1 AND status IN ('new','acknowledged','investigating')
            GROUP BY device_id
         ) a ON a.device_id = e.device_id
        WHERE e.tenant_id = $1 AND e.identity_state <> 'retired'
        ORDER BY "criticalVulns" DESC, "openDetections" DESC, e.hostname
        LIMIT 500`,
      [principal.tenantId],
    );

    return {
      report: 'endpoint-security-posture',
      rows, count: rows.length,
      meaning:
        'Findings joined onto the device inventory. An endpoint with no agent shows zero findings '
        + 'because nothing is looking at it — read those rows alongside its management state, not '
        + 'as a clean bill of health.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** The catalogue, so the UI does not hard-code report keys. */
  catalogue() {
    return {
      items: [
        { key: 'coverage', name: 'Endpoint Coverage', description: 'Managed vs unmanaged devices by department.' },
        { key: 'inventory', name: 'Device Inventory', description: 'All devices by class, platform, OS and location.' },
        { key: 'agent-health', name: 'Agent Health', description: 'Lifecycle distribution and heartbeat age.' },
        { key: 'unmanaged', name: 'Unmanaged Devices', description: 'Devices with no agent, by business impact.' },
        { key: 'offline', name: 'Offline Devices', description: 'Enrolled agents that have stopped reporting.' },
        { key: 'version-compliance', name: 'Agent Version Compliance', description: 'Agent versions against the configured minimum.' },
        { key: 'security-posture', name: 'Endpoint Security Posture', description: 'Vulnerabilities, detections and alerts per device.' },
      ],
    };
  }
}
