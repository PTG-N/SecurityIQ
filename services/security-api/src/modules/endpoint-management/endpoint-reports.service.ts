import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AGENT_STATUS_CTE, compareVersions, statusParams, thresholdsFromEnv } from './agent-status';

const pct = (n: number, d: number) => (d ? Math.round((n / d) * 1000) / 10 : null);

/**
 * The endpoint report set (§10), on the SecurityIQ agent's records
 * (agent-status.ts; decision 13).
 *
 * Every report carries a `meaning` line. A coverage number without a stated
 * denominator is a number somebody will quote in a board pack having guessed
 * what it counts.
 */
@Injectable()
export class EndpointReportsService {
  constructor(private readonly ctx: TenantContext) {}

  private params(principal: Principal) {
    const t = thresholdsFromEnv();
    return { t, p: statusParams(principal.tenantId, t) };
  }

  /** 1 — Endpoint coverage: how much of the estate carries a working agent. */
  async coverage(principal: Principal) {
    const { p } = this.params(principal);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT COALESCE(ip.department, f.business_unit, 'Unassigned') AS department,
              COUNT(*)::int AS devices,
              COUNT(*) FILTER (WHERE f.has_agent AND f.agent_status <> 'revoked')::int AS "withAgent",
              COUNT(*) FILTER (WHERE f.agent_status = 'no_agent')::int AS "noAgent",
              COUNT(*) FILTER (WHERE f.agent_status IN ('healthy', 'isolated', 'outdated'))::int AS protected
         FROM fleet f LEFT JOIN identity_principal ip ON ip.id = f.owner_principal_id
        WHERE coalesce(f.identity_state, '') <> 'retired'
        GROUP BY 1 ORDER BY devices DESC`, p);

    const totals = rows.reduce((t: any, r: any) => ({
      devices: t.devices + Number(r.devices), withAgent: t.withAgent + Number(r.withAgent),
      noAgent: t.noAgent + Number(r.noAgent), protected: t.protected + Number(r.protected),
    }), { devices: 0, withAgent: 0, noAgent: 0, protected: 0 });

    return {
      report: 'endpoint-coverage',
      rows: rows.map((r: any) => ({ ...r, coveragePercent: pct(Number(r.withAgent), Number(r.devices)) })),
      totals: { ...totals, coveragePercent: pct(totals.withAgent, totals.devices), protectedPercent: pct(totals.protected, totals.devices) },
      meaning:
        'Denominator is every non-retired device known to SecurityIQ. `withAgent` means a SecurityIQ agent is enrolled '
        + 'and not revoked; `protected` means that agent is heartbeating now (healthy, isolated or outdated).',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 2 — Device inventory. */
  async inventory(principal: Principal) {
    const { p } = this.params(principal);
    const m = this.ctx.manager;
    const [byClass, byPlatform, byOs, byLocation] = await Promise.all([
      m.query(`${AGENT_STATUS_CTE} SELECT device_class AS "deviceClass", COUNT(*)::int AS count,
                 COUNT(*) FILTER (WHERE has_agent)::int AS "withAgent" FROM fleet GROUP BY 1 ORDER BY count DESC`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT platform, COUNT(*)::int AS count,
                 COUNT(*) FILTER (WHERE has_agent)::int AS "withAgent" FROM fleet GROUP BY 1 ORDER BY count DESC`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT COALESCE(os_version, 'Unknown') AS "osVersion", platform, COUNT(*)::int AS count
                 FROM fleet GROUP BY 1, 2 ORDER BY count DESC LIMIT 50`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT COALESCE(l.name, 'Unassigned') AS location, COUNT(*)::int AS count
                 FROM fleet f LEFT JOIN location l ON l.id = f.location_id GROUP BY 1 ORDER BY count DESC LIMIT 50`, p),
    ]);
    return {
      report: 'device-inventory',
      byDeviceClass: byClass, byPlatform, byOsVersion: byOs, byLocation,
      meaning: 'Every device SecurityIQ knows about (inventory rows and enrolled agents), whether or not it carries an agent.',
      dataState: byClass.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 3 — Agent health: status, heartbeat age and module health. */
  async agentHealth(principal: Principal) {
    const { t, p } = this.params(principal);
    const m = this.ctx.manager;
    const [byStatus, age, modules] = await Promise.all([
      m.query(`${AGENT_STATUS_CTE} SELECT agent_status AS status, COUNT(*)::int AS count FROM fleet GROUP BY 1 ORDER BY count DESC`, p),
      m.query(
        `${AGENT_STATUS_CTE}
         SELECT COUNT(*) FILTER (WHERE heartbeat_at > now() - interval '1 hour')::int AS "within1h",
                COUNT(*) FILTER (WHERE heartbeat_at <= now() - interval '1 hour' AND heartbeat_at > now() - interval '1 day')::int AS "within1d",
                COUNT(*) FILTER (WHERE heartbeat_at <= now() - interval '1 day' AND heartbeat_at > now() - interval '7 days')::int AS "within7d",
                COUNT(*) FILTER (WHERE heartbeat_at <= now() - interval '7 days')::int AS "over7d",
                COUNT(*) FILTER (WHERE has_agent AND heartbeat_at IS NULL)::int AS "never"
           FROM fleet WHERE has_agent AND agent_status <> 'revoked'`, p),
      m.query(
        `${AGENT_STATUS_CTE}
         SELECT x ->> 'module' AS module,
                regexp_replace(lower(coalesce(x ->> 'state', '')), '^health_state_', '') AS state,
                COUNT(*)::int AS devices
           FROM fleet, jsonb_array_elements(fleet.module_health) x
          WHERE fleet.has_agent AND fleet.agent_status <> 'revoked' AND jsonb_typeof(x) = 'object' AND x ->> 'module' IS NOT NULL
          GROUP BY 1, 2 ORDER BY 1, 2`, p),
    ]);
    return {
      report: 'agent-health',
      byStatus, heartbeatAge: age?.[0] ?? null, moduleHealth: modules,
      offlineAfterMinutes: t.offlineAfterMinutes,
      meaning:
        `An agent is offline once ${t.offlineAfterMinutes} minutes pass with no heartbeat. Sustained silence is the strongest `
        + 'tamper signal available without OS-enforced anti-tamper, so it is reported as a finding rather than as an outage. '
        + 'Module health is as each agent last reported it.',
      dataState: byStatus.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 4 — Devices without an agent. */
  async unmanaged(principal: Principal) {
    const { p } = this.params(principal);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT f.device_id AS "deviceId", f.hostname, f.platform, f.device_class AS "deviceClass",
              COALESCE(ip.display_name, f.primary_owner) AS owner,
              COALESCE(ip.department, f.business_unit) AS department,
              f.business_criticality AS "businessCriticality", f.last_seen_at AS "lastSeenAt"
         FROM fleet f LEFT JOIN identity_principal ip ON ip.id = f.owner_principal_id
        WHERE f.agent_status = 'no_agent' AND coalesce(f.identity_state, '') <> 'retired'
        ORDER BY CASE f.business_criticality WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.hostname
        LIMIT 500`, p);
    return {
      report: 'unmanaged-devices',
      rows, count: rows.length,
      meaning: 'Devices in the inventory with no enrolled SecurityIQ agent, highest business impact first.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 5 — Offline devices. */
  async offline(principal: Principal) {
    const { t, p } = this.params(principal);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT f.device_id AS "deviceId", f.hostname, f.platform, f.agent_version AS "agentVersion",
              f.heartbeat_at AS "lastHeartbeatAt",
              COALESCE(ip.display_name, f.primary_owner) AS owner,
              COALESCE(ip.department, f.business_unit) AS department,
              EXTRACT(EPOCH FROM (now() - f.heartbeat_at))/3600 AS "hoursSilent"
         FROM fleet f LEFT JOIN identity_principal ip ON ip.id = f.owner_principal_id
        WHERE f.agent_status = 'offline'
        ORDER BY f.heartbeat_at NULLS FIRST LIMIT 500`, p);
    return {
      report: 'offline-devices',
      rows: rows.map((r: any) => ({ ...r, hoursSilent: r.hoursSilent === null ? null : Math.round(Number(r.hoursSilent) * 10) / 10 })),
      count: rows.length,
      offlineAfterMinutes: t.offlineAfterMinutes,
      meaning: 'Longest-silent first. An empty heartbeat time means nothing has ever been received.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 6 — Agent version compliance. */
  async versionCompliance(principal: Principal) {
    const { t, p } = this.params(principal);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT COALESCE(agent_version, 'Unknown') AS version, COUNT(*)::int AS count,
              COUNT(*) FILTER (WHERE agent_status IN ('healthy', 'isolated', 'outdated'))::int AS online,
              COUNT(*) FILTER (WHERE agent_status = 'outdated')::int AS outdated
         FROM fleet WHERE has_agent AND agent_status <> 'revoked'
        GROUP BY 1`, p);
    rows.sort((a: any, b: any) => compareVersions(b.version, a.version));
    return {
      report: 'agent-version-compliance',
      byVersion: rows,
      outdated: rows.reduce((n: number, r: any) => n + Number(r.outdated), 0),
      minimumVersion: t.minimumAgentVersion || null,
      configured: !!t.minimumAgentVersion,
      meaning: t.minimumAgentVersion
        ? `Online agents below ${t.minimumAgentVersion} are counted as outdated (offline agents are counted as offline).`
        : 'No minimum version is configured (ENDPOINT_MIN_AGENT_VERSION). Version compliance is UNMEASURED: the zero means "not checked", not "all compliant".',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** 7 — Endpoint security posture: agent detections, posture failures, missing patches. */
  async securityPosture(principal: Principal) {
    const { p } = this.params(principal);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT f.device_id AS "deviceId", f.hostname, f.platform, f.agent_status AS "agentStatus",
              f.identity_confidence AS "identityConfidence", f.confidence_band AS "confidenceBand",
              f.business_criticality AS "businessCriticality",
              COALESCE(d.detections, 0)::int AS "detections7d",
              COALESCE(d.severe, 0)::int AS "severeDetections7d",
              COALESCE(r.failing, 0)::int AS "postureFailures",
              pa.missing AS "missingPatches"
         FROM fleet f
         LEFT JOIN (
           SELECT device_id, COUNT(*) AS detections, COUNT(*) FILTER (WHERE severity IN ('critical', 'high')) AS severe
             FROM security_event
            WHERE tenant_id = $1 AND source = 'AGENT' AND event_type = 'detection' AND occurred_at >= now() - interval '7 days'
            GROUP BY device_id
         ) d ON d.device_id = f.device_id
         LEFT JOIN (
           SELECT device_id, COUNT(*) FILTER (WHERE state IN ('fail', 'error')) AS failing
             FROM (SELECT DISTINCT ON (device_id, rule_id) device_id, state FROM rule_result
                    WHERE tenant_id = $1 ORDER BY device_id, rule_id, evaluated_at DESC) x
            GROUP BY device_id
         ) r ON r.device_id = f.device_id
         LEFT JOIN LATERAL (
           SELECT CASE WHEN raw_event ->> 'missing_total' ~ '^[0-9]{1,9}$' THEN (raw_event ->> 'missing_total')::int END AS missing
             FROM security_event s
            WHERE s.tenant_id = $1 AND s.device_id = f.device_id AND s.source = 'AGENT' AND s.event_type = 'patch_status'
              AND s.raw_event ->> 'kind' = 'assessment'
            ORDER BY s.occurred_at DESC LIMIT 1
         ) pa ON true
        WHERE coalesce(f.identity_state, '') <> 'retired'
        ORDER BY "severeDetections7d" DESC, "postureFailures" DESC, f.hostname
        LIMIT 500`, p);
    return {
      report: 'endpoint-security-posture',
      rows, count: rows.length,
      meaning:
        'Agent detections (last 7 days), failing posture rules and missing OS patches per device. A device with no agent '
        + 'shows zero because nothing is looking at it; read those rows with its agent status. An empty patch count means '
        + 'no patch assessment has arrived.',
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** The catalogue, so the UI does not hard-code report keys. */
  catalogue() {
    return {
      items: [
        { key: 'coverage', name: 'Endpoint Coverage', description: 'Devices with and without a SecurityIQ agent, by department.' },
        { key: 'inventory', name: 'Device Inventory', description: 'All devices by class, platform, OS and location.' },
        { key: 'agent-health', name: 'Agent Health', description: 'Agent status, heartbeat age and module health.' },
        { key: 'unmanaged', name: 'Devices Without an Agent', description: 'Inventory devices with no enrolled agent, by business impact.' },
        { key: 'offline', name: 'Offline Devices', description: 'Enrolled agents that have stopped heartbeating.' },
        { key: 'version-compliance', name: 'Agent Version Compliance', description: 'Agent versions against the configured minimum.' },
        { key: 'security-posture', name: 'Endpoint Security Posture', description: 'Agent detections, posture failures and missing patches per device.' },
      ],
    };
  }
}
