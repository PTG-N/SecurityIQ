import { Injectable, NotFoundException } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Alert, Detection, Endpoint, IdentityPrincipal, Location } from '../../entities';
import {
  AGENT_STATUSES, AGENT_STATUS_COUNTS_SQL, AGENT_STATUS_CTE, AgentStatus, isProtected, moduleHealth,
  statusParams, statusReason, thresholdsFromEnv,
} from './agent-status';

export interface FleetFilters {
  q?: string;
  department?: string;
  locationId?: string;
  platform?: string;
  deviceClass?: string;
  agentStatus?: string;
  ownerPrincipalId?: string;
  riskBand?: string;
  limit?: number;
  offset?: number;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

/**
 * Central endpoint and device management (§4), on the SecurityIQ agent's own
 * records only (decision 13): enrolment and revocation from `device_agent`,
 * liveness, module health and isolation from `agent_heartbeat`, the device
 * itself from the `endpoint` row the agent's posture report keeps.
 *
 * ── ONE RULE GOVERNS EVERY COUNT ─────────────────────────────────────────────
 * A device-management console must never render a number it cannot
 * substantiate. A device without an enrolled agent is `no_agent`; its absence
 * of findings is absence of visibility, not evidence of health.
 */
@Injectable()
export class EndpointManagementService {
  constructor(private readonly ctx: TenantContext) {}

  /** The fleet dashboard (§4). */
  async overview(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;
    const t = thresholdsFromEnv();
    const p = statusParams(tenantId, t);

    const [employees, statusRows, platformRows, deviceClassRows, departmentRows, riskRows, versionRows, degradedRows] = await Promise.all([
      m.query(
        `SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status = 'active')::int AS active
           FROM identity_principal WHERE tenant_id = $1 AND principal_type = 'user'`, [tenantId]),
      m.query(AGENT_STATUS_COUNTS_SQL, p),
      m.query(`${AGENT_STATUS_CTE} SELECT platform, COUNT(*)::int AS count FROM fleet GROUP BY platform ORDER BY count DESC`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT device_class, COUNT(*)::int AS count FROM fleet GROUP BY device_class ORDER BY count DESC`, p),
      m.query(
        `${AGENT_STATUS_CTE}
         SELECT COALESCE(ip.department, f.business_unit, 'Unassigned') AS department,
                COUNT(*)::int AS devices,
                COUNT(*) FILTER (WHERE f.has_agent AND f.agent_status <> 'revoked')::int AS with_agent
           FROM fleet f LEFT JOIN identity_principal ip ON ip.id = f.owner_principal_id
          GROUP BY 1 ORDER BY devices DESC LIMIT 20`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT confidence_band AS band, COUNT(*)::int AS count FROM fleet GROUP BY confidence_band`, p),
      m.query(
        `SELECT agent_version AS version, COUNT(*)::int AS devices FROM device_agent
          WHERE tenant_id = $1 AND status <> 'revoked' GROUP BY 1 ORDER BY 2 DESC LIMIT 50`, [tenantId]),
      m.query(`${AGENT_STATUS_CTE} SELECT COUNT(*)::int AS c FROM fleet WHERE online AND agent_status <> 'revoked' AND modules_not_healthy > 0`, p),
    ]);

    const by = (s: AgentStatus) => Number(statusRows.find((r: any) => r.agent_status === s)?.count ?? 0);
    const totalDevices = statusRows.reduce((n: number, r: any) => n + Number(r.count), 0);
    const protectedDevices = AGENT_STATUSES.filter((s) => isProtected(s)).reduce((n, s) => n + by(s), 0);
    const atRisk = riskRows.filter((r: any) => ['UNRESOLVED', 'WEAK'].includes(r.band)).reduce((n: number, r: any) => n + Number(r.count), 0);

    return {
      summary: {
        employees: Number(employees?.[0]?.total ?? 0),
        activeEmployees: Number(employees?.[0]?.active ?? 0),
        totalDevices,
        withAgent: totalDevices - by('no_agent'),
        noAgent: by('no_agent'),
        healthy: by('healthy'),
        offline: by('offline'),
        outdated: by('outdated'),
        revoked: by('revoked'),
        isolated: by('isolated'),
        modulesDegraded: Number(degradedRows?.[0]?.c ?? 0),
        atRiskDevices: atRisk,
        coveragePercent: totalDevices ? Math.round((protectedDevices / totalDevices) * 1000) / 10 : null,
      },
      byAgentStatus: AGENT_STATUSES.map((s) => ({ status: s, count: by(s) })),
      byPlatform: platformRows,
      byDeviceClass: deviceClassRows,
      byDepartment: departmentRows,
      byRiskBand: riskRows,
      agentVersions: versionRows,
      thresholds: this.thresholdView(t),
      dataState: {
        employees: Number(employees?.[0]?.total ?? 0) ? 'LIVE' : 'NO DATA',
        devices: totalDevices ? 'LIVE' : 'NO DATA',
      },
      source: 'SecurityIQ agent: device_agent, agent_heartbeat and the agent\'s posture reports.',
    };
  }

  private thresholdView(t = thresholdsFromEnv()) {
    return {
      offlineAfterMinutes: t.offlineAfterMinutes,
      minimumAgentVersion: t.minimumAgentVersion || null,
      minimumVersionConfigured: !!t.minimumAgentVersion,
      note: t.minimumVersionInvalid
        ? `ENDPOINT_MIN_AGENT_VERSION ("${t.minimumVersionInvalid}") is not a dotted version number, so version compliance is NOT being checked.`
        : t.minimumAgentVersion ? null
          : 'No minimum agent version is configured (ENDPOINT_MIN_AGENT_VERSION), so version compliance is NOT being checked. This is unmeasured, not compliant.',
    };
  }

  /**
   * The endpoint table (§4): Employee | Device | OS | Agent status | Last heartbeat | Risk.
   * Paged and capped; every filter is a bind parameter.
   */
  async list(principal: Principal, filters: FleetFilters = {}) {
    const limit = Math.min(Math.max(Number(filters.limit) || 50, 1), 200);
    const offset = Math.max(Number(filters.offset) || 0, 0);
    const t = thresholdsFromEnv();
    const status = str(filters.agentStatus, 32);
    const loc = str(filters.locationId, 64);
    const owner = str(filters.ownerPrincipalId, 64);

    const params: unknown[] = [...statusParams(principal.tenantId, t)];
    const where: string[] = [];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replace(/\?/g, `$${params.length}`)); };

    const q = str(filters.q);
    if (q) add(`(f.hostname ILIKE '%' || ? || '%' OR f.device_id ILIKE '%' || ? || '%' OR f.primary_owner ILIKE '%' || ? || '%' OR p.display_name ILIKE '%' || ? || '%' OR p.email ILIKE '%' || ? || '%')`, q);
    if (str(filters.department)) add('(p.department = ? OR f.business_unit = ?)', str(filters.department));
    if (loc && UUID_RE.test(loc)) add('f.location_id = ?::uuid', loc);
    if (str(filters.platform)) add('f.platform = ?', str(filters.platform));
    if (str(filters.deviceClass)) add('f.device_class = ?', str(filters.deviceClass));
    if (status && (AGENT_STATUSES as readonly string[]).includes(status)) add('f.agent_status = ?', status);
    if (owner && UUID_RE.test(owner)) add('f.owner_principal_id = ?::uuid', owner);
    if (str(filters.riskBand)) add('f.confidence_band = ?', str(filters.riskBand));

    params.push(limit, offset);
    const rows = await this.ctx.manager.query(
      `${AGENT_STATUS_CTE}
       SELECT f.device_id AS "deviceId", f.hostname, f.platform, f.os_version AS "osVersion",
              f.device_class AS "deviceClass", f.agent_status AS "agentStatus", f.agent_version AS "agentVersion",
              f.heartbeat_at AS "lastHeartbeatAt", f.enrolled_at AS "enrolledAt", f.device_group AS "deviceGroup",
              f.isolated, f.modules_not_healthy AS "modulesNotHealthy",
              f.identity_confidence AS "identityConfidence", f.confidence_band AS "confidenceBand",
              f.business_criticality AS "businessCriticality", f.business_unit AS "businessUnit",
              f.ip_address AS "ipAddress", f.last_seen_at AS "lastSeenAt",
              p.id AS "ownerPrincipalId", p.display_name AS "ownerName", p.email AS "ownerEmail",
              p.department AS "ownerDepartment", l.name AS "locationName",
              count(*) OVER () AS total
         FROM fleet f
         LEFT JOIN identity_principal p ON p.id = f.owner_principal_id
         LEFT JOIN location l ON l.id = f.location_id
        ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
        ORDER BY f.hostname NULLS LAST, f.device_id
        LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    const total = rows.length ? Number(rows[0].total) : 0;

    return {
      items: rows.map(({ total: _t, ...r }: any) => ({
        ...r,
        modulesNotHealthy: Number(r.modulesNotHealthy ?? 0),
        protected: isProtected(r.agentStatus),
        ownerResolved: !!r.ownerPrincipalId,
      })),
      total, limit, offset,
      thresholds: this.thresholdView(t),
      dataState: total ? 'LIVE' : 'NO DATA',
    };
  }

  /** Endpoint detail (§4): employee, device, agent, module health, posture failures, findings. */
  async detail(principal: Principal, deviceId: string) {
    const m = this.ctx.manager;
    const tenantId = principal.tenantId;
    const t = thresholdsFromEnv();

    const [row] = await m.query(`${AGENT_STATUS_CTE} SELECT * FROM fleet WHERE device_id = $4`, [...statusParams(tenantId, t), deviceId]);
    if (!row) {
      throw new NotFoundException({
        type: 'https://securityiq/errors/unknown-endpoint',
        title: 'Endpoint not found', status: 404,
        detail: `No endpoint or enrolled agent '${String(deviceId).slice(0, 64)}' in this tenant.`,
      });
    }
    const endpoint = row.has_endpoint ? await m.findOne(Endpoint, { where: { tenantId, deviceId } }) : null;

    const [owner, location, detections, agentDetections, alerts, postureFailures, siblings] = await Promise.all([
      row.owner_principal_id ? m.findOne(IdentityPrincipal, { where: { tenantId, id: row.owner_principal_id } }) : null,
      row.location_id ? m.findOne(Location, { where: { tenantId, id: row.location_id } }) : null,
      m.find(Detection, { where: { tenantId, deviceId }, order: { detectedAt: 'DESC' }, take: 25 }),
      m.query(
        `SELECT event_key AS "eventKey", event_type AS "eventType", severity, occurred_at AS "occurredAt",
                rule_id AS "ruleId", rule_description AS "ruleDescription", file_path AS "filePath",
                mitre_technique AS "mitreTechnique", response_status AS "responseStatus"
           FROM security_event
          WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type IN ('detection', 'response_action')
          ORDER BY occurred_at DESC LIMIT 25`, [tenantId, deviceId]),
      m.find(Alert, { where: { tenantId, deviceId }, order: { lastSeenAt: 'DESC' }, take: 25 }),
      m.query(
        `SELECT DISTINCT ON (rule_id) rule_id AS "ruleId", name, severity, domain, state, reason, evaluated_at AS "evaluatedAt"
           FROM rule_result WHERE tenant_id = $1 AND device_id = $2
          ORDER BY rule_id, evaluated_at DESC`, [tenantId, deviceId]),
      row.owner_principal_id
        ? m.find(Endpoint, { where: { tenantId, ownerPrincipalId: row.owner_principal_id }, take: 25 })
        : Promise.resolve([] as Endpoint[]),
    ]);

    const status = row.agent_status as AgentStatus;
    return {
      employee: owner
        ? { principalId: owner.id, displayName: owner.displayName, email: owner.email, department: owner.department, groups: owner.groups, status: owner.status }
        : null,
      employeeNote: owner ? null
        : row.primary_owner
          ? `This device records an owner as free text ("${row.primary_owner}") but is not linked to a directory principal. Ownership is not resolvable.`
          : 'No owner is recorded for this device.',

      device: {
        deviceId: row.device_id, hostname: row.hostname, platform: row.platform, osVersion: row.os_version,
        deviceClass: row.device_class, serial: endpoint?.serial ?? null, ipAddress: row.ip_address,
        macAddress: endpoint?.macAddress ?? null, networkZone: endpoint?.networkZone ?? null,
        businessUnit: row.business_unit, businessCriticality: row.business_criticality,
        dataClassification: endpoint?.dataClassification ?? null, tags: endpoint?.tags ?? [],
        location: location ? { id: location.id, name: location.name, country: location.country } : null,
        firstSeenAt: endpoint?.firstSeenAt ?? null, lastSeenAt: row.last_seen_at,
      },

      management: {
        agentStatus: status,
        reason: statusReason(status, t, row.agent_version),
        protected: isProtected(status),
        thresholds: this.thresholdView(t),
      },

      agent: row.has_agent
        ? {
          agentVersion: row.agent_version, recordStatus: row.agent_record_status, keyBackend: row.key_backend,
          deviceGroup: row.device_group, enrolledAt: row.enrolled_at, lastHeartbeatAt: row.heartbeat_at,
          isolated: row.isolated === true, isolationSource: row.isolation_source ?? null,
          isolatedSince: row.isolated_since ?? null, isolationMethod: row.isolation_method ?? null,
          cpuPercent: row.cpu_percent === null || row.cpu_percent === undefined ? null : Number(row.cpu_percent),
          rssBytes: row.rss_bytes === null || row.rss_bytes === undefined ? null : Number(row.rss_bytes),
          policyVersionApplied: row.policy_version_applied === null || row.policy_version_applied === undefined ? null : String(row.policy_version_applied),
          moduleHealth: moduleHealth(row.module_health),
        }
        : null,
      agentNote: row.has_agent ? null : statusReason('no_agent', t),

      posture: {
        identityConfidence: row.identity_confidence, confidenceBand: row.confidence_band,
        identityState: row.identity_state, complianceSummary: endpoint?.complianceSummary ?? null,
        failures: postureFailures.filter((r: any) => r.state === 'fail' || r.state === 'error'),
        rulesEvaluated: postureFailures.length,
      },

      detections, agentDetections, alerts,

      otherDevicesForEmployee: siblings
        .filter((s) => s.deviceId !== row.device_id)
        .map((s) => ({ deviceId: s.deviceId, hostname: s.hostname, deviceClass: s.deviceClass, platform: s.platform })),

      dataState: 'LIVE',
    };
  }

  /**
   * Fleet anomalies (§6): what an operator must go and fix. Each category is a
   * separate query because each has a different owner: a missing agent is a
   * deployment task, a degraded module is an agent-health task.
   */
  async anomalies(principal: Principal) {
    const t = thresholdsFromEnv();
    const p = statusParams(principal.tenantId, t);
    const m = this.ctx.manager;
    const cols = `device_id AS "deviceId", hostname, platform, agent_version AS "agentVersion",
                  heartbeat_at AS "lastHeartbeatAt", enrolled_at AS "enrolledAt"`;

    const [noAgent, offline, outdated, revoked, isolated, degraded, neverReported, duplicates] = await Promise.all([
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols}, device_class AS "deviceClass", business_unit AS "businessUnit", last_seen_at AS "lastSeenAt"
                 FROM fleet WHERE agent_status = 'no_agent' AND coalesce(identity_state, '') <> 'retired' ORDER BY hostname LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols} FROM fleet WHERE agent_status = 'offline' AND heartbeat_at IS NOT NULL ORDER BY heartbeat_at LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols} FROM fleet WHERE agent_status = 'outdated' ORDER BY hostname LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols} FROM fleet WHERE agent_status = 'revoked' ORDER BY hostname LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols}, isolated_since AS "isolatedSince", isolation_method AS "isolationMethod"
                 FROM fleet WHERE agent_status = 'isolated' ORDER BY hostname LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols}, module_health AS "moduleHealth" FROM fleet
                WHERE online AND agent_status <> 'revoked' AND modules_not_healthy > 0 ORDER BY hostname LIMIT 200`, p),
      m.query(`${AGENT_STATUS_CTE} SELECT ${cols} FROM fleet WHERE has_agent AND agent_status <> 'revoked' AND heartbeat_at IS NULL ORDER BY enrolled_at LIMIT 200`, p),
      // One machine enrolled twice (e.g. a reinstall that minted a new device id).
      m.query(
        `SELECT lower(hostname) AS hostname, COUNT(*)::int AS count,
                array_agg(device_id ORDER BY enrolled_at) AS "deviceIds"
           FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked'
          GROUP BY lower(hostname) HAVING COUNT(*) > 1 ORDER BY count DESC LIMIT 100`, [principal.tenantId]),
    ]);

    return {
      missingAgents: {
        count: noAgent.length, items: noAgent,
        meaning: 'Devices in the inventory with no enrolled SecurityIQ agent. They are unprotected, and their absence of findings is absence of visibility, not evidence of health.',
      },
      offlineAgents: {
        count: offline.length, items: offline,
        meaning: `No heartbeat within ${t.offlineAfterMinutes} minutes. Treat sustained silence as a tamper signal, not only as an outage.`,
      },
      outdatedAgents: {
        count: outdated.length, items: outdated, configured: !!t.minimumAgentVersion,
        meaning: t.minimumAgentVersion
          ? `Agent version below the required minimum ${t.minimumAgentVersion}.`
          : this.thresholdView(t).note,
      },
      revokedAgents: {
        count: revoked.length, items: revoked,
        meaning: 'Revoked deliberately; these devices cannot connect or re-enrol. Retire the device or enrol it again with a new identity.',
      },
      isolatedAgents: {
        count: isolated.length, items: isolated,
        meaning: 'Network isolation in force. Release it from the device page once the investigation allows.',
      },
      degradedModules: {
        count: degraded.length,
        items: degraded.map((r: any) => ({ ...r, moduleHealth: moduleHealth(r.moduleHealth).filter((x) => !['healthy', 'disabled', 'unsupported'].includes(x.state)) })),
        meaning: 'Online agents with at least one module reporting degraded, failed or another non-healthy state.',
      },
      neverReported: {
        count: neverReported.length, items: neverReported,
        meaning: 'Enrolled but no heartbeat has ever arrived. Usually an installation or network problem, not an outage.',
      },
      duplicateAgents: {
        count: duplicates.length, items: duplicates,
        meaning: 'One hostname enrolled under more than one device id, usually a reinstall. Revoke the stale enrolment.',
      },
    };
  }
}
