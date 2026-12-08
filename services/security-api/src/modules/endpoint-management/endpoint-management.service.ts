import { Injectable, NotFoundException } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import {
  Alert, Detection, DeviceAgent, Endpoint, IdentityPrincipal, Location, Vulnerability,
} from '../../entities';
import { ConnectorsService } from '../connectors/connectors.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';
import { isProtected, thresholdsFromEnv } from './agent-lifecycle';

export interface FleetFilters {
  q?: string;
  department?: string;
  locationId?: string;
  platform?: string;
  deviceClass?: string;
  managementState?: string;
  lifecycle?: string;
  ownerPrincipalId?: string;
  riskBand?: string;
  limit?: number;
  offset?: number;
}

/**
 * Central endpoint and device management (§4).
 *
 * ── ONE RULE GOVERNS EVERY COUNT ─────────────────────────────────────────────
 * A device-management console must never render a number it cannot
 * substantiate. Where Wazuh is unreachable the affected figure is `null` with a
 * matching `dataState`, so the UI can say "Wazuh unreachable" instead of
 * drawing a zero. Zero managed endpoints and cannot-reach-the-manager are
 * different facts, and conflating them is how someone concludes the fleet is
 * unprotected — or worse, that it is fine.
 */
@Injectable()
export class EndpointManagementService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly connectors: ConnectorsService,
  ) {}

  /** The fleet dashboard (§4). */
  async overview(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;

    const [
      employees, deviceRows, lifecycleRows, platformRows, deviceClassRows,
      departmentRows, riskRows, staleRows, wazuhStatus,
    ] = await Promise.all([
      m.query(
        `SELECT COUNT(*)::int AS total,
                COUNT(*) FILTER (WHERE status = 'active')::int AS active
           FROM identity_principal
          WHERE tenant_id = $1 AND principal_type = 'user'`, [tenantId]),
      m.query(
        `SELECT management_state, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY management_state`, [tenantId]),
      m.query(
        `SELECT COALESCE(agent_lifecycle_state, 'NO_AGENT') AS state, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY 1`, [tenantId]),
      m.query(
        `SELECT platform, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY platform ORDER BY count DESC`, [tenantId]),
      m.query(
        `SELECT device_class, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY device_class ORDER BY count DESC`, [tenantId]),
      m.query(
        `SELECT COALESCE(p.department, e.business_unit, 'Unassigned') AS department,
                COUNT(*)::int AS devices,
                COUNT(*) FILTER (WHERE e.management_state = 'managed')::int AS managed
           FROM endpoint e
           LEFT JOIN identity_principal p ON p.id = e.owner_principal_id
          WHERE e.tenant_id = $1
          GROUP BY 1 ORDER BY devices DESC LIMIT 20`, [tenantId]),
      m.query(
        `SELECT confidence_band AS band, COUNT(*)::int AS count
           FROM endpoint WHERE tenant_id = $1 GROUP BY confidence_band`, [tenantId]),
      // How stale is the projection? NULL sync time means never synced.
      m.query(
        `SELECT COUNT(*) FILTER (WHERE wazuh_synced_at IS NULL)::int AS never_synced,
                MAX(wazuh_synced_at) AS last_sync
           FROM endpoint WHERE tenant_id = $1`, [tenantId]),
      this.wazuhStatus(),
    ]);

    const byState = (s: string) =>
      Number(deviceRows.find((r: any) => r.management_state === s)?.count ?? 0);
    const byLifecycle = (s: string) =>
      Number(lifecycleRows.find((r: any) => r.state === s)?.count ?? 0);

    const totalDevices = deviceRows.reduce((t: number, r: any) => t + Number(r.count), 0);
    const managed = byState('managed');
    const unmanaged = byState('unmanaged');
    const unknown = byState('unknown');

    const healthy = byLifecycle('ACTIVE');
    const offline = byLifecycle('OFFLINE');
    const upgradeRequired = byLifecycle('UPGRADE_REQUIRED');
    const enrolling = byLifecycle('ENROLL');
    const disabled = byLifecycle('DISABLED');

    const atRisk = riskRows
      .filter((r: any) => ['UNRESOLVED', 'WEAK'].includes(r.band))
      .reduce((t: number, r: any) => t + Number(r.count), 0);

    return {
      summary: {
        employees: Number(employees?.[0]?.total ?? 0),
        activeEmployees: Number(employees?.[0]?.active ?? 0),
        totalDevices,
        managedEndpoints: managed,
        unmanagedDevices: unmanaged,
        // Surfaced separately and never folded into `unmanaged`: a device
        // nobody has assessed has not been shown to be unmanaged.
        unassessedDevices: unknown,
        healthyAgents: healthy,
        offlineAgents: offline,
        upgradeRequired,
        enrolling,
        disabledAgents: disabled,
        atRiskDevices: atRisk,
        coveragePercent: totalDevices
          ? Math.round((managed / totalDevices) * 1000) / 10
          : null,
      },

      byManagementState: deviceRows,
      byLifecycle: lifecycleRows,
      byPlatform: platformRows,
      byDeviceClass: deviceClassRows,
      byDepartment: departmentRows,
      byRiskBand: riskRows,

      wazuh: wazuhStatus,
      projection: {
        neverSynced: Number(staleRows?.[0]?.never_synced ?? 0),
        lastSyncAt: staleRows?.[0]?.last_sync ?? null,
        note: staleRows?.[0]?.last_sync
          ? null
          : 'The Wazuh agent projection has never been synced. Managed-endpoint counts reflect '
            + 'only what other sources have established.',
      },

      dataState: {
        employees: Number(employees?.[0]?.total ?? 0) ? 'LIVE' : 'NO DATA',
        devices: totalDevices ? 'LIVE' : 'NO DATA',
        wazuh: wazuhStatus ? 'LIVE' : 'UNAVAILABLE',
      },
      wazuhNote: wazuhStatus
        ? null
        : 'The Wazuh manager did not answer. Agent counts below come from the last successful '
          + 'sync and may be stale — this is NOT a report that zero agents are connected.',
    };
  }

  /**
   * The endpoint table (§4): Employee | Device | OS | Agent | Status | Last seen | Risk.
   *
   * Paged and capped. At 5,000 devices an unbounded list is a browser hang, and
   * the filters below are all indexed.
   */
  async list(principal: Principal, filters: FleetFilters = {}) {
    const limit = Math.min(Math.max(Number(filters.limit) || 50, 1), 200);
    const offset = Math.max(Number(filters.offset) || 0, 0);

    const qb = this.ctx.manager.createQueryBuilder(Endpoint, 'e')
      .leftJoin(IdentityPrincipal, 'p', 'p.id = e.ownerPrincipalId')
      .leftJoin(Location, 'l', 'l.id = e.locationId')
      .leftJoin(DeviceAgent, 'a', 'a.deviceId = e.deviceId AND a.tenantId = e.tenantId')
      .where('e.tenantId = :tenantId', { tenantId: principal.tenantId });

    if (filters.q) {
      qb.andWhere(
        '(e.hostname ILIKE :q OR e.deviceId ILIKE :q OR e.primaryOwner ILIKE :q '
        + 'OR p.displayName ILIKE :q OR p.email ILIKE :q OR e.wazuhAgentId = :exact)',
        { q: `%${filters.q}%`, exact: filters.q },
      );
    }
    if (filters.department) {
      qb.andWhere('(p.department = :dept OR e.businessUnit = :dept)', { dept: filters.department });
    }
    if (filters.locationId) qb.andWhere('e.locationId = :loc', { loc: filters.locationId });
    if (filters.platform) qb.andWhere('e.platform = :platform', { platform: filters.platform });
    if (filters.deviceClass) qb.andWhere('e.deviceClass = :dc', { dc: filters.deviceClass });
    if (filters.managementState) {
      qb.andWhere('e.managementState = :ms', { ms: filters.managementState });
    }
    if (filters.lifecycle) {
      filters.lifecycle === 'NO_AGENT'
        ? qb.andWhere('e.agentLifecycleState IS NULL')
        : qb.andWhere('e.agentLifecycleState = :lc', { lc: filters.lifecycle });
    }
    if (filters.ownerPrincipalId) {
      qb.andWhere('e.ownerPrincipalId = :owner', { owner: filters.ownerPrincipalId });
    }
    if (filters.riskBand) qb.andWhere('e.confidenceBand = :band', { band: filters.riskBand });

    const total = await qb.getCount();

    const rows = await qb
      .select([
        'e.deviceId AS "deviceId"', 'e.hostname AS hostname', 'e.platform AS platform',
        'e.osVersion AS "osVersion"', 'e.deviceClass AS "deviceClass"',
        'e.managementState AS "managementState"', 'e.enrollmentStatus AS "enrollmentStatus"',
        'e.agentLifecycleState AS "agentLifecycleState"',
        'e.wazuhAgentId AS "wazuhAgentId"', 'e.wazuhAgentVersion AS "wazuhAgentVersion"',
        'e.wazuhAgentStatus AS "wazuhAgentStatus"', 'e.wazuhLastKeepalive AS "wazuhLastKeepalive"',
        'e.lastSeenAt AS "lastSeenAt"', 'e.identityConfidence AS "identityConfidence"',
        'e.confidenceBand AS "confidenceBand"', 'e.businessCriticality AS "businessCriticality"',
        'e.businessUnit AS "businessUnit"', 'e.ipAddress AS "ipAddress"',
        'p.id AS "ownerPrincipalId"', 'p.displayName AS "ownerName"',
        'p.email AS "ownerEmail"', 'p.department AS "ownerDepartment"',
        'l.name AS "locationName"',
        'a.agentVersion AS "securityIqAgentVersion"', 'a.status AS "securityIqAgentStatus"',
      ])
      .orderBy('e.hostname', 'ASC')
      .limit(limit).offset(offset)
      .getRawMany();

    return {
      items: rows.map((r) => ({
        ...r,
        // The single "does this device have working protection" answer, so the
        // table does not make each reader re-derive it from four columns.
        protected: isProtected(r.agentLifecycleState),
        // Owner may be unresolved: `primaryOwner` free text exists on older
        // rows. Say which it is rather than silently showing a name.
        ownerResolved: !!r.ownerPrincipalId,
      })),
      total, limit, offset,
      dataState: total ? 'LIVE' : 'NO DATA',
    };
  }

  /** Endpoint detail (§4): employee, device, agent, posture, findings. */
  async detail(principal: Principal, deviceId: string) {
    const m = this.ctx.manager;
    const tenantId = principal.tenantId;

    const endpoint = await m.findOne(Endpoint, { where: { tenantId, deviceId } });
    if (!endpoint) {
      throw new NotFoundException({
        type: 'https://securityiq/errors/unknown-endpoint',
        title: 'Endpoint not found', status: 404,
        detail: `No endpoint '${deviceId}' in this tenant.`,
      });
    }

    const [owner, location, sqAgent, vulnerabilities, detections, alerts, siblings] =
      await Promise.all([
        endpoint.ownerPrincipalId
          ? m.findOne(IdentityPrincipal, { where: { tenantId, id: endpoint.ownerPrincipalId } })
          : null,
        endpoint.locationId
          ? m.findOne(Location, { where: { tenantId, id: endpoint.locationId } })
          : null,
        m.findOne(DeviceAgent, { where: { tenantId, deviceId } }),
        m.find(Vulnerability, { where: { tenantId, deviceId }, order: { cvss: 'DESC' }, take: 25 }),
        m.find(Detection, { where: { tenantId, deviceId }, order: { detectedAt: 'DESC' }, take: 25 }),
        m.find(Alert, { where: { tenantId, deviceId }, order: { lastSeenAt: 'DESC' }, take: 25 }),
        // The other devices this employee uses — the one-to-many the brief asks
        // to model, answered directly rather than left to the reader.
        endpoint.ownerPrincipalId
          ? m.find(Endpoint, {
              where: { tenantId, ownerPrincipalId: endpoint.ownerPrincipalId },
              take: 25,
            })
          : Promise.resolve([] as Endpoint[]),
      ]);

    const thresholds = thresholdsFromEnv();

    return {
      employee: owner
        ? {
            principalId: owner.id, displayName: owner.displayName, email: owner.email,
            department: owner.department, groups: owner.groups, status: owner.status,
          }
        : null,
      employeeNote: owner
        ? null
        : endpoint.primaryOwner
          ? `This device records an owner as free text ("${endpoint.primaryOwner}") but is not `
            + 'linked to a directory principal. Ownership is not resolvable.'
          : 'No owner is recorded for this device.',

      device: {
        deviceId: endpoint.deviceId, hostname: endpoint.hostname,
        platform: endpoint.platform, osVersion: endpoint.osVersion,
        deviceClass: endpoint.deviceClass, serial: endpoint.serial,
        ipAddress: endpoint.ipAddress, macAddress: endpoint.macAddress,
        networkZone: endpoint.networkZone, businessUnit: endpoint.businessUnit,
        businessCriticality: endpoint.businessCriticality,
        dataClassification: endpoint.dataClassification,
        managementSystem: endpoint.managementSystem, tags: endpoint.tags,
        location: location ? { id: location.id, name: location.name, country: location.country } : null,
        firstSeenAt: endpoint.firstSeenAt, lastSeenAt: endpoint.lastSeenAt,
      },

      management: {
        managementState: endpoint.managementState,
        enrollmentStatus: endpoint.enrollmentStatus,
        agentLifecycleState: endpoint.agentLifecycleState,
        protected: isProtected(endpoint.agentLifecycleState),
        offlineAfterMinutes: thresholds.offlineAfterMinutes,
        minimumAgentVersion: thresholds.minimumWazuhVersion || null,
      },

      agents: {
        wazuh: endpoint.wazuhAgentId
          ? {
              agentId: endpoint.wazuhAgentId, version: endpoint.wazuhAgentVersion,
              status: endpoint.wazuhAgentStatus, lastKeepalive: endpoint.wazuhLastKeepalive,
              groups: endpoint.wazuhGroups, syncedAt: endpoint.wazuhSyncedAt,
            }
          : null,
        securityIq: sqAgent
          ? {
              agentVersion: sqAgent.agentVersion, status: sqAgent.status,
              keyBackend: sqAgent.keyBackend, enrolledAt: sqAgent.enrolledAt,
              lastHeartbeatAt: sqAgent.lastHeartbeatAt,
            }
          : null,
        note: !endpoint.wazuhAgentId && !sqAgent
          ? 'No security agent is enrolled on this device. It is not protected and its telemetry '
            + 'is absent, not clean.'
          : null,
      },

      posture: {
        identityConfidence: endpoint.identityConfidence,
        confidenceBand: endpoint.confidenceBand,
        identityState: endpoint.identityState,
        complianceSummary: endpoint.complianceSummary,
      },

      vulnerabilities, detections, alerts,

      otherDevicesForEmployee: siblings
        .filter((s) => s.deviceId !== endpoint.deviceId)
        .map((s) => ({
          deviceId: s.deviceId, hostname: s.hostname, deviceClass: s.deviceClass,
          platform: s.platform, managementState: s.managementState,
          agentLifecycleState: s.agentLifecycleState,
        })),

      dataState: 'LIVE',
    };
  }

  /**
   * Fleet anomalies (§6): what an operator must go and fix.
   *
   * Each category is a separate query rather than one union, because they are
   * different problems with different owners — a missing agent is a deployment
   * task, a duplicate agent is a hygiene task.
   */
  async anomalies(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;
    const thresholds = thresholdsFromEnv();

    const [missing, offline, outdated, duplicates, neverConnected, unassessed] =
      await Promise.all([
        m.query(
          `SELECT device_id AS "deviceId", hostname, platform, device_class AS "deviceClass",
                  business_unit AS "businessUnit", last_seen_at AS "lastSeenAt"
             FROM endpoint
            WHERE tenant_id = $1 AND wazuh_agent_id IS NULL
              AND management_state IN ('unmanaged','unknown')
              AND identity_state <> 'retired'
            ORDER BY hostname LIMIT 200`, [tenantId]),
        m.query(
          `SELECT device_id AS "deviceId", hostname, platform,
                  wazuh_agent_id AS "wazuhAgentId",
                  wazuh_last_keepalive AS "lastKeepalive",
                  agent_lifecycle_state AS "lifecycle"
             FROM endpoint
            WHERE tenant_id = $1 AND agent_lifecycle_state = 'OFFLINE'
            ORDER BY wazuh_last_keepalive NULLS FIRST LIMIT 200`, [tenantId]),
        thresholds.minimumWazuhVersion
          ? m.query(
              `SELECT device_id AS "deviceId", hostname, platform,
                      wazuh_agent_version AS "version"
                 FROM endpoint
                WHERE tenant_id = $1 AND agent_lifecycle_state = 'UPGRADE_REQUIRED'
                ORDER BY hostname LIMIT 200`, [tenantId])
          : Promise.resolve([]),
        // Same Wazuh agent id on more than one endpoint record: usually a
        // re-enrolment that created a second identity for one machine.
        m.query(
          `SELECT wazuh_agent_id AS "wazuhAgentId",
                  COUNT(*)::int AS count,
                  array_agg(device_id ORDER BY device_id) AS "deviceIds",
                  array_agg(hostname ORDER BY device_id) AS hostnames
             FROM endpoint
            WHERE tenant_id = $1 AND wazuh_agent_id IS NOT NULL
            GROUP BY wazuh_agent_id HAVING COUNT(*) > 1
            ORDER BY count DESC LIMIT 100`, [tenantId]),
        m.query(
          `SELECT device_id AS "deviceId", hostname, platform,
                  wazuh_agent_id AS "wazuhAgentId"
             FROM endpoint
            WHERE tenant_id = $1 AND agent_lifecycle_state = 'ENROLL'
            ORDER BY hostname LIMIT 200`, [tenantId]),
        m.query(
          `SELECT device_id AS "deviceId", hostname, device_class AS "deviceClass"
             FROM endpoint
            WHERE tenant_id = $1 AND management_state = 'unknown'
            ORDER BY hostname LIMIT 200`, [tenantId]),
      ]);

    return {
      missingAgents: {
        count: missing.length, items: missing,
        meaning: 'Devices with no security agent. These are unprotected, and their absence of '
          + 'findings is absence of visibility — not evidence of health.',
      },
      offlineAgents: {
        count: offline.length, items: offline,
        meaning: `No heartbeat within ${thresholds.offlineAfterMinutes} minutes. Treat sustained `
          + 'silence as a tamper signal, not only as an outage.',
      },
      outdatedAgents: {
        count: outdated.length, items: outdated,
        meaning: thresholds.minimumWazuhVersion
          ? `Agent version below the required minimum ${thresholds.minimumWazuhVersion}.`
          : 'No minimum agent version is configured (ENDPOINT_MIN_AGENT_VERSION), so version '
            + 'compliance is NOT being checked. This is unmeasured, not compliant.',
        configured: !!thresholds.minimumWazuhVersion,
      },
      duplicateAgents: {
        count: duplicates.length, items: duplicates,
        meaning: 'One Wazuh agent id mapped to more than one endpoint record — usually a '
          + 're-enrolment that created a second identity for one machine.',
      },
      neverConnected: {
        count: neverConnected.length, items: neverConnected,
        meaning: 'Registered in Wazuh but never once connected. This is an installation problem, '
          + 'not a connectivity problem.',
      },
      unassessedDevices: {
        count: unassessed.length, items: unassessed,
        meaning: 'Never evaluated for management state. Deliberately NOT counted as unmanaged — '
          + 'that would manufacture a coverage gap nobody measured.',
      },
    };
  }

  private async wazuhStatus() {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) return null;
    return wazuh.getAgentStatus();
  }
}
