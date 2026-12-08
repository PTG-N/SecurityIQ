import { Injectable, Logger } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager, In } from 'typeorm';
import { DeviceAgent, Endpoint, Tenant } from '../../entities';
import { ConnectorsService } from '../connectors/connectors.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';
import { AgentObservation, deriveLifecycle, thresholdsFromEnv } from './agent-lifecycle';

export interface SyncResult {
  /** null when Wazuh could not be reached — NOT zero. */
  agentsSeen: number | null;
  endpointsUpdated: number;
  endpointsCreated: number;
  unresolved: number;
  skipped: boolean;
  detail: string;
  syncedAt: string | null;
}

/**
 * Projects Wazuh agent state onto the SecurityIQ endpoint record (§5).
 *
 * ── WHAT IS AND IS NOT COPIED ────────────────────────────────────────────────
 * Agent IDENTITY and STATUS only: id, version, status, last keepalive, groups,
 * OS. That is domain state about a device and it is a few thousand rows.
 *
 * The process, FIM, SCA and alert streams are NOT copied. They stay in the
 * Wazuh indexer and are read through the connector on demand. §12 is explicit
 * about this, and it is also the difference between a 5,000-row table and an
 * unbounded one.
 *
 * ── WHEN WAZUH IS DOWN ───────────────────────────────────────────────────────
 * Nothing here throws. The sync reports `agentsSeen: null` and skips, existing
 * endpoint rows keep their last-known projection, and `wazuhSyncedAt` stops
 * advancing so the UI can say how stale the picture is. Reporting zero agents
 * would read as "the fleet is gone", which is the opposite of the truth.
 */
@Injectable()
export class WazuhSyncService {
  private readonly logger = new Logger('endpoint-management:wazuh-sync');

  constructor(
    private readonly connectors: ConnectorsService,
    @InjectDataSource() private readonly dataSource: DataSource,
  ) {}

  /**
   * Hourly, offset from the connector sync at :15 so the two do not contend
   * for the same Wazuh manager in the same second.
   */
  @Cron('0 35 * * * *')
  async scheduledSync(): Promise<void> {
    try {
      const tenants = await this.dataSource.manager.find(Tenant);
      for (const tenant of tenants) {
        const result = await this.syncTenant(tenant.id);
        if (result.endpointsUpdated || result.endpointsCreated) {
          this.logger.log(
            `${tenant.id}: ${result.endpointsUpdated} updated, ${result.endpointsCreated} created`,
          );
        }
      }
    } catch (err) {
      // A scheduled job that throws takes the scheduler down with it.
      this.logger.error(`scheduled Wazuh sync failed: ${err}`);
    }
  }

  async syncTenant(tenantId: string): Promise<SyncResult> {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) {
      return this.skipped('No Wazuh connector is registered.');
    }

    const health = await wazuh.health();
    if (health.health !== 'healthy') {
      return this.skipped(
        `Wazuh is ${health.health}: ${health.detail} Existing endpoint records keep their `
        + 'last-known agent state; this is NOT a report that zero agents are enrolled.',
      );
    }

    // ONE bulk call for the whole fleet. At 1,500 agents, per-agent requests
    // would be 1,500 round trips an hour against the manager.
    const agents = await wazuh.getAgents({ limit: 1000 });
    if (!agents.length) {
      return this.skipped(
        'Wazuh is reachable but returned no agents. Nothing was overwritten — an empty '
        + 'response is not evidence that the fleet is empty.',
      );
    }

    const thresholds = thresholdsFromEnv();
    const now = new Date();

    return this.dataSource.transaction(async (manager) => {
      // Scheduled work has no request principal, so it binds its own tenant
      // inside its own transaction rather than being exempted from RLS.
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);

      const deviceKeys = agents.map((a: any) => `WAZUH-${a.id}`);
      const hostnames = agents.map((a: any) => String(a.name ?? '')).filter(Boolean);

      // Two bulk reads rather than a lookup per agent.
      const [byKey, byHost, agentRows] = await Promise.all([
        manager.find(Endpoint, { where: { tenantId, deviceId: In(deviceKeys) } }),
        hostnames.length
          ? manager.find(Endpoint, { where: { tenantId, hostname: In(hostnames) } })
          : Promise.resolve([] as Endpoint[]),
        manager.find(DeviceAgent, { where: { tenantId } }),
      ]);

      const keyIndex = new Map(byKey.map((e) => [e.deviceId, e]));
      const hostIndex = new Map(byHost.map((e) => [e.hostname.toLowerCase(), e]));
      const sqAgents = new Map(agentRows.map((a) => [a.deviceId, a]));

      let updated = 0;
      let created = 0;
      const touched: Endpoint[] = [];

      for (const agent of agents) {
        const deviceKey = `WAZUH-${agent.id}`;
        const hostname = String(agent.name ?? deviceKey);

        // Resolve against the EXISTING identity: prefer the canonical Wazuh
        // device key, fall back to hostname so an endpoint already known from
        // the SecurityIQ agent is enriched rather than duplicated.
        let endpoint =
          keyIndex.get(deviceKey) ?? hostIndex.get(hostname.toLowerCase()) ?? null;
        const isNew = !endpoint;

        if (!endpoint) {
          endpoint = manager.create(Endpoint, {
            tenantId,
            deviceId: deviceKey,
            hostname,
            platform: this.platform(agent),
            deviceClass: 'unknown',
            businessCriticality: 'medium',
            dataClassification: 'internal',
            tags: [],
            identityConfidence: 0,
            confidenceBand: 'UNRESOLVED',
            identityState: 'discovered',
            firstSeenAt: agent.dateAdd ? new Date(agent.dateAdd) : now,
          });
          created++;
        } else {
          updated++;
        }

        const sq = sqAgents.get(endpoint.deviceId);
        const keepalive = agent.lastKeepAlive ? new Date(agent.lastKeepAlive) : null;

        const observation: AgentObservation = {
          wazuhAgentId: String(agent.id),
          wazuhStatus: agent.status,
          wazuhVersion: this.version(agent),
          lastKeepalive: keepalive,
          securityIqAgentStatus: sq?.status ?? null,
          securityIqLastHeartbeat: sq?.lastHeartbeatAt ?? null,
          identityState: endpoint.identityState,
        };
        const verdict = deriveLifecycle(observation, thresholds, now);

        endpoint.wazuhAgentId = String(agent.id);
        endpoint.wazuhAgentVersion = this.version(agent);
        endpoint.wazuhAgentStatus = agent.status ?? null;
        endpoint.wazuhLastKeepalive = keepalive;
        endpoint.wazuhGroups = Array.isArray(agent.group) ? agent.group : [];
        endpoint.wazuhSyncedAt = now;
        endpoint.agentLifecycleState = verdict.state;
        endpoint.managementState = verdict.managementState;
        endpoint.enrollmentStatus =
          agent.status === 'never_connected' ? 'pending' : 'enrolled';

        // Enrich only what is missing. Wazuh is authoritative about the agent;
        // it is not authoritative about business context an operator has set.
        if (agent.ip && !endpoint.ipAddress) endpoint.ipAddress = agent.ip;
        if (!endpoint.osVersion) endpoint.osVersion = this.osVersion(agent);
        if (endpoint.platform === 'unknown' || !endpoint.platform) {
          endpoint.platform = this.platform(agent);
        }
        if (!endpoint.lastSeenAt || (keepalive && keepalive > endpoint.lastSeenAt)) {
          endpoint.lastSeenAt = keepalive ?? endpoint.lastSeenAt;
        }
        if (isNew) endpoint.lastSeenAt = keepalive ?? now;

        touched.push(endpoint);
      }

      // One batched write rather than a save per agent.
      await manager.save(Endpoint, touched, { chunk: 200 });

      // Endpoints that carry no agent at all are the coverage gap. Marking them
      // only when they have never been synced avoids overwriting a device an
      // operator has deliberately classified.
      const unresolved = await manager.count(Endpoint, {
        where: { tenantId, managementState: 'unknown' },
      });

      return {
        agentsSeen: agents.length,
        endpointsUpdated: updated,
        endpointsCreated: created,
        unresolved,
        skipped: false,
        detail: `Projected ${agents.length} Wazuh agent(s) onto ${touched.length} endpoint record(s).`,
        syncedAt: now.toISOString(),
      };
    });
  }

  /**
   * Re-derive lifecycle without contacting Wazuh.
   *
   * An agent does not become OFFLINE because Wazuh said so — it becomes OFFLINE
   * because time passed. Without this, an endpoint last synced while healthy
   * would read ACTIVE indefinitely once the manager became unreachable.
   */
  async refreshLifecycle(manager: EntityManager, tenantId: string): Promise<number> {
    const thresholds = thresholdsFromEnv();
    const now = new Date();

    const endpoints = await manager.find(Endpoint, {
      where: { tenantId },
      take: 10_000,
    });
    const agents = await manager.find(DeviceAgent, { where: { tenantId } });
    const sqAgents = new Map(agents.map((a) => [a.deviceId, a]));

    const changed: Endpoint[] = [];
    for (const endpoint of endpoints) {
      const sq = sqAgents.get(endpoint.deviceId);
      const verdict = deriveLifecycle({
        wazuhAgentId: endpoint.wazuhAgentId,
        wazuhStatus: endpoint.wazuhAgentStatus,
        wazuhVersion: endpoint.wazuhAgentVersion,
        lastKeepalive: endpoint.wazuhLastKeepalive,
        securityIqAgentStatus: sq?.status ?? null,
        securityIqLastHeartbeat: sq?.lastHeartbeatAt ?? null,
        identityState: endpoint.identityState,
      }, thresholds, now);

      if (
        endpoint.agentLifecycleState !== verdict.state ||
        endpoint.managementState !== verdict.managementState
      ) {
        endpoint.agentLifecycleState = verdict.state;
        endpoint.managementState = verdict.managementState;
        changed.push(endpoint);
      }
    }

    if (changed.length) await manager.save(Endpoint, changed, { chunk: 200 });
    return changed.length;
  }

  private skipped(detail: string): SyncResult {
    return {
      agentsSeen: null,
      endpointsUpdated: 0,
      endpointsCreated: 0,
      unresolved: 0,
      skipped: true,
      detail,
      syncedAt: null,
    };
  }

  private platform(agent: any): string {
    const p = String(agent?.os?.platform ?? '').toLowerCase();
    if (p.includes('win')) return 'windows';
    if (p.includes('darwin') || p.includes('mac')) return 'darwin';
    if (p) return 'linux';
    return 'unknown';
  }

  private osVersion(agent: any): string | null {
    const os = agent?.os;
    if (!os) return null;
    return [os.name, os.version].filter(Boolean).join(' ') || null;
  }

  /** Wazuh reports `version` as e.g. "Wazuh v4.9.2". */
  private version(agent: any): string | null {
    if (!agent?.version) return null;
    const m = String(agent.version).match(/v?(\d+[\d.]*)/);
    return m ? m[1] : String(agent.version);
  }
}
