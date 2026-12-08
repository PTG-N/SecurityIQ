import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import {
  Integration, IntegrationHealth, IntegrationStatus, SyncStatus, Tenant,
} from '../../entities';
import { Connector } from './connector';

/**
 * Persistent state for configured external systems (§37, §42).
 *
 * The connector instances themselves stay where they are — this service does
 * not replace them, it gives them somewhere to record what happened. Health,
 * sync time, sync outcome and honest status all survive a restart now, which
 * the previous in-memory Map could not do.
 *
 * The status ladder is the part that matters:
 *
 *   not_configured  no endpoint or no credential reference
 *   configured      settings present, never successfully contacted
 *   partial         reachable, but not every declared capability is proven
 *   functional      reachable and every declared capability verified
 *
 * `functional` is deliberately hard to reach. In particular an endpoint served
 * by the local contract mocks can never claim it, however healthy it looks —
 * §40 forbids presenting demo data as live, and a green "functional" badge
 * pointing at a mock on :8011 would be exactly that.
 */

/** Hosts that serve the contract mocks rather than a real product. */
const MOCK_HOST_PATTERN = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:80(1[0-9]|[0-9]{2}))?(\/|$)/i;

export interface IntegrationCapability {
  key: string;
  label: string;
  /** Whether this capability has been proven against the configured endpoint. */
  verified: boolean;
  detail?: string;
}

/** What the API is allowed to return. Never carries a secret or its value. */
export interface IntegrationView {
  key: string;
  provider: string;
  name: string;
  category: string;
  enabled: boolean;
  /** Host only — path and query stripped, credentials never present. */
  endpoint: string | null;
  status: IntegrationStatus;
  health: IntegrationHealth;
  healthDetail: string | null;
  healthCheckedAt: Date | null;
  lastSyncAt: Date | null;
  lastSyncStatus: SyncStatus | null;
  lastSyncError: string | null;
  lastSyncRecords: number;
  /** True when the endpoint is a local contract mock, not a real product. */
  usingMock: boolean;
  credentialConfigured: boolean;
}

@Injectable()
export class IntegrationRegistryService implements OnModuleInit {
  private readonly logger = new Logger(IntegrationRegistryService.name);

  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  /** Seed one row per code-registered connector, for every tenant. */
  async onModuleInit(): Promise<void> {
    try {
      await this.reconcile();
    } catch (err) {
      // A registry that cannot seed must not stop the API from booting — the
      // integrations page degrades, everything else keeps working.
      this.logger.warn(`integration registry reconcile skipped: ${err}`);
    }
  }

  /**
   * Ensure every connector known to the code has a row.
   *
   * Upsert rather than insert: this runs on every boot, and an operator's
   * enabled/disabled choice must survive a restart.
   */
  async reconcile(connectors?: Map<string, Connector>): Promise<void> {
    const defs = connectors ? [...connectors.entries()] : [];
    if (defs.length === 0) return;

    await this.dataSource.transaction(async (manager) => {
      const tenants = await manager.find(Tenant);
      for (const tenant of tenants) {
        await this.bind(manager, tenant.id);
        for (const [key, connector] of defs) {
          const meta = connector.metadata();
          const existing = await manager.findOne(Integration, {
            where: { tenantId: tenant.id, integrationKey: key },
          });
          if (existing) continue;

          await manager.save(Integration, manager.create(Integration, {
            tenantId: tenant.id,
            integrationKey: key,
            provider: key,
            name: meta.name ?? key,
            category: this.categoryFor(key),
            enabled: true,
            endpoint: null,
            authType: 'none',
            credentialRef: null,
            configuration: {},
            status: 'not_configured',
            health: 'not_configured',
          }));
          this.logger.log(`registered integration '${key}' for tenant ${tenant.id}`);
        }
      }
    });
  }

  /**
   * Persist the outcome of a health probe and recompute status.
   *
   * `capabilities` is what turns `partial` into something meaningful: a Wazuh
   * whose inventory works but whose alert query is unreachable is genuinely
   * partial, and saying so is more useful than a binary up/down.
   */
  async recordHealth(
    tenantId: string,
    key: string,
    probe: { health: IntegrationHealth; detail?: string; endpoint?: string | null },
    capabilities: IntegrationCapability[] = [],
  ): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      await this.bind(manager, tenantId);
      const row = await manager.findOne(Integration, {
        where: { tenantId, integrationKey: key },
      });
      if (!row) return;

      row.health = probe.health;
      row.healthDetail = probe.detail ?? null;
      row.healthCheckedAt = new Date();
      if (probe.endpoint !== undefined) row.endpoint = probe.endpoint;
      row.status = this.deriveStatus(row, capabilities);
      await manager.save(Integration, row);
    });
  }

  /** Persist a sync outcome (§42). */
  async recordSync(
    tenantId: string,
    key: string,
    outcome: { status: SyncStatus; records?: number; error?: string | null },
  ): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      await this.bind(manager, tenantId);
      const row = await manager.findOne(Integration, {
        where: { tenantId, integrationKey: key },
      });
      if (!row) return;

      row.lastSyncAt = new Date();
      row.lastSyncStatus = outcome.status;
      row.lastSyncRecords = outcome.records ?? 0;
      row.lastSyncError = outcome.error ?? null;
      await manager.save(Integration, row);
    });
  }

  /** Redacted list for the API and UI. */
  async list(manager: EntityManager, tenantId: string): Promise<IntegrationView[]> {
    const rows = await manager.find(Integration, {
      where: { tenantId },
      order: { provider: 'ASC' },
    });
    return rows.map((r) => ({
      key: r.integrationKey,
      provider: r.provider,
      name: r.name,
      category: r.category,
      enabled: r.enabled,
      endpoint: this.redactEndpoint(r.endpoint),
      status: r.status,
      health: r.health,
      healthDetail: r.healthDetail,
      healthCheckedAt: r.healthCheckedAt,
      lastSyncAt: r.lastSyncAt,
      lastSyncStatus: r.lastSyncStatus,
      lastSyncError: r.lastSyncError,
      lastSyncRecords: r.lastSyncRecords,
      usingMock: isMockEndpoint(r.endpoint),
      // Whether a credential is configured is safe to report; its value is not.
      credentialConfigured: !!r.credentialRef,
    }));
  }

  /**
   * Status from observed facts only.
   *
   * Note the order: the mock check comes before the functional check, so a
   * fully-working mock reports `partial`, never `functional`.
   */
  private deriveStatus(row: Integration, capabilities: IntegrationCapability[]): IntegrationStatus {
    if (!row.endpoint) return 'not_configured';
    if (row.health === 'not_configured') return 'not_configured';
    if (row.health === 'unreachable') return 'configured';
    if (isMockEndpoint(row.endpoint)) return 'partial';
    if (row.health === 'degraded') return 'partial';
    if (capabilities.length === 0) return 'partial';
    return capabilities.every((c) => c.verified) ? 'functional' : 'partial';
  }

  /** Strip path, query and any embedded credentials from a URL for display. */
  private redactEndpoint(endpoint: string | null): string | null {
    if (!endpoint) return null;
    try {
      const url = new URL(endpoint);
      return `${url.protocol}//${url.host}`;
    } catch {
      return null;
    }
  }

  private categoryFor(key: string): string {
    switch (key) {
      case 'wazuh': return 'detection';
      case 'gvm': return 'vulnerability';
      case 'awx': return 'automation';
      case 'zscaler': return 'network_web_security';
      // Endpoint-security additions. Categorised explicitly rather than
      // falling through to 'threat_intel', which none of them are.
      case 'velociraptor': return 'forensics';
      case 'osquery': return 'endpoint_telemetry';
      case 'clamav': return 'malware_scanning';
      case 'headscale': return 'ztna';
      case 'tailscale': return 'ztna';
      default: return 'threat_intel';
    }
  }

  private async bind(manager: EntityManager, tenantId: string): Promise<void> {
    await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
  }
}

/** Exported for the connectors service and for tests. */
export function isMockEndpoint(endpoint: string | null | undefined): boolean {
  return !!endpoint && MOCK_HOST_PATTERN.test(endpoint);
}
