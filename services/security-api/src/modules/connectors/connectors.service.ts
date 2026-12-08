import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { Tenant } from '../../entities';
import { NormalizerService } from './normalizer.service';
import { Connector, ConnectorStatus } from './connector';
import { AwxConnector } from './adapters/awx.connector';
import { GvmConnector } from './adapters/gvm.connector';
import { GreenboneAdapterConnector } from './adapters/greenbone-adapter.connector';
import { WazuhConnector } from './adapters/wazuh.connector';
import { ClamavConnector } from './adapters/clamav.connector';
import { OsqueryConnector } from './adapters/osquery.connector';
import { VelociraptorConnector } from './adapters/velociraptor.connector';
import { ZscalerConnector } from './zscaler/zscaler.connector';
import { IntegrationRegistryService, isMockEndpoint } from './integration-registry.service';
import { NetbirdConnector } from './adapters/netbird.connector';
import { OpenzitiConnector } from './adapters/openziti.connector';

@Injectable()
export class ConnectorsService implements OnModuleInit {
  private readonly logger = new Logger('connectors');
  private readonly connectors: Map<string, Connector>;

  constructor(
    private readonly config: ConfigService,
    private readonly normalizer: NormalizerService,
    private readonly registry: IntegrationRegistryService,
    @InjectDataSource() private readonly dataSource: DataSource,
  ) {
    const env = process.env as Record<string, string | undefined>;
    this.connectors = new Map<string, Connector>([
      ['wazuh', new WazuhConnector(env)],
      ['gvm', env.GREENBONE_ADAPTER_URL ? new GreenboneAdapterConnector(env) : new GvmConnector(env)],
      ['awx', new AwxConnector(env)],
      ['zscaler', new ZscalerConnector(env)],
      // Endpoint-security additions. All three are OPTIONAL: each reports
      // `not_configured` until its variables are set, and SecurityIQ runs on
      // Wazuh alone without any of them.
      ['velociraptor', new VelociraptorConnector(env)],
      ['osquery', new OsqueryConnector(env)],
      ['clamav', new ClamavConnector(env)],
      ['netbird', new NetbirdConnector(env)],
      ['openziti', new OpenzitiConnector(env)],
    ]);
  }

  /** Seed the integration table from the connectors the code knows about. */
  async onModuleInit(): Promise<void> {
    await this.registry.reconcile(this.connectors);
    await this.refreshHealth();
  }

  /**
   * Probe every connector and persist what came back.
   *
   * Endpoints come from the adapter's own configuration rather than being
   * passed in, so the recorded endpoint is always the one actually contacted.
   */
  async refreshHealth(): Promise<void> {
    const tenants = await this.dataSource.getRepository(Tenant).find();
    for (const tenant of tenants) {
      for (const [key, connector] of this.connectors.entries()) {
        try {
          const status = await connector.health();
          const endpoint = this.endpointFor(key);
          await this.registry.recordHealth(tenant.id, key, {
            health: status.health,
            detail: isMockEndpoint(endpoint)
              ? `${status.detail ?? 'Reachable'} — contract mock, not a real ${key} instance`
              : status.detail,
            endpoint,
          });
        } catch (err) {
          await this.registry.recordHealth(tenant.id, key, {
            health: 'unreachable',
            detail: String(err),
            endpoint: this.endpointFor(key),
          });
        }
      }
    }
  }

  private endpointFor(key: string): string | null {
    const env = process.env as Record<string, string | undefined>;
    switch (key) {
      case 'wazuh': return env.WAZUH_API_URL ?? null;
      case 'gvm': return env.GREENBONE_ADAPTER_URL ?? env.GVM_API_URL ?? null;
      case 'awx': return env.AWX_API_URL ?? null;
      case 'zscaler': return env.ZSCALER_ZIA_API_URL ?? null;
      case 'velociraptor': return env.VELOCIRAPTOR_API_URL ?? null;
      case 'osquery': return env.FLEET_URL ?? null;
      case 'clamav': return env.CLAMAV_HOST ? `${env.CLAMAV_HOST}:${env.CLAMAV_PORT ?? 3310}` : null;
      case 'netbird': return env.NETBIRD_API_URL ?? null;
      case 'openziti': return env.OPENZITI_API_URL ?? null;
      default: return null;
    }
  }

  list(): { key: string; metadata: ReturnType<Connector['metadata']> }[] {
    return [...this.connectors.entries()].map(([key, c]) => ({ key, metadata: c.metadata() }));
  }

  /**
   * Health of every connector.
   *
   * Never throws: an unreachable Wazuh manager is a status to display, not an
   * error that takes the integrations page down. An operator needs to see
   * exactly which of the three tools is not answering.
   */
  async health(): Promise<ConnectorStatus[]> {
    return Promise.all([...this.connectors.values()].map((c) => c.health()));
  }

  get(key: string): Connector | undefined {
    return this.connectors.get(key);
  }

  /**
   * Collect from a connector AND land the result as evidence.
   *
   * `collect()` alone was previously the whole story: observations were
   * returned to an HTTP caller and discarded. This is the method that makes an
   * adapter actually contribute to the intelligence layer.
   */
  async sync(key: string, sinceHours = 24) {
    console.log('######## SYNC METHOD ENTERED ########');
    console.log('SYNC KEY:', key);
    console.log('SYNC SINCE HOURS:', sinceHours);
    const since = new Date(Date.now() - sinceHours * 36e5);
    const observations = await this.collect(key, since);
    if (observations.length === 0) {
      return { connector: key, collected: 0, landed: 0, endpointsTouched: [], skipped: 0 };
    }

    return this.dataSource.transaction(async (manager) => {
      const tenant = await manager.findOne(Tenant, { where: { slug: 'default' } });
      if (!tenant) throw new Error('No tenant provisioned. Run `npm run seed`.');

      // Bind the tenant for THIS transaction so row-level security admits the
      // writes — scheduled jobs have no request principal.
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenant.id]);

      const result = await this.normalizer.ingest(manager, tenant, key, observations);
      return { connector: key, collected: observations.length, ...result };
    });
  }

  /**
   * Scheduled collection.
   *
   * Hourly and jittered by the connector's own position in the list, so three
   * adapters do not hit three external systems in the same second. Unconfigured
   * connectors are skipped silently — a missing integration is a state, not an
   * error to log every hour.
   */
  @Cron('0 15 * * * *')
  async scheduledSync(): Promise<void> {
    for (const [key, connector] of this.connectors.entries()) {
      const health = await connector.health();
      if (health.health !== 'healthy') continue;
      try {
        const result = await this.sync(key);
        if (result.landed) {
          this.logger.log(`scheduled sync ${key}: ${result.landed} landed`);
        }
      } catch (err) {
        // One failing connector must never stop the others.
        this.logger.error(`scheduled sync ${key} failed: ${err}`);
      }
    }
  }

  /** Pull from one connector. Returns canonical observations for ingestion. */
  // async collect(key: string, since: Date) {
  //   const connector = this.connectors.get(key);
  //   if (!connector) throw new Error(`Unknown connector '${key}'`);
  //   const observations = await connector.collect(since);
  //   this.logger.log(`${key}: collected ${observations.length} observation(s)`);
  //   return observations;
  // }
  async collect(key: string, since: Date) {
    const connector = this.connectors.get(key);

    console.log('######## CONNECTORS SERVICE ########');
    console.log('key:', key);
    console.log('connector:', connector?.constructor?.name);
    console.log(
      'collect source contains DEBUG:',
      connector?.collect?.toString()?.includes('[WAZUH DEBUG]'),
    );
    console.log(
      'collect source contains ENTERED:',
      connector?.collect?.toString()?.includes('WAZUH COLLECT ENTERED'),
    );

    if (!connector) throw new Error(`Unknown connector '${key}'`);

    const observations = await connector.collect(since);

    this.logger.log(`${key}: collected ${observations.length} observation(s)`);
    return observations;
  }
    /**
   * Centralized cross-platform access policy view across all configured ZTNA platforms.
   */
  async getUnifiedPolicies(): Promise<{
    summary: {
      totalPlatforms: number;
      configuredPlatforms: number;
      denyByDefaultCount: number;
      postureEnforcedCount: number;
    };
    platforms: Record<string, any>;
    evaluatedAt: string;
  }> {
    const platforms: Record<string, any> = {};
    let configuredCount = 0;
    let denyByDefaultCount = 0;
    let postureEnforcedCount = 0;

    // 1. NetBird
    const nb = this.connectors.get('netbird') as NetbirdConnector;
    if (nb?.isConfigured()) {
      configuredCount++;
      try {
        const policies = await nb.getPolicies();
        const routes = await nb.getRoutes();
        const groups = await nb.getGroups();
        const isDenyDefault = Array.isArray(policies) && policies.length > 0 && !policies.some((p: any) =>
          p.enabled && p.rules?.some((r: any) =>
            r.action === 'accept' &&
            r.sources?.some((s: any) => s.name === 'All') &&
            r.destinations?.some((d: any) => d.name === 'All')
          )
        );
        if (isDenyDefault) denyByDefaultCount++;
        const hasPosture = Array.isArray(policies) && policies.some((p: any) => p.source_posture_checks && p.source_posture_checks.length > 0);
        if (hasPosture) postureEnforcedCount++;

        platforms.netbird = {
          name: 'NetBird ZTNA',
          configured: true,
          model: 'ztna_mesh',
          defaultPosture: isDenyDefault ? 'deny_by_default' : 'flat_open_mesh',
          postureEnforced: hasPosture,
          policyCount: Array.isArray(policies) ? policies.length : 0,
          routesCount: Array.isArray(routes) ? routes.length : 0,
          groupsCount: Array.isArray(groups) ? groups.length : 0,
          policies: Array.isArray(policies) ? policies : [],
        };
      } catch (err) {
        platforms.netbird = { name: 'NetBird ZTNA', configured: true, error: String(err) };
      }
    } else {
      platforms.netbird = { name: 'NetBird ZTNA', configured: false };
    }

    // 2. OpenZiti
    const oz = this.connectors.get('openziti') as OpenzitiConnector;
    if (oz?.isConfigured()) {
      configuredCount++;
      try {
        const [servicesRes, spRes, pcRes, erpRes] = await Promise.all([
          oz.getServices().catch(() => ({ data: [] })),
          oz.getServicePolicies().catch(() => ({ data: [] })),
          oz.getPostureChecks().catch(() => ({ data: [] })),
          oz.getEdgeRouterPolicies().catch(() => ({ data: [] })),
        ]);
        const services = servicesRes?.data ?? [];
        const servicePolicies = spRes?.data ?? [];
        const postureChecks = pcRes?.data ?? [];
        const edgeRouterPolicies = erpRes?.data ?? [];
        denyByDefaultCount++;
        const hasPosture = postureChecks.length > 0;
        if (hasPosture) postureEnforcedCount++;

        platforms.openziti = {
          name: 'OpenZiti ZTNA',
          configured: true,
          model: 'overlay_dark_network',
          defaultPosture: 'deny_by_default',
          postureEnforced: hasPosture,
          servicesCount: services.length,
          servicePoliciesCount: servicePolicies.length,
          postureChecksCount: postureChecks.length,
          edgeRouterPoliciesCount: edgeRouterPolicies.length,
          policies: servicePolicies,
          postureChecks,
          services,
        };
      } catch (err) {
        platforms.openziti = { name: 'OpenZiti ZTNA', configured: true, error: String(err) };
      }
    } else {
      platforms.openziti = { name: 'OpenZiti ZTNA', configured: false };
    }

    return {
      summary: {
        totalPlatforms: 4,
        configuredPlatforms: configuredCount,
        denyByDefaultCount,
        postureEnforcedCount,
      },
      platforms,
      evaluatedAt: new Date().toISOString(),
    };
  }
}

