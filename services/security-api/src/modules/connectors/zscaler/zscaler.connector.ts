import {
  BaseConnector, CanonicalObservation, ConnectorMetadata, ConnectorStatus,
} from '../connector';
import { ZiaAdapter, ZiaConfig } from './zia.adapter';
import { ZscalerAuthError, ZscalerRateLimitError } from './zscaler-client';

/**
 * Zscaler connector (Zscaler Part 1).
 *
 * Bridges the product adapters into the connector framework Part 1 of
 * SecurityIQ established, so Zscaler appears on the integrations page, in the
 * registry and in scheduled sync exactly like Wazuh, GVM and AWX. Nothing about
 * the surrounding application needed to change to admit it — which is the point
 * of §1's "do not tightly couple".
 *
 * Only ZIA is wired. ZPA and ZDX are Part 2/3 and are deliberately absent
 * rather than stubbed.
 */

/** §16's health vocabulary, wider than the framework's four states. */
export type ZscalerHealth =
  | 'CONNECTED' | 'DEGRADED' | 'AUTH_FAILED' | 'UNAVAILABLE' | 'NOT_CONFIGURED';

export interface ZscalerHealthReport {
  health: ZscalerHealth;
  product: string;
  detail: string;
  apiLatencyMs: number | null;
  lastSuccessAt: string | null;
  lastSyncAt: string | null;
  lastError: string | null;
}

export class ZscalerConnector extends BaseConnector {
  private zia: ZiaAdapter | null = null;

  metadata(): ConnectorMetadata {
    return {
      key: 'zscaler',
      name: 'Zscaler Internet Access',
      purpose: 'User, location and application inventory from the Zscaler tenant. Web, DNS and firewall telemetry is Part 2.',
      pattern: 'rest_api',
      authMethod: 'ZIA session: obfuscated API key exchanged for a session cookie',
      permissions: 'Read-only: users, locations, cloud applications, org status. No policy write, no rule change, no admin operations.',
      dataClassification: 'confidential',
      dataResidency: 'Zscaler cloud region of the configured org',
      owner: 'Network Security',
      dimensions: ['D2', 'D4'],
      networkRequirements: ['SecurityIQ → Zscaler API: TCP 443'],
    };
  }

  protected requiredConfig(): string[] {
    return ['ZSCALER_ZIA_API_URL', 'ZSCALER_ZIA_USERNAME', 'ZSCALER_ZIA_PASSWORD', 'ZSCALER_ZIA_API_KEY'];
  }

  private adapter(): ZiaAdapter {
    if (!this.zia) {
      const cfg: ZiaConfig = {
        baseUrl: this.config.ZSCALER_ZIA_API_URL!,
        username: this.config.ZSCALER_ZIA_USERNAME!,
        password: this.config.ZSCALER_ZIA_PASSWORD!,
        apiKey: this.config.ZSCALER_ZIA_API_KEY!,
        cloud: this.config.ZSCALER_CLOUD,
      };
      this.zia = new ZiaAdapter(cfg);
    }
    return this.zia;
  }

  protected async probe(): Promise<string> {
    return this.adapter().probe();
  }

  /**
   * Health in §16's vocabulary.
   *
   * The framework's `health()` collapses every failure into `unreachable`,
   * which is wrong here: bad credentials and an unreachable host need different
   * responses from whoever is on call. This method keeps them apart, and
   * `health()` below maps back for the shared integrations view.
   */
  async detailedHealth(lastSyncAt: string | null = null): Promise<ZscalerHealthReport> {
    const base: Omit<ZscalerHealthReport, 'health' | 'detail'> = {
      product: 'ZIA',
      apiLatencyMs: null,
      lastSuccessAt: null,
      lastSyncAt,
      lastError: null,
    };

    if (!this.isConfigured()) {
      const missing = this.requiredConfig().filter((k) => !this.config[k]);
      return {
        ...base,
        health: 'NOT_CONFIGURED',
        detail: `Not configured. Set ${missing.join(', ')}.`,
      };
    }

    const adapter = this.adapter();
    try {
      const detail = await adapter.probe();
      return {
        ...base,
        health: 'CONNECTED',
        detail,
        apiLatencyMs: adapter.lastLatencyMs,
        lastSuccessAt: adapter.lastSuccessAt?.toISOString() ?? null,
      };
    } catch (err) {
      const lastError = String((err as Error)?.message ?? err).slice(0, 200);

      if (err instanceof ZscalerAuthError) {
        return {
          ...base,
          health: 'AUTH_FAILED',
          detail: 'Reachable, but the tenant rejected our credentials. Check the API key, username and clock skew.',
          apiLatencyMs: adapter.lastLatencyMs,
          lastError,
        };
      }

      // Rate limiting means the tenant is up and our credentials work — the
      // integration is impaired, not down.
      if (err instanceof ZscalerRateLimitError) {
        return {
          ...base,
          health: 'DEGRADED',
          detail: 'Rate limited by the Zscaler API. Sync will back off and retry.',
          apiLatencyMs: adapter.lastLatencyMs,
          lastSuccessAt: adapter.lastSuccessAt?.toISOString() ?? null,
          lastError,
        };
      }

      return {
        ...base,
        health: 'UNAVAILABLE',
        detail: `Unavailable: ${lastError}`,
        lastError,
      };
    }
  }

  /** Map §16's states back onto the framework's four for the shared view. */
  async health(): Promise<ConnectorStatus> {
    const report = await this.detailedHealth();
    const map: Record<ZscalerHealth, ConnectorStatus['health']> = {
      CONNECTED: 'healthy',
      DEGRADED: 'degraded',
      // Distinct upstream, and the detail text carries the distinction through.
      AUTH_FAILED: 'degraded',
      UNAVAILABLE: 'unreachable',
      NOT_CONFIGURED: 'not_configured',
    };

    return {
      metadata: this.metadata(),
      health: map[report.health],
      configured: report.health !== 'NOT_CONFIGURED',
      lastSyncAt: report.lastSyncAt,
      lastError: report.lastError,
      detail: report.detail,
    };
  }

  /**
   * Part 1 collects no observations.
   *
   * `collect()` feeds the endpoint fact model, and ZIA's inventories are users,
   * locations and applications — none of which are endpoint facts. They sync
   * into their own canonical tables in Part 2. Returning an empty array is
   * honest; inventing device observations from user records would not be.
   */
  async collect(_since: Date): Promise<CanonicalObservation[]> {
    return [];
  }
}
