import * as https from 'node:https';
import { readFileSync } from 'node:fs';

/**
 * Connector framework.
 *
 * SecurityIQ is the aggregation and correlation layer above the three tools the
 * PTG strategy selects — Wazuh (EDR/SIEM), OpenVAS/GVM (vulnerability scanning)
 * and Ansible AWX (patch/config). It does not replace any of them.
 *
 * Every connector declares the same metadata block so an operator can answer,
 * for each integration: what it is for, how it connects, what permissions it
 * holds, where the data lives, and whether it is healthy right now.
 * 
 */

export type ConnectorPattern =
  | 'rest_api' | 'webhook' | 'event_stream' | 'syslog' | 'file_export' | 'agent_sensor';

export type ConnectorHealth = 'healthy' | 'degraded' | 'unreachable' | 'not_configured';

export interface ConnectorMetadata {
  key: string;
  name: string;
  purpose: string;
  pattern: ConnectorPattern;
  authMethod: string;
  /** Least-privilege statement — what this connector is allowed to do. */
  permissions: string;
  dataClassification: 'restricted' | 'confidential' | 'internal' | 'public';
  dataResidency: string;
  owner: string;
  /** Which SecurityIQ dimensions this connector feeds. */
  dimensions: ('D1' | 'D2' | 'D3' | 'D4' | 'D5')[];
  /** Ports the strategy's §3.2 network prerequisites table specifies. */
  networkRequirements: string[];
}

export interface ConnectorStatus {
  metadata: ConnectorMetadata;
  health: ConnectorHealth;
  configured: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  detail: string;
}

/** Canonical shape every connector maps its source data into. */
export interface CanonicalObservation {
  deviceKey: string;
  hostname?: string;
  platform?: string;
  observedAt: Date;
  sourceSystem: string;
  /** authoritative for direct observation; corroborating for derived state. */
  authority: 'authoritative' | 'corroborating' | 'inferred';
  /** Named fact tables, mirroring the agent's fact model so one rule engine
   *  serves both agent-collected and connector-collected facts. */
  tables: Record<string, Record<string, unknown>[]>;
}

export interface Connector {
  metadata(): ConnectorMetadata;
  /** Cheap reachability probe. Must never throw. */
  health(): Promise<ConnectorStatus>;
  /** Pull observations since a watermark. */
  collect(since: Date): Promise<CanonicalObservation[]>;
  isConfigured?(): boolean;
}

/** Base class supplying safe health handling and config detection. */
export abstract class BaseConnector implements Connector {


  constructor(protected readonly config: Record<string, string | undefined>) { }

  abstract metadata(): ConnectorMetadata;
  abstract collect(since: Date): Promise<CanonicalObservation[]>;

  protected abstract requiredConfig(): string[];

  isConfigured(): boolean {
    return this.requiredConfig().every((key) => !!this.config[key]);
  }

  async health(): Promise<ConnectorStatus> {
    const metadata = this.metadata();
    if (!this.isConfigured()) {
      const missing = this.requiredConfig().filter((k) => !this.config[k]);
      return {
        metadata, health: 'not_configured', configured: false,
        lastSyncAt: null, lastError: null,
        detail: `Not configured. Set ${missing.join(', ')}.`,
      };
    }
    try {
      const detail = await this.probe();
      return {
        metadata, health: 'healthy', configured: true,
        lastSyncAt: new Date().toISOString(), lastError: null, detail,
      };
    } catch (err: any) {
      return {
        metadata, health: 'unreachable', configured: true,
        lastSyncAt: null, lastError: String(err?.message ?? err),
        detail: `Unreachable: ${String(err?.message ?? err).slice(0, 160)}`,
      };
    }
  }

  /** Connector-specific reachability check. */
  protected abstract probe(): Promise<string>;

  protected async fetchJson(
    url: string,
    init: RequestInit = {},
    timeoutMs = 10_000,
  ): Promise<any> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      console.log('[CONNECTOR FETCH]', {
        url,
        method: init.method ?? 'GET',
        nodeExtraCaCerts: process.env.NODE_EXTRA_CA_CERTS,
        nodeUseSystemCa: process.env.NODE_USE_SYSTEM_CA,
        nodeVersion: process.version,
        undiciVersion: process.versions.undici,
      });

      const isWazuh = url.includes(':55000');

      if (isWazuh) {
        const caPath = process.env.NODE_EXTRA_CA_CERTS;

        if (!caPath) {
          throw new Error(
            'Wazuh TLS CA is not configured. Set NODE_EXTRA_CA_CERTS.',
          );
        }

        console.log('[WAZUH TLS] Using CA:', caPath);

        /*
         * Do NOT create an undici Agent here.
         *
         * Node.js fetch uses Node's bundled Undici implementation.
         * The project-level undici Agent can be incompatible with
         * Node 24's global fetch dispatcher.
         *
         * NODE_EXTRA_CA_CERTS is loaded by Node's TLS layer and is
         * sufficient for the Wazuh self-signed CA.
         */
      }

      const res = await fetch(url, {
        ...init,
        signal: controller.signal,
      });

      console.log('[CONNECTOR RESPONSE]', {
        url,
        status: res.status,
        statusText: res.statusText,
      });

      if (!res.ok) {
        throw new Error(`${res.status} ${res.statusText}`);
      }

      return await res.json();
    } catch (err: any) {
      console.error('[CONNECTOR FETCH ERROR]', {
        url,
        message: err?.message,
        code: err?.code,
        cause: err?.cause,
        causeMessage: err?.cause?.message,
        causeCode: err?.cause?.code,
      });

      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}
