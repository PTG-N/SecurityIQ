import {
  BaseConnector,
  CanonicalObservation,
  ConnectorMetadata,
} from '../connector';
import {
  VelociraptorGrpcClient,
  VelociraptorGrpcOptions,
} from './velociraptor-grpc.client';
import * as fs from 'fs';
import * as path from 'path';

/**
 * Velociraptor connector — OPTIONAL deep-investigation / DFIR layer.
 *
 * SecurityIQ keeps working with Wazuh alone.
 *
 * Velociraptor is used as an on-demand investigation layer and communicates
 * with the native Velociraptor gRPC API over mTLS.
 */
export class VelociraptorConnector extends BaseConnector {
  private grpcClient: VelociraptorGrpcClient | null = null;

  private getGrpcClient(): VelociraptorGrpcClient | null {
    if (this.grpcClient) {
      return this.grpcClient;
    }

    try {
      const apiConfigPath = this.config.VELOCIRAPTOR_API_CONFIG;

      if (!apiConfigPath) {
        return null;
      }

      if (!fs.existsSync(apiConfigPath)) {
        return null;
      }

      const configText = fs.readFileSync(apiConfigPath, 'utf8');

      const addressMatch = configText.match(
        /api_connection_string:\s*([^\s]+)/,
      );

      if (!addressMatch) {
        return null;
      }

      const address = addressMatch[1];

      /*
       * Expected:
       *
       *   127.0.0.1:18001
       *
       * Also supports IPv6-style addresses enclosed in [].
       */
      let host: string;
      let portText: string;

      if (address.startsWith('[')) {
        const closingBracket = address.indexOf(']');

        if (closingBracket === -1) {
          return null;
        }

        host = address.slice(1, closingBracket);
        portText = address.slice(closingBracket + 2);
      } else {
        const lastColon = address.lastIndexOf(':');

        if (lastColon === -1) {
          return null;
        }

        host = address.slice(0, lastColon);
        portText = address.slice(lastColon + 1);
      }

      const port = Number(portText);

      if (!host || !Number.isInteger(port) || port <= 0) {
        return null;
      }

      const caCertificate = this.readCertificate(
        this.config.VELOCIRAPTOR_CA_CERT,
      );

      const clientCertificate = this.readCertificate(
        this.config.VELOCIRAPTOR_CLIENT_CERT,
      );

      const clientKey = this.readCertificate(
        this.config.VELOCIRAPTOR_CLIENT_KEY,
      );

      if (!caCertificate || !clientCertificate || !clientKey) {
        return null;
      }

      const options: VelociraptorGrpcOptions = {
        host,
        port,
        caCertificate,
        clientCertificate,
        clientKey,
      };

      console.log('[VELOCIRAPTOR GRPC CONFIG]', {
        apiConfigPath,
        address,
        host,
        port,
        caCertificateBytes: caCertificate.length,
        clientCertificateBytes: clientCertificate.length,
        clientKeyBytes: clientKey.length,
      });

      this.grpcClient = new VelociraptorGrpcClient(options);

      return this.grpcClient;
    } catch (err: any) {
      console.error('[VELOCIRAPTOR GRPC INIT ERROR]', {
        message: err?.message,
        code: err?.code,
        stack: err?.stack,
      });

      return null;
    }
  }

  private readCertificate(
    configuredPath?: string,
  ): Buffer | null {
    if (!configuredPath) {
      return null;
    }

    try {
      const resolved = path.resolve(configuredPath);

      if (!fs.existsSync(resolved)) {
        return null;
      }

      return fs.readFileSync(resolved);
    } catch {
      return null;
    }
  }

  metadata(): ConnectorMetadata {
    return {
      key: 'velociraptor',
      name: 'Velociraptor (DFIR / threat hunting)',
      purpose:
        'Deep endpoint visibility, artefact collection, live triage and forensic evidence acquisition.',
      pattern: 'rest_api',
      authMethod:
        'Client certificate and private key over mTLS to the native Velociraptor gRPC API',
      permissions:
        'Read clients and flows; collect artefacts; execute server-side VQL from the approved-query catalogue only. No arbitrary caller-supplied VQL.',
      dataClassification: 'restricted',
      dataResidency: this.config.VELOCIRAPTOR_REGION ?? 'on-premise',
      owner: 'SOC / Incident Response',
      dimensions: ['D1', 'D2'],
      networkRequirements: [
        'SecurityIQ → Velociraptor gRPC API: TCP 8001/18001 depending on deployment',
        'Endpoint → Velociraptor server: TCP 8000 (frontend)',
      ],
    };
  }

  protected requiredConfig(): string[] {
    return [
      'VELOCIRAPTOR_API_CONFIG',
      'VELOCIRAPTOR_CA_CERT',
      'VELOCIRAPTOR_CLIENT_CERT',
      'VELOCIRAPTOR_CLIENT_KEY',
    ];
  }

  protected async probe(): Promise<string> {
    const client = this.getGrpcClient();

    if (!client) {
      throw new Error(
        'Velociraptor gRPC client is not configured.',
      );
    }

    await client.healthCheck();

    return 'Velociraptor gRPC API reachable';
  }

  /**
   * Velociraptor is an investigation tool rather than a scheduled telemetry
   * feed, therefore scheduled collection intentionally returns no observations.
   */
  async collect(_since: Date): Promise<CanonicalObservation[]> {
    return [];
  }

  /**
   * List enrolled Velociraptor clients.
   *
   * IMPORTANT:
   * This intentionally uses the native gRPC connection.
   *
   * The previous implementation called:
   *
   *   /api/v1/SearchClients
   *
   * through fetchJson(), but that was a relative URL and there is no HTTP
   * base URL configured for that endpoint.
   *
   * The SecurityIQ deployment already has a working native gRPC connection,
   * so use VQL through that connection.
   */
  async listClients(
    params: { search?: string; limit?: number } = {},
  ): Promise<any[]> {
    if (!this.isConfigured()) {
      return [];
    }

    const client = this.getGrpcClient();

    if (!client) {
      return [];
    }

    const limit = Math.min(
      Math.max(params.limit ?? 200, 1),
      1000,
    );

    try {
      let vql: string;

      if (params.search) {
        const search = params.search.replace(/'/g, "''");

        vql = `
          SELECT *
          FROM clients()
          WHERE
            client_id =~ '${search}'
            OR os_info.hostname =~ '${search}'
          LIMIT ${limit}
        `;
      } else {
        vql = `
          SELECT *
          FROM clients()
          LIMIT ${limit}
        `;
      }

      console.log('[VELOCIRAPTOR LIST CLIENTS]', {
        limit,
        search: params.search ?? null,
      });

      const rows = await client.query(vql);

      console.log('[VELOCIRAPTOR LIST CLIENTS RESULT]', {
        count: rows.length,
      });

      return rows;
    } catch (err: any) {
      console.error('[VELOCIRAPTOR LIST CLIENTS ERROR]', {
        message: err?.message,
        code: err?.code,
      });

      return [];
    }
  }

  /**
   * Get one Velociraptor client.
   */
  async getClient(
    clientId: string,
  ): Promise<any | null> {
    if (!this.isConfigured()) {
      return null;
    }

    const client = this.getGrpcClient();

    if (!client) {
      return null;
    }

    try {
      const escapedClientId = clientId.replace(/'/g, "''");

      const rows = await client.query(`
        SELECT *
        FROM clients()
        WHERE client_id = '${escapedClientId}'
        LIMIT 1
      `);

      return rows[0] ?? null;
    } catch (err: any) {
      console.error('[VELOCIRAPTOR GET CLIENT ERROR]', {
        clientId,
        message: err?.message,
      });

      return null;
    }
  }

  /**
   * Resolve a SecurityIQ hostname to a Velociraptor client id.
   */
  async findClientByHostname(
    hostname: string,
  ): Promise<string | null> {
    if (!this.isConfigured()) {
      return null;
    }

    const client = this.getGrpcClient();

    if (!client) {
      return null;
    }

    try {
      const escapedHostname = hostname.replace(/'/g, "''");

      const rows = await client.query(`
      SELECT *
      FROM clients()
      WHERE os_info.hostname =~ '${escapedHostname}'
      LIMIT 10
    `);

      const match = rows.find((c: Record<string, unknown>) => {
        const osInfo = c.os_info as Record<string, unknown> | undefined;

        const rowHostname =
          osInfo?.hostname ??
          c.hostname ??
          '';

        return (
          String(rowHostname).toLowerCase() ===
          hostname.toLowerCase()
        );
      });

      const clientId =
        match?.client_id ??
        rows[0]?.client_id ??
        null;

      return clientId === null
        ? null
        : String(clientId);
    } catch (err: any) {
      console.error(
        '[VELOCIRAPTOR FIND CLIENT ERROR]',
        {
          hostname,
          message: err?.message,
        },
      );

      return null;
    }
  }

  /**
   * Execute VQL server-side.
   *
   * The VQL supplied here must come from the approved-query catalogue.
   */
  async runVql(
    vql: string,
    _env: Record<string, string | number> = {},
    _limit = 500,
  ): Promise<{
    rows: any[];
    error: string | null;
  }> {
    if (!this.isConfigured()) {
      return {
        rows: [],
        error: 'Velociraptor is not configured.',
      };
    }

    const client = this.getGrpcClient();

    if (!client) {
      return {
        rows: [],
        error:
          'Velociraptor gRPC client is not configured.',
      };
    }

    try {
      const rows = await client.query(vql);

      return {
        rows,
        error: null,
      };
    } catch (err: any) {
      return {
        rows: [],
        error: String(
          err?.message ?? err,
        ).slice(0, 300),
      };
    }
  }

  /**
   * Schedule an artefact collection.
   *
   * NOTE:
   * This remains on the HTTP+JSON path because the current implementation
   * expects a dedicated HTTP API/proxy endpoint for collection.
   */
  async collectArtifact(
    clientId: string,
    artifact: string,
    parameters: Record<string, string> = {},
  ): Promise<{
    scheduled: boolean;
    flowId: string | null;
    detail: string;
  }> {
    if (!this.isConfigured()) {
      return {
        scheduled: false,
        flowId: null,
        detail:
          'Velociraptor is not configured.',
      };
    }

    const apiUrl =
      this.config.VELOCIRAPTOR_API_URL;

    if (!apiUrl) {
      return {
        scheduled: false,
        flowId: null,
        detail:
          'VELOCIRAPTOR_API_URL is not configured for artifact collection.',
      };
    }

    try {
      const res = await this.fetchJson(
        `${apiUrl}/api/v1/CollectArtifact`,
        {
          method: 'POST',
          headers: {
            Authorization:
              `Bearer ${this.config.VELOCIRAPTOR_API_KEY ?? ''}`,
            'Content-Type':
              'application/json',
          },
          body: JSON.stringify({
            client_id: clientId,
            artifacts: [artifact],
            specs: [
              {
                artifact,
                parameters: {
                  env: Object.entries(
                    parameters,
                  ).map(
                    ([key, value]) => ({
                      key,
                      value: String(value),
                    }),
                  ),
                },
              },
            ],
          }),
        },
        30_000,
      );

      const flowId =
        res?.flow_id ??
        res?.data?.flow_id ??
        null;

      return flowId
        ? {
          scheduled: true,
          flowId,
          detail:
            `Collection ${artifact} scheduled as flow ${flowId}.`,
        }
        : {
          scheduled: false,
          flowId: null,
          detail:
            'Velociraptor accepted the request but returned no flow id.',
        };
    } catch (err: any) {
      return {
        scheduled: false,
        flowId: null,
        detail:
          `Collection failed: ${String(
            err?.message ?? err,
          ).slice(0, 200)}`,
      };
    }
  }

  /**
   * Status of one collection flow.
   */
  async getFlow(
    clientId: string,
    flowId: string,
  ): Promise<any | null> {
    if (!this.isConfigured()) {
      return null;
    }

    const apiUrl =
      this.config.VELOCIRAPTOR_API_URL;

    if (!apiUrl) {
      return null;
    }

    try {
      const res = await this.fetchJson(
        `${apiUrl}/api/v1/GetFlowDetails`
        + `?client_id=${encodeURIComponent(clientId)}`
        + `&flow_id=${encodeURIComponent(flowId)}`,
        {
          headers: {
            Authorization:
              `Bearer ${this.config.VELOCIRAPTOR_API_KEY ?? ''}`,
            'Content-Type':
              'application/json',
          },
        },
      );

      return (
        res?.context ??
        res?.data ??
        res ??
        null
      );
    } catch {
      return null;
    }
  }

  /**
   * Rows a completed flow produced.
   */
  async getFlowResults(
    clientId: string,
    flowId: string,
    artifact: string,
    limit = 500,
  ): Promise<{
    rows: any[];
    error: string | null;
  }> {
    if (!this.isConfigured()) {
      return {
        rows: [],
        error:
          'Velociraptor is not configured.',
      };
    }

    const apiUrl =
      this.config.VELOCIRAPTOR_API_URL;

    if (!apiUrl) {
      return {
        rows: [],
        error:
          'VELOCIRAPTOR_API_URL is not configured.',
      };
    }

    try {
      const res = await this.fetchJson(
        `${apiUrl}/api/v1/GetTable`,
        {
          method: 'POST',
          headers: {
            Authorization:
              `Bearer ${this.config.VELOCIRAPTOR_API_KEY ?? ''}`,
            'Content-Type':
              'application/json',
          },
          body: JSON.stringify({
            client_id: clientId,
            flow_id: flowId,
            artifact,
            rows: Math.min(
              Math.max(limit, 1),
              2000,
            ),
          }),
        },
        30_000,
      );

      const columns: string[] =
        res?.columns ?? [];

      const raw: any[] =
        res?.rows ?? [];

      const rows = raw.map((r: any) => {
        const cells =
          r?.cell ?? r;

        if (!Array.isArray(cells)) {
          return cells;
        }

        return Object.fromEntries(
          columns.map(
            (column, index) => [
              column,
              cells[index],
            ],
          ),
        );
      });

      return {
        rows,
        error: null,
      };
    } catch (err: any) {
      return {
        rows: [],
        error: String(
          err?.message ?? err,
        ).slice(0, 300),
      };
    }
  }
}