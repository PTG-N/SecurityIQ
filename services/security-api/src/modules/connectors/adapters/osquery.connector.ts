import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

/**
 * osquery connector, via Fleet.
 *
 * ── WHY FLEET AND NOT osqueryd DIRECTLY ──────────────────────────────────────
 * osquery is an agent, not a server. Something has to hold the fleet, schedule
 * packs and route live queries, and Fleet (fleetdm, MIT-licensed) is the
 * open-source component that does it. Talking to osqueryd directly would mean
 * SecurityIQ growing its own TLS enrolment plane and distributed query queue —
 * i.e. rewriting Fleet, badly.
 *
 * ── RELATIONSHIP TO WAZUH ────────────────────────────────────────────────────
 * Wazuh already ships an osquery wodle, and the PTG strategy makes Wazuh the
 * one agent per endpoint. Fleet is therefore OPTIONAL and additive: it exists
 * for estates that already run it, and for live ad-hoc queries, which the Wazuh
 * osquery wodle does not provide. Where Fleet is absent, the endpoint-security
 * live-query surface falls back to Wazuh syscollector, which answers most of
 * the same questions from cached inventory rather than live.
 *
 * ── NO ARBITRARY SQL ─────────────────────────────────────────────────────────
 * `liveQuery()` takes SQL because Fleet's API takes SQL. It is called ONLY by
 * the approved-query catalogue. There is no controller path that forwards a
 * browser-supplied string here, and there must never be one: osquery SQL can
 * read files, enumerate credentials metadata and reach `carves`.
 */
export class OsqueryConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'osquery',
      name: 'osquery via Fleet',
      purpose: 'Endpoint state queries — processes, sockets, users, services, software, startup items.',
      pattern: 'rest_api',
      authMethod: 'Bearer API token for a Fleet service account',
      permissions:
        'Read hosts and saved queries; run live queries drawn from the SecurityIQ approved-query '
        + 'catalogue only. No arbitrary caller-supplied SQL. No host mutation.',
      dataClassification: 'confidential',
      dataResidency: this.config.FLEET_REGION ?? 'on-premise',
      owner: 'Endpoint Security',
      dimensions: ['D1', 'D2'],
      networkRequirements: [
        'SecurityIQ → Fleet API: TCP 443',
        'Endpoint → Fleet: TCP 443 (osquery TLS enrolment and distributed read/write)',
      ],
    };
  }

  protected requiredConfig(): string[] {
    return ['FLEET_URL', 'FLEET_API_TOKEN'];
  }

  private authHeaders(): Record<string, string> {
    return {
      Authorization: `Bearer ${this.config.FLEET_API_TOKEN}`,
      'Content-Type': 'application/json',
    };
  }

  protected async probe(): Promise<string> {
    const res = await this.fetchJson(
      `${this.config.FLEET_URL}/api/v1/fleet/hosts/count`,
      { headers: this.authHeaders() },
    );
    return `Fleet reachable; ${res?.count ?? 0} host(s) enrolled`;
  }

  /**
   * Not part of the scheduled sync.
   *
   * Fleet's value here is the LIVE query, and Wazuh syscollector already lands
   * the same inventory tables on a schedule. Collecting both would write two
   * rows for one fact and leave the normalizer to guess which is authoritative.
   */
  async collect(_since: Date): Promise<CanonicalObservation[]> {
    return [];
  }

  /** Enrolled hosts. */
  async listHosts(params: { query?: string; limit?: number } = {}): Promise<any[]> {
    if (!this.isConfigured()) return [];
    const limit = Math.min(Math.max(params.limit ?? 200, 1), 1000);
    const search = params.query ? `&query=${encodeURIComponent(params.query)}` : '';
    try {
      const res = await this.fetchJson(
        `${this.config.FLEET_URL}/api/v1/fleet/hosts?per_page=${limit}${search}`,
        { headers: this.authHeaders() },
      );
      return res?.hosts ?? [];
    } catch {
      return [];
    }
  }

  /** Resolve a hostname to a Fleet numeric host id. */
  async findHostByHostname(hostname: string): Promise<number | null> {
    const hosts = await this.listHosts({ query: hostname, limit: 10 });
    const match = hosts.find(
      (h: any) => String(h?.hostname ?? '').toLowerCase() === hostname.toLowerCase(),
    );
    return match?.id ?? hosts[0]?.id ?? null;
  }

  /**
   * Run a live osquery query against specific hosts.
   *
   * Fleet's live-query API is a campaign: it returns when hosts respond or the
   * window closes. Hosts that are offline simply do not answer, and that is
   * reported as `respondedHosts` rather than silently treated as "no results",
   * because "the query found nothing" and "the machine was asleep" are
   * different answers to an analyst's question.
   */
  async liveQuery(
    sql: string,
    hostIds: number[],
    timeoutMs = 30_000,
  ): Promise<{ rows: any[]; respondedHosts: number; targetedHosts: number; error: string | null }> {
    if (!this.isConfigured()) {
      return { rows: [], respondedHosts: 0, targetedHosts: hostIds.length,
        error: 'Fleet is not configured.' };
    }
    if (!hostIds.length) {
      return { rows: [], respondedHosts: 0, targetedHosts: 0,
        error: 'No target host resolved in Fleet for this endpoint.' };
    }

    try {
      const res = await this.fetchJson(
        `${this.config.FLEET_URL}/api/v1/fleet/queries/run`,
        {
          method: 'POST',
          headers: this.authHeaders(),
          body: JSON.stringify({ query: sql, host_ids: hostIds }),
        },
        timeoutMs,
      );

      const results: any[] = res?.results ?? [];
      const rows: any[] = [];
      for (const r of results) {
        for (const row of r?.rows ?? []) {
          rows.push({ ...row, _hostId: r.host_id, _hostname: r.hostname ?? null });
        }
      }
      return {
        rows,
        respondedHosts: results.length,
        targetedHosts: hostIds.length,
        error: null,
      };
    } catch (err: any) {
      return { rows: [], respondedHosts: 0, targetedHosts: hostIds.length,
        error: String(err?.message ?? err).slice(0, 300) };
    }
  }
}
