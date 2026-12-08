import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

export class NetbirdConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'netbird',
      name: 'NetBird ZTNA',
      purpose: 'Zero Trust Network Access — peers, users, groups, policies and routes.',
      pattern: 'rest_api',
      authMethod: 'API token',
      permissions: 'Read-only: peers, users, groups, policies, routes, networks.',
      dataClassification: 'confidential',
      dataResidency: this.config.NETBIRD_REGION ?? 'self-hosted',
      owner: 'Network Security',
      dimensions: ['D2', 'D4'],
      networkRequirements: ['SecurityIQ → NetBird API: TCP 443 (or 80 for local)'],
    };
  }

  protected requiredConfig(): string[] {
    return ['NETBIRD_API_URL', 'NETBIRD_API_TOKEN'];
  }

  protected async probe(): Promise<string> {
    const peers = await this.fetchJson(`${this.config.NETBIRD_API_URL}/api/peers`, {
      headers: this.authHeader(),
    });
    return `Reachable; ${peers?.length ?? 0} peer(s)`;
  }

  private authHeader(): Record<string, string> {
    return { Authorization: `Token ${this.config.NETBIRD_API_TOKEN}` };
  }

  async getUsers() { return this.fetchJson(`${this.config.NETBIRD_API_URL}/api/users`, { headers: this.authHeader() }); }
  async getGroups() { return this.fetchJson(`${this.config.NETBIRD_API_URL}/api/groups`, { headers: this.authHeader() }); }
  async getPolicies() { return this.fetchJson(`${this.config.NETBIRD_API_URL}/api/policies`, { headers: this.authHeader() }); }
  async getRoutes() { return this.fetchJson(`${this.config.NETBIRD_API_URL}/api/routes`, { headers: this.authHeader() }); }

  async collect(since: Date): Promise<CanonicalObservation[]> {
    if (!this.isConfigured()) return [];

    const peers = await this.fetchJson(`${this.config.NETBIRD_API_URL}/api/peers`, {
      headers: this.authHeader(),
    });

    const observations: CanonicalObservation[] = [];

    for (const peer of peers ?? []) {
      const observedAt = peer.last_seen
        ? new Date(peer.last_seen)
        : peer.last_login
        ? new Date(peer.last_login)
        : peer.created_at
        ? new Date(peer.created_at)
        : new Date();

      if (observedAt < since) continue;

      const osLower = String(peer.os ?? '').toLowerCase();
      const platform = osLower.includes('windows')
        ? 'windows'
        : osLower.includes('linux') || osLower.includes('ubuntu') || osLower.includes('debian')
        ? 'linux'
        : osLower.includes('darwin') || osLower.includes('mac')
        ? 'darwin'
        : peer.os || undefined;

      observations.push({
        deviceKey: `NETBIRD-${peer.id}`,
        hostname: peer.hostname || peer.name,
        platform,
        observedAt,
        sourceSystem: 'netbird',
        authority: 'authoritative',
        tables: {
          ztna_peers: [
            {
              peer_id: peer.id,
              name: peer.name,
              hostname: peer.hostname ?? peer.name,
              ip: peer.ip,
              connection_ip: peer.connection_ip ?? null,
              connected: peer.connected ?? false,
              last_seen: peer.last_seen ?? null,
              os: peer.os ?? null,
              version: peer.version ?? null,
              serial_number: peer.serial_number || null,
              groups: peer.groups?.map((g: any) => g.name ?? g.id) ?? [],
              user_id: peer.user_id ?? null,
            },
          ],
          ...(peer.serial_number
            ? {
                system_info: [
                  {
                    serial: peer.serial_number,
                    hostname: peer.hostname || peer.name,
                    platform,
                    os_version: peer.os,
                  },
                ],
              }
            : {}),
        },
      });
    }

    return observations;
  }
}