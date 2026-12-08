import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

/**
 * Wazuh connector — the primary telemetry source.
 *
 * Per the PTG strategy §2.1, the Wazuh agent (with osquery enabled) is the ONE
 * real agent per endpoint, covering EDR, FIM and inventory in a single install.
 * SecurityIQ therefore reads from the Wazuh manager API rather than deploying a
 * competing sensor.
 *
 * Mapping decisions worth stating:
 *  - `syscollector` hardware/os/packages become the same `system_info` and
 *    `installed_software` fact tables the SecurityIQ rule engine already
 *    evaluates, so one rule set covers agent- and Wazuh-sourced facts alike.
 *  - Wazuh alert severity is 0-15; it is NOT rescaled into a 0-100 risk score
 *    here. Severity is evidence; risk is computed downstream with business
 *    context and control state, and conflating the two is exactly the mistake
 *    the compendium's hard constraints forbid.
 */
export class WazuhConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'wazuh',
      name: 'Wazuh Manager (EDR / SIEM)',
      purpose: 'Endpoint telemetry, FIM, syscollector inventory and MITRE-tagged alerts.',
      pattern: 'rest_api',
      authMethod: 'Basic auth to the Wazuh API, exchanged for a short-lived JWT',
      permissions: this.activeResponseAvailable()
        ? 'Read: agents:read, syscollector:read, syscheck:read, sca:read, rootcheck:read, alerts:read. '
        + 'WRITE: active-response:command, restricted to an explicit command allow-list. No agent management.'
        : 'Read-only: agents:read, syscollector:read, syscheck:read, sca:read, rootcheck:read, alerts:read. '
        + 'No agent management. Active Response is disabled.',
      dataClassification: 'confidential',
      dataResidency: this.config.WAZUH_REGION ?? 'on-premise',
      owner: 'Endpoint Security',
      dimensions: ['D1', 'D2', 'D5'],
      networkRequirements: [
        'SecurityIQ → Wazuh API: TCP 55000',
        'Endpoint → Wazuh manager: TCP 1514 (data), TCP 1515 (enrolment)',
      ],
    };
  }

  protected requiredConfig(): string[] {
    return ['WAZUH_API_URL', 'WAZUH_API_USER', 'WAZUH_API_PASSWORD'];
  }

  protected async probe(): Promise<string> {
    const token = await this.authenticate();
    const info = await this.fetchJson(`${this.config.WAZUH_API_URL}/agents/summary/status`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const d = info?.data?.connection ?? {};

    return `${d.active ?? 0} active, ${d.disconnected ?? 0} disconnected, ${d.never_connected ?? 0} never connected`;
  }

  private async authenticate(): Promise<string> {
    const credentials = Buffer.from(
      `${this.config.WAZUH_API_USER}:${this.config.WAZUH_API_PASSWORD}`,
    ).toString('base64');
    const res = await this.fetchJson(
      `${this.config.WAZUH_API_URL}/security/user/authenticate`,
      { method: 'POST', headers: { Authorization: `Basic ${credentials}` } },
    );
    return res?.data?.token;
  }

  /**
   * Wazuh module coverage.
   *
   * syscollector alone was the previous extent of this adapter — inventory and
   * nothing else. These are the modules that carry the security signal, and
   * each maps onto an EXISTING SecurityIQ model rather than a new one:
   *
   *   alerts        → detection      (already MITRE-tagged by Wazuh)
   *   syscheck/FIM  → evidence       (file integrity as observed facts)
   *   SCA           → rule_result    (same four-state model as agent rules)
   *   vulnerability → vulnerability  (same table GVM findings land in)
   *   agent status  → device_agent   (silence is the tamper signal)
   */
  // async collectAlerts(since: Date, limit = 500): Promise<any[]> {
  //   if (!this.isConfigured()) return [];
  //   const token = await this.authenticate();
  //   // Wazuh exposes alerts through the indexer, not the manager API. When only
  //   // the manager is reachable we return nothing rather than inventing data.
  //   if (!this.config.WAZUH_INDEXER_URL) return [];

  //   const credentials = Buffer.from(
  //     `${this.config.WAZUH_INDEXER_USER ?? this.config.WAZUH_API_USER}:` +
  //     `${this.config.WAZUH_INDEXER_PASSWORD ?? this.config.WAZUH_API_PASSWORD}`,
  //   ).toString('base64');

  //   try {
  //     const res = await this.fetchJson(
  //       `${this.config.WAZUH_INDEXER_URL}/wazuh-alerts-*/_search`,
  //       {
  //         method: 'POST',
  //         headers: { Authorization: `Basic ${credentials}`, 'Content-Type': 'application/json' },
  //         body: JSON.stringify({
  //           size: limit,
  //           sort: [{ '@timestamp': 'desc' }],
  //           query: { range: { '@timestamp': { gte: since.toISOString() } } },
  //         }),
  //       },
  //       20_000,
  //     );
  //     // void token;
  //     // return (res?.hits?.hits ?? []).map((h: any) => h._source);
  //     void token;

  //     const alerts = (res?.hits?.hits ?? []).map(
  //       (h: any) => h._source,
  //     );

  //     console.log(
  //       `[WAZUH ALERTS] collected=${alerts.length} since=${since.toISOString()}`,
  //     );

  //     if (alerts.length > 0) {
  //       console.log(
  //         `[WAZUH ALERT SAMPLE]`,
  //         JSON.stringify({
  //           agentId: alerts[0]?.agent?.id ?? alerts[0]?.agent_id,
  //           ruleId: alerts[0]?.rule?.id ?? alerts[0]?.rule_id,
  //           level: alerts[0]?.rule?.level,
  //           description: alerts[0]?.rule?.description,
  //         }),
  //       );
  //     }

  //     return alerts;

  //   } catch {
  //     // An unreachable indexer degrades alerts only; inventory still lands.
  //     return [];
  //   }
  // }
  async collectAlerts(since: Date, limit = 500): Promise<any[]> {
    if (!this.isConfigured()) {
      console.log('[WAZUH ALERTS] Connector is not configured');
      return [];
    }

    const token = await this.authenticate();

    if (!this.config.WAZUH_INDEXER_URL) {
      console.log('[WAZUH ALERTS] WAZUH_INDEXER_URL is missing');
      return [];
    }

    const credentials = Buffer.from(
      `${this.config.WAZUH_INDEXER_USER ?? this.config.WAZUH_API_USER}:` +
      `${this.config.WAZUH_INDEXER_PASSWORD ?? this.config.WAZUH_API_PASSWORD}`,
    ).toString('base64');

    try {
      const url =
        `${this.config.WAZUH_INDEXER_URL}/wazuh-alerts-*/_search`;

      console.log('[WAZUH ALERTS] Querying Indexer:', url);
      console.log('[WAZUH ALERTS] Since:', since.toISOString());

      const res = await this.fetchJson(
        url,
        {
          method: 'POST',
          headers: {
            Authorization: `Basic ${credentials}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            size: limit,
            sort: [{ '@timestamp': 'desc' }],
            query: {
              range: {
                '@timestamp': {
                  gte: since.toISOString(),
                },
              },
            },
          }),
        },
        20_000,
      );

      void token;

      const hits = res?.hits?.hits ?? [];

      console.log('[WAZUH ALERTS] Indexer returned:', hits.length);
      console.log(
        '[WAZUH ALERTS] Total available:',
        res?.hits?.total?.value ?? 0,
      );

      if (hits.length > 0) {
        console.log('[WAZUH ALERTS] First alert:', {
          id: hits[0]?._source?.id,
          agent: hits[0]?._source?.agent?.id,
          ruleId: hits[0]?._source?.rule?.id,
          level: hits[0]?._source?.rule?.level,
          description: hits[0]?._source?.rule?.description,
        });
      }

      return hits.map((h: any) => h._source);
    } catch (error: any) {
      console.error('[WAZUH ALERTS] Indexer fetch failed:', {
        message: error?.message,
        cause: error?.cause,
        code: error?.code,
      });

      return [];
    }
  }

  /**
   * Security Configuration Assessment.
   *
   * SCA checks map cleanly onto SecurityIQ's four-state rule model, including
   * the distinction that matters: Wazuh's "not applicable" stays not-applicable
   * rather than being collapsed into a pass or a fail.
   */
  async collectSca(agentId: string): Promise<{ policies: any[]; checks: any[] }> {
    const policies = await this.safeGetWithAuth(`/sca/${agentId}`);
    const checks: any[] = [];
    for (const policy of policies) {
      const policyChecks = await this.safeGetWithAuth(
        `/sca/${agentId}/checks/${policy.policy_id}?limit=200`,
      );
      checks.push(...policyChecks.map((c: any) => ({ ...c, policy_id: policy.policy_id })));
    }
    return { policies, checks };
  }

  /** Wazuh's own vulnerability detector findings. */


  private async safeGetWithAuth(path: string): Promise<any[]> {
    if (!this.isConfigured()) return [];
    try {
      const token = await this.authenticate();
      const res = await this.fetchJson(`${this.config.WAZUH_API_URL}${path}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      return res?.data?.affected_items ?? [];
    } catch {
      return [];
    }
  }

  async collect(since: Date): Promise<CanonicalObservation[]> {
    console.log('######## WAZUH COLLECT ENTERED ########');

    if (!this.isConfigured()) return [];
    const token = await this.authenticate();
    const auth = { Authorization: `Bearer ${token}` };

    const agents = await this.fetchJson(
      `${this.config.WAZUH_API_URL}/agents?limit=1000&select=id,name,ip,status,version,group,os.name,os.version,os.platform,os.arch,dateAdd,lastKeepAlive`,
      { headers: auth },
    );

    const observations: CanonicalObservation[] = [];
    console.log('[WAZUH DEBUG] About to call collectAlerts');
    const alerts = await this.collectAlerts(since);
    console.log('[WAZUH DEBUG] collectAlerts returned:', alerts.length);

    for (const agent of agents?.data?.affected_items ?? []) {
      // An agent that has never connected has no facts to report. Emitting an
      // empty observation would look like a clean device, which it is not.
      if (agent.status === 'never_connected') continue;

      const [hardware, os, packages, ports, processes, fim] =
        await Promise.all([
          this.safeGet(`/syscollector/${agent.id}/hardware`, auth),
          this.safeGet(`/syscollector/${agent.id}/os`, auth),
          this.safeGet(`/syscollector/${agent.id}/packages?limit=500`, auth),
          this.safeGet(`/syscollector/${agent.id}/ports?limit=200`, auth),
          this.safeGet(`/syscollector/${agent.id}/processes?limit=500`, auth),
          this.safeGet(`/syscheck/${agent.id}?limit=200`, auth),
        ]);

      const vulnerabilities: any[] = [];
      const sca = await this.collectSca(agent.id);

      const hw = hardware?.[0] ?? {};
      const osInfo = os?.[0] ?? {};

      observations.push({
        deviceKey: `WAZUH-${agent.id}`,
        hostname: agent.name,
        platform: this.normalisePlatform(agent.os?.platform ?? osInfo.os?.platform),
        observedAt: agent.lastKeepAlive ? new Date(agent.lastKeepAlive) : new Date(),
        sourceSystem: 'wazuh',
        // Wazuh observes the endpoint directly through its own agent.
        authority: 'authoritative',
        tables: {
          alerts: alerts.filter(
            (alert: any) =>
              String(alert.agent?.id ?? alert.agent_id ?? '') === String(agent.id),
          ),
          system_info: [{
            platform: this.normalisePlatform(agent.os?.platform),
            product_name: agent.os?.name ?? osInfo.os?.name,
            os_version: agent.os?.version ?? osInfo.os?.version,
            arch: agent.os?.arch ?? osInfo.architecture,
            serial: hw.serial ?? null,
            hostname: agent.name,
            ip: agent.ip,
          }],
          installed_software: (packages ?? []).map((p: any) => ({
            name: p.name, version: p.version, vendor: p.vendor, format: p.format,
          })),
          listening_ports: (ports ?? [])
            .filter((p: any) => p.state === 'listening')
            .map((p: any) => ({
              port: p.local?.port, protocol: p.protocol,
              process: p.process, pid: p.pid,
            })),
          agent_status: [{
            wazuh_agent_id: agent.id,
            status: agent.status,
            version: agent.version ?? null,
            groups: Array.isArray(agent.group) ? agent.group : [],
            last_keep_alive: agent.lastKeepAlive,
            silent: agent.status === 'disconnected',
          }],

          // Same shape the SecurityIQ agent produces, so one detection engine
          // and one rule engine serve both sources.
          processes: (processes ?? []).map((p: any) => ({
            pid: p.pid, ppid: p.ppid, name: p.name, path: p.path,
            cmdline: p.cmd ?? null, user: p.euser ?? null,
          })),

          file_integrity: (fim ?? []).map((f: any) => ({
            file: f.file, sha256: f.sha256, size: f.size,
            permissions: f.perm, owner: f.uname,
            changed_attributes: f.changed_attributes ?? [],
            event: f.event ?? 'modified', date: f.date,
          })),

          // SCA maps onto the same four-state model SecurityIQ rules use.
          // "not applicable" is preserved, never collapsed into pass or fail.
          sca_checks: (sca.checks ?? []).map((c: any) => ({
            policy_id: c.policy_id, check_id: c.id, title: c.title,
            result: c.result, rationale: c.rationale, remediation: c.remediation,
            compliance: c.compliance ?? [],
          })),


        },
      });
    }
    return observations;
  }

  private async safeGet(path: string, headers: Record<string, string>): Promise<any[]> {
    try {
      const res = await this.fetchJson(`${this.config.WAZUH_API_URL}${path}`, { headers });
      return res?.data?.affected_items ?? [];
    } catch {
      // One failing syscollector endpoint degrades one fact table, never the
      // whole observation.
      return [];
    }
  }

  private normalisePlatform(platform?: string): string {
    if (!platform) return 'unknown';
    const p = platform.toLowerCase();
    if (p.includes('win')) return 'windows';
    if (p.includes('darwin') || p.includes('mac')) return 'darwin';
    return 'linux';
  }

  // ══════════════════════════════════════════════════════════════════════════
  // Phase 3 additions — agent inventory, rootcheck, MITRE and Active Response.
  //
  // These EXTEND the existing adapter; nothing above changed. `collect()`
  // remains the scheduled bulk path and keeps its semantics. What follows is
  // the on-demand query surface the endpoint-security domain needs, plus the
  // one write path Wazuh offers.
  // ══════════════════════════════════════════════════════════════════════════

  /** Agent inventory. Returns [] rather than throwing when unconfigured. */
  async getAgents(params: { status?: string; limit?: number } = {}): Promise<any[]> {
    const limit = Math.min(Math.max(params.limit ?? 100, 1), 1000);
    const status = params.status
      ? `&status=${encodeURIComponent(params.status)}`
      : '';

    console.log('[WAZUH GET AGENTS]', {
      path: `/agents?limit=${limit}${status}`,
    });

    return this.safeGetWithAuth(
      `/agents?limit=${limit}${status}`,
    );
  }

  /** One agent's record, or null when it does not exist / is unreachable. */
  async getAgent(agentId: string): Promise<any | null> {
    const items = await this.safeGetWithAuth(`/agents?agents_list=${encodeURIComponent(agentId)}`);
    return items[0] ?? null;
  }

  /**
   * Fleet-wide agent status.
   *
   * Returns null — not zeroes — when Wazuh cannot be reached. A dashboard that
   * renders 0 active agents because the manager is down reads as "the estate is
   * empty", which is the opposite of the truth.
   */
  async getAgentStatus(): Promise<{
    active: number; disconnected: number; neverConnected: number; pending: number; total: number;
  } | null> {
    if (!this.isConfigured()) return null;
    try {
      const token = await this.authenticate();
      const res = await this.fetchJson(`${this.config.WAZUH_API_URL}/agents/summary/status`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      // Wazuh 4.4+ nests the counts under `data.connection`; older managers
      // return them flat on `data`. Accept either rather than tying this to
      // one manager version.
      const d = res?.data?.connection ?? res?.data ?? null;

      // A response we could not parse must NOT be reported as an empty fleet.
      // `?? 0` on an unrecognised shape returns five zeros, and a dashboard
      // rendering "0 agents connected" reads as "the estate is gone" — the
      // opposite of the truth, and indistinguishable from a real answer.
      // `null` means "unknown", which every caller already handles.
      const KEYS = ['active', 'disconnected', 'never_connected', 'pending', 'total'];
      if (!d || typeof d !== 'object' || !KEYS.some((k) => k in d)) return null;

      return {
        active: Number(d.active ?? 0),
        disconnected: Number(d.disconnected ?? 0),
        neverConnected: Number(d.never_connected ?? 0),
        pending: Number(d.pending ?? 0),
        total: Number(d.total ?? 0),
      };
    } catch {
      return null;
    }
  }

  /**
   * Rootcheck — Wazuh's rootkit and anomaly detection.
   *
   * Previously uncollected. This is policy-monitoring output: hidden processes,
   * hidden ports, trojaned system binaries, suspicious files.
   */
  async collectRootcheck(agentId: string, limit = 200): Promise<any[]> {
    return this.safeGetWithAuth(`/rootcheck/${encodeURIComponent(agentId)}?limit=${limit}`);
  }

  /** Wazuh rule metadata, including the MITRE ids Wazuh already assigns. */
  async getRules(params: { ruleIds?: string[]; limit?: number } = {}): Promise<any[]> {
    const limit = Math.min(Math.max(params.limit ?? 500, 1), 1000);
    const list = params.ruleIds?.length
      ? `&rule_ids=${params.ruleIds.map(encodeURIComponent).join(',')}`
      : '';
    return this.safeGetWithAuth(`/rules?limit=${limit}${list}`);
  }

  /**
   * MITRE techniques as Wazuh knows them.
   *
   * REUSED, never re-derived. §14 of the brief is explicit: where Wazuh already
   * provides MITRE mappings, use them. SecurityIQ's `mitre_technique` table is
   * seeded reference data; this is the source system's own opinion about which
   * technique a rule represents, and the two must not be conflated.
   */
  async getMitreTechniques(limit = 500): Promise<any[]> {
    return this.safeGetWithAuth(`/mitre/techniques?limit=${Math.min(limit, 1000)}`);
  }

  /**
   * Execute a Wazuh Active Response command.
   *
   * ── WHY THIS IS GATED SEPARATELY ─────────────────────────────────────────
   * Every other method on this adapter is a read. This one is not: it asks
   * Wazuh to run a configured script on an endpoint. Three separate conditions
   * must hold before that can happen, and none of them is implied by the
   * others:
   *
   *   1. WAZUH_ACTIVE_RESPONSE_ENABLED must be explicitly 'true'.
   *   2. The command must be on WAZUH_ACTIVE_RESPONSE_COMMANDS — an allow-list
   *      that is EMPTY by default, meaning nothing runs.
   *   3. The Wazuh API user must hold active-response:command, which the
   *      documented read-only SecurityIQ role deliberately does NOT include.
   *
   * The command is a NAME of a script already configured in ossec.conf on the
   * manager. There is no path from here to an arbitrary shell command, and
   * adding one would turn SecurityIQ into a remote-execution platform.
   *
   * Authorisation, approval and audit happen upstream in the response module.
   * This method assumes none of them and grants none of them.
   */
  async executeActiveResponse(
    agentId: string,
    command: string,
    args: string[] = [],
  ): Promise<{ dispatched: boolean; detail: string; reference: string | null }> {
    if (!this.isConfigured()) {
      return {
        dispatched: false, reference: null,
        detail: 'Wazuh is not configured. Set WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD.'
      };
    }
    if (String(this.config.WAZUH_ACTIVE_RESPONSE_ENABLED).toLowerCase() !== 'true') {
      return {
        dispatched: false, reference: null,
        detail: 'Wazuh Active Response is disabled. Set WAZUH_ACTIVE_RESPONSE_ENABLED=true to permit it. The action is recorded but was NOT enforced.'
      };
    }

    const allowed = String(this.config.WAZUH_ACTIVE_RESPONSE_COMMANDS ?? '')
      .split(',').map((c) => c.trim()).filter(Boolean);
    if (!allowed.includes(command)) {
      return {
        dispatched: false, reference: null,
        detail: `Active Response command '${command}' is not on the allow-list. Permitted: ${allowed.length ? allowed.join(', ') : '(none — the default)'}.`
      };
    }

    // Wazuh prefixes a command with '!' to mean "run on the agent, not the
    // manager". Callers pass the bare configured name; the prefix is ours.
    const wazuhCommand = command.startsWith('!') ? command : `!${command}`;

    try {
      const token = await this.authenticate();
      const res = await this.fetchJson(
        `${this.config.WAZUH_API_URL}/active-response?agents_list=${encodeURIComponent(agentId)}`,
        {
          method: 'PUT',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ command: wazuhCommand, arguments: args, alert: {} }),
        },
        15_000,
      );

      const failed = res?.data?.failed_items ?? [];
      if (failed.length) {
        return {
          dispatched: false, reference: null,
          detail: `Wazuh refused the command: ${JSON.stringify(failed[0]?.error ?? failed[0]).slice(0, 200)}`
        };
      }

      const affected = res?.data?.affected_items ?? [];
      if (!affected.length) {
        return {
          dispatched: false, reference: null,
          detail: `Wazuh accepted the request but reported no affected agent. Agent ${agentId} may be disconnected. The action did NOT take effect.`
        };
      }

      return {
        dispatched: true, reference: `wazuh-ar:${agentId}:${command}:${Date.now()}`,
        detail: `Wazuh Active Response '${command}' sent to agent ${agentId}.`
      };
    } catch (err: any) {
      return {
        dispatched: false, reference: null,
        detail: `Wazuh Active Response failed: ${String(err?.message ?? err).slice(0, 200)}`
      };
    }
  }

  /** True when this adapter is permitted to perform Active Response at all. */
  activeResponseAvailable(): boolean {
    return this.isConfigured()
      && String(this.config.WAZUH_ACTIVE_RESPONSE_ENABLED).toLowerCase() === 'true';
  }

  /** The Active Response commands configuration currently permits. */
  allowedActiveResponseCommands(): string[] {
    return String(this.config.WAZUH_ACTIVE_RESPONSE_COMMANDS ?? '')
      .split(',').map((c) => c.trim()).filter(Boolean);
  }

}
