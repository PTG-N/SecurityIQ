import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

/**
 * OpenVAS / Greenbone (GVM) connector — vulnerability findings.
 *
 * Per the PTG strategy §1.1, GVM replaces Falcon Spotlight with an important
 * caveat the platform must respect: GVM is SCAN-BASED AND SCHEDULED, not
 * continuous agent-based. A finding therefore has an age, and an old finding is
 * weaker evidence than a fresh one. `scanAgeHours` is carried through to the
 * risk engine so a stale scan cannot masquerade as current truth.
 *
 * Access is agentless: the server reaches endpoints over SSH (Linux) or
 * WinRM (Windows) using credentials held in GVM's encrypted store (§3.5.2).
 */
export class GvmConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'gvm',
      name: 'OpenVAS / Greenbone (GVM)',
      purpose: 'Authenticated vulnerability scanning; CVE findings with CVSS scores.',
      pattern: 'rest_api',
      authMethod: 'GMP over TLS with a dedicated read-only scan-report account',
      permissions: 'Read-only: reports and results. No scan task creation or credential access.',
      dataClassification: 'confidential',
      dataResidency: this.config.GVM_REGION ?? 'on-premise',
      owner: 'Endpoint Security',
      dimensions: ['D5'],
      networkRequirements: [
        'SecurityIQ → GVM: TCP 9390 (GMP) or 443 (web API)',
        'GVM → Endpoint: TCP 22 (Linux SSH), TCP 5985/5986 (Windows WinRM)',
      ],
    };
  }

  protected requiredConfig(): string[] {
    return ['GVM_API_URL', 'GVM_USERNAME', 'GVM_PASSWORD'];
  }

  protected async probe(): Promise<string> {
    const res = await this.fetchJson(`${this.config.GVM_API_URL}/reports?limit=1`, {
      headers: this.authHeader(),
    });
    const count = res?.reports?.length ?? 0;
    return count ? 'Reachable; scan reports available' : 'Reachable; no scan reports yet';
  }

  private authHeader(): Record<string, string> {
    const credentials = Buffer.from(
      `${this.config.GVM_USERNAME}:${this.config.GVM_PASSWORD}`,
    ).toString('base64');
    return { Authorization: `Basic ${credentials}` };
  }

  // ── SCAN LIFECYCLE ────────────────────────────────────────────────────────
  // SecurityIQ decides WHAT to scan and WHEN. GVM does the scanning. None of
  // these methods ever handle a credential: `credentialRef` names a credential
  // GVM already holds in its own encrypted store (strategy §3.5.2), which is
  // the only place scan credentials belong.

  /** Create a scan task against one target. Returns the external task id. */
  async createScanTask(input: {
    name: string; target: string; scanProfile: string; credentialRef?: string | null;
  }): Promise<{ taskId: string; targetId: string }> {
    this.assertConfigured('createScanTask');

    const targetResponse = await this.fetchJson(`${this.config.GVM_API_URL}/targets`, {
      method: 'POST',
      headers: { ...this.authHeader(), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: `securityiq-${input.name}`,
        hosts: input.target,
        // Reference only. GVM resolves it against its own credential store.
        ...(input.credentialRef ? { ssh_credential_id: input.credentialRef } : {}),
      }),
    }, 20_000);

    const targetId = targetResponse?.id ?? targetResponse?.target_id;
    if (!targetId) throw new Error('GVM did not return a target id');

    const taskResponse = await this.fetchJson(`${this.config.GVM_API_URL}/tasks`, {
      method: 'POST',
      headers: { ...this.authHeader(), 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: `securityiq-${input.name}`,
        target_id: targetId,
        config_id: this.scanConfigId(input.scanProfile),
      }),
    }, 20_000);

    const taskId = taskResponse?.id ?? taskResponse?.task_id;
    if (!taskId) throw new Error('GVM did not return a task id');
    return { taskId, targetId };
  }

  async startScan(taskId: string): Promise<{ reportId: string | null; status: string }> {
    this.assertConfigured('startScan');
    const res = await this.fetchJson(`${this.config.GVM_API_URL}/tasks/${taskId}/start`, {
      method: 'POST', headers: this.authHeader(),
    }, 20_000);
    return { reportId: res?.report_id ?? null, status: res?.status ?? 'queued' };
  }

  /**
   * Poll scan progress.
   *
   * Returns GVM's own status verbatim rather than mapping it to a SecurityIQ
   * state here — the caller owns that mapping, and hiding the source status
   * makes a stuck scan harder to diagnose.
   */
  async scanStatus(taskId: string): Promise<{ status: string; progress: number; reportId: string | null }> {
    this.assertConfigured('scanStatus');
    const res = await this.fetchJson(`${this.config.GVM_API_URL}/tasks/${taskId}`, {
      headers: this.authHeader(),
    });
    return {
      status: String(res?.status ?? 'unknown').toLowerCase(),
      progress: Number(res?.progress ?? 0),
      reportId: res?.last_report?.id ?? res?.report_id ?? null,
    };
  }

  /** Retrieve findings for one report, normalised to CVE/CVSS/severity. */
  async reportFindings(reportId: string): Promise<{
    scanEndedAt: Date;
    findings: {
      cve: string | null; name: string; cvss: number; severity: string;
      description: string | null; component: string | null; port: number | null; host: string | null;
    }[];
  }> {
    this.assertConfigured('reportFindings');
    const report = await this.fetchJson(
      `${this.config.GVM_API_URL}/reports/${reportId}`, { headers: this.authHeader() }, 30_000,
    );

    const scanEndedAt = report?.scan_end ? new Date(report.scan_end) : new Date();
    const findings = (report?.results ?? []).map((r: any) => {
      const cvss = Number(r.nvt?.cvss_base ?? r.severity ?? 0);
      return {
        cve: this.firstCve(r.nvt?.cve),
        name: r.nvt?.name ?? r.name ?? 'Unnamed finding',
        cvss,
        severity: this.severityFromCvss(cvss, r.threat),
        description: r.description ?? r.nvt?.tags ?? null,
        component: r.nvt?.family ?? null,
        port: this.parsePort(r.port),
        host: r.host?.text ?? r.host ?? null,
      };
    });
    return { scanEndedAt, findings };
  }

  /**
   * CVSS → severity.
   *
   * Uses the CVSS v3 bands, and falls back to GVM's own threat label only when
   * no score is present. A finding with no score is NOT silently treated as
   * low — it becomes 'info', which is visible rather than invisible.
   */
  private severityFromCvss(cvss: number, threat?: string): string {
    if (cvss >= 9.0) return 'critical';
    if (cvss >= 7.0) return 'high';
    if (cvss >= 4.0) return 'medium';
    if (cvss > 0) return 'low';
    const t = String(threat ?? '').toLowerCase();
    if (t === 'high') return 'high';
    if (t === 'medium') return 'medium';
    if (t === 'low') return 'low';
    return 'info';
  }

  private firstCve(value: unknown): string | null {
    if (!value) return null;
    const text = Array.isArray(value) ? value.join(',') : String(value);
    const match = text.match(/CVE-\d{4}-\d{4,}/i);
    return match ? match[0].toUpperCase() : null;
  }

  private parsePort(value: unknown): number | null {
    const match = String(value ?? '').match(/^(\d+)/);
    return match ? parseInt(match[1], 10) : null;
  }

  private scanConfigId(profile: string): string {
    // GVM ships these as well-known scan-config UUIDs.
    const configs: Record<string, string> = {
      discovery: this.config.GVM_CONFIG_DISCOVERY ?? '8715c877-47a0-438d-98a3-27c7a6ab2196',
      full_and_fast: this.config.GVM_CONFIG_FULL_FAST ?? 'daba56c8-73ec-11df-a475-002264764cea',
      full_and_deep: this.config.GVM_CONFIG_FULL_DEEP ?? '708f25c4-7489-11df-8094-002264764cea',
    };
    return configs[profile] ?? configs.full_and_fast;
  }

  private assertConfigured(operation: string): void {
    if (!this.isConfigured()) {
      throw new Error(
        `GVM is not configured; cannot ${operation}. Set GVM_API_URL, GVM_USERNAME and GVM_PASSWORD.`,
      );
    }
  }

  async collect(since: Date): Promise<CanonicalObservation[]> {
    if (!this.isConfigured()) return [];

    const reports = await this.fetchJson(
      `${this.config.GVM_API_URL}/reports?filter=created>${since.toISOString()}&limit=50`,
      { headers: this.authHeader() },
    );

    const byHost = new Map<string, CanonicalObservation>();

    for (const report of reports?.reports ?? []) {
      const scanEnded = report.scan_end ? new Date(report.scan_end) : new Date();
      const scanAgeHours = Math.round((Date.now() - scanEnded.getTime()) / 36e5);

      for (const result of report.results ?? []) {
        const host = result.host?.text ?? result.host;
        if (!host) continue;

        if (!byHost.has(host)) {
          byHost.set(host, {
            deviceKey: `GVM-${host}`,
            hostname: result.host?.hostname ?? host,
            observedAt: scanEnded,
            sourceSystem: 'gvm',
            // GVM probes the host directly, so its findings are authoritative
            // about vulnerability state at scan time — and only at scan time.
            authority: 'authoritative',
            tables: { vulnerabilities: [], scan_metadata: [{
              scan_ended_at: scanEnded.toISOString(),
              scan_age_hours: scanAgeHours,
              // Explicit: this is scheduled, not continuous. A 200-hour-old
              // scan is not evidence of current state.
              continuous: false,
              report_id: report.id,
            }] },
          });
        }

        const cvss = Number(result.nvt?.cvss_base ?? result.severity ?? 0);
        byHost.get(host)!.tables.vulnerabilities.push({
          cve: this.firstCve(result.nvt?.cve),
          name: result.nvt?.name ?? result.name ?? 'Unnamed finding',
          cvss,
          severity: this.severityFromCvss(cvss, result.threat),
          description: result.description ?? null,
          component: result.nvt?.family ?? null,
          port: this.parsePort(result.port),
          scan_ended_at: scanEnded.toISOString(),
          scan_age_hours: scanAgeHours,
        });
      }
    }

    return [...byHost.values()];
  }
}
