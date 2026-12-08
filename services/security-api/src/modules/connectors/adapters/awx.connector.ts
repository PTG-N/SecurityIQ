import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

/**
 * Ansible AWX connector — patch and configuration state, and the remediation
 * execution path.
 *
 * This connector is where the "mdm_delegate" response mode lands for the PTG
 * estate. SecurityIQ does not mutate an endpoint; it asks AWX to run an
 * approved, version-controlled playbook within an approved maintenance window
 * (§3.5.3). AWX owns the credentials, the execution and the run history — the
 * same separation that keeps a third-party agent from becoming a fleet-wide
 * remote-code-execution capability.
 *
 * Note `launchJob` is deliberately NOT part of the read-only collect path and
 * is guarded by the eight decision gates before it can ever be called.
 */
export class AwxConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'awx',
      name: 'Ansible AWX (patch / config)',
      purpose: 'Patch and configuration state, job history, and governed remediation execution.',
      pattern: 'rest_api',
      authMethod: 'AWX OAuth2 token scoped to a dedicated SecurityIQ service account',
      permissions:
        'Read: inventories, hosts, job results. Execute: only allow-listed job templates, only after decision gates pass.',
      dataClassification: 'internal',
      dataResidency: this.config.AWX_REGION ?? 'on-premise',
      owner: 'IT Operations',
      dimensions: ['D1', 'D5'],
      networkRequirements: [
        'SecurityIQ → AWX: TCP 443',
        'AWX → Endpoint: TCP 22 (SSH), TCP 5985/5986 (WinRM), firewall-scoped to the controller IP',
      ],
    };
  }

  protected requiredConfig(): string[] {
    return ['AWX_API_URL', 'AWX_TOKEN'];
  }

  private authHeader(): Record<string, string> {
    return { Authorization: `Bearer ${this.config.AWX_TOKEN}` };
  }

  protected async probe(): Promise<string> {
    const res = await this.fetchJson(`${this.config.AWX_API_URL}/api/v2/ping/`, {
      headers: this.authHeader(),
    });
    return `AWX ${res?.version ?? 'unknown'}; ${res?.instances?.length ?? 0} instance(s)`;
  }

  async collect(since: Date): Promise<CanonicalObservation[]> {
    if (!this.isConfigured()) return [];

    const hosts = await this.fetchJson(
      `${this.config.AWX_API_URL}/api/v2/hosts/?page_size=200`,
      { headers: this.authHeader() },
    );

    const observations: CanonicalObservation[] = [];

    for (const host of hosts?.results ?? []) {
      const summary = host.summary_fields?.recent_jobs ?? [];
      const lastJob = summary[0];

      observations.push({
        deviceKey: `AWX-${host.name}`,
        hostname: host.name,
        observedAt: lastJob?.finished ? new Date(lastJob.finished) : new Date(),
        sourceSystem: 'awx',
        // AWX reports the outcome of what it applied, which is authoritative
        // about configuration intent but not about current live state — the
        // host may have drifted since the last run.
        authority: 'corroborating',
        tables: {
          patch_state: [{
            last_job: lastJob?.name ?? null,
            last_job_status: lastJob?.status ?? 'never_run',
            last_job_finished: lastJob?.finished ?? null,
            // A host AWX has never successfully reached is invisible to patch
            // management, which is a finding in itself.
            reachable: host.has_active_failures === false,
            has_active_failures: !!host.has_active_failures,
            enabled: host.enabled !== false,
          }],
          ansible_facts: [host.summary_fields?.inventory
            ? { inventory: host.summary_fields.inventory.name, groups: host.summary_fields?.groups?.count ?? 0 }
            : {}],
        },
      });
    }
    return observations;
  }

  /**
   * Poll a launched job for its real outcome.
   *
   * AWX returns 201 on LAUNCH ACCEPTANCE, not on success. The job may still
   * fail — bad credentials, unreachable host, a task error. Treating the 201 as
   * completion is how a platform ends up reporting remediations that never
   * happened, which is the single most damaging thing a security console can do.
   */
  async jobStatus(jobId: number | string): Promise<{
    status: string;
    finished: string | null;
    failed: boolean;
    elapsed: number | null;
    /** AWX host summary: how many hosts changed / failed / were unreachable. */
    hostSummary: { ok: number; changed: number; failed: number; unreachable: number } | null;
    detail: string;
  }> {
    this.assertConfigured('jobStatus');
    const job = await this.fetchJson(`${this.config.AWX_API_URL}/api/v2/jobs/${jobId}/`, {
      headers: this.authHeader(),
    });

    const status = String(job?.status ?? 'unknown').toLowerCase();
    const summary = job?.summary_fields?.host_status_counts
      ?? job?.host_status_counts
      ?? null;

    return {
      status,
      finished: job?.finished ?? null,
      // AWX terminal states: successful | failed | error | canceled.
      // Anything that is not 'successful' at a terminal state did not work.
      failed: ['failed', 'error', 'canceled'].includes(status),
      elapsed: job?.elapsed ?? null,
      hostSummary: summary
        ? {
            ok: Number(summary.ok ?? 0),
            changed: Number(summary.changed ?? 0),
            failed: Number(summary.failures ?? summary.failed ?? 0),
            unreachable: Number(summary.dark ?? summary.unreachable ?? 0),
          }
        : null,
      detail: job?.job_explanation || `AWX job ${jobId} is ${status}.`,
    };
  }

  /**
   * List job templates, so an operator can build the allow-list from what
   * actually exists rather than guessing ids.
   */
  async listJobTemplates(): Promise<{ id: number; name: string; playbook: string; inventory: string | null }[]> {
    if (!this.isConfigured()) return [];
    const res = await this.fetchJson(
      `${this.config.AWX_API_URL}/api/v2/job_templates/?page_size=100`,
      { headers: this.authHeader() },
    );
    return (res?.results ?? []).map((t: any) => ({
      id: t.id,
      name: t.name,
      playbook: t.playbook,
      inventory: t.summary_fields?.inventory?.name ?? null,
    }));
  }

  private assertConfigured(operation: string): void {
    if (!this.isConfigured()) {
      throw new Error(`AWX is not configured; cannot ${operation}. Set AWX_API_URL and AWX_TOKEN.`);
    }
  }

  /**
   * Launch an approved remediation playbook.
   *
   * Callers MUST have passed the decision gates first. This method does not
   * evaluate them — it is the executor, not the authoriser — and the allow-list
   * check here is the last line of defence, not the first.
   */
  async launchJob(
    jobTemplateId: number,
    limitToHost: string,
    allowedTemplates: number[],
  ): Promise<{ jobId: number; status: string }> {
    if (!allowedTemplates.includes(jobTemplateId)) {
      throw new Error(
        `Job template ${jobTemplateId} is not on the SecurityIQ allow-list. Arbitrary playbook execution is never permitted.`,
      );
    }
    const res = await this.fetchJson(
      `${this.config.AWX_API_URL}/api/v2/job_templates/${jobTemplateId}/launch/`,
      {
        method: 'POST',
        headers: { ...this.authHeader(), 'Content-Type': 'application/json' },
        // `limit` scopes the run to a single host. Without it a template can
        // target its whole inventory, which turns a device-scoped remediation
        // into a fleet-wide change.
        body: JSON.stringify({ limit: limitToHost }),
      },
      20_000,
    );
    return { jobId: res?.id, status: res?.status ?? 'pending' };
  }
}
