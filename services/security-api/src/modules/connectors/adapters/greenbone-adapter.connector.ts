import { Logger } from '@nestjs/common';
import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

export class GreenboneAdapterError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    public readonly publicMessage: string,
    public readonly details?: Record<string, unknown>,
  ) {
    super(publicMessage);
    this.name = 'GreenboneAdapterError';
  }
}

/** Connector for the bundled GMP sidecar.  The sidecar owns the Unix socket. */
export class GreenboneAdapterConnector extends BaseConnector {
  private readonly logger = new Logger('greenbone-adapter');
  metadata(): ConnectorMetadata {
    return { key: 'gvm', name: 'Greenbone GMP adapter', purpose: 'Dynamic authenticated vulnerability scans.', pattern: 'rest_api', authMethod: 'Local sidecar to GMP Unix socket', permissions: 'Lists scanner resources; creates SecurityIQ-managed targets/tasks; starts tasks and reads reports.', dataClassification: 'confidential', dataResidency: this.config.GVM_REGION ?? 'on-premise', owner: 'Endpoint Security', dimensions: ['D5'], networkRequirements: ['SecurityIQ -> Greenbone adapter: HTTPS/HTTP on a private network', 'GVM -> endpoint: TCP 22 or 5985/5986'] };
  }
  protected requiredConfig(): string[] { return ['GREENBONE_ADAPTER_URL']; }
  protected async probe(): Promise<string> { await this.fetchJson(`${this.url()}/health`); return 'Greenbone GMP adapter reachable'; }
  private url() { return this.config.GREENBONE_ADAPTER_URL!.replace(/\/$/, ''); }
  /** Resolve live resources and create a fresh GVM task for this scan request. */
  async createScanTask(input: {
    name: string; deviceId?: string; target: string; scanProfile: string; credentialRef?: string | null; credentialType?: 'ssh' | 'smb';
  }): Promise<{ taskId: string; targetId: string }> {
    this.assertConfigured('createScanTask');
    const result = await this.adapterFetch(`${this.url()}/gmp/scans`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: `securityiq-${input.name}`,
        device_id: input.deviceId ?? input.name,
        target: input.target,
        scan_profile: input.scanProfile,
        credential_ref: input.credentialRef ?? null,
        credential_type: input.credentialType ?? null,
      }),
    }, 30_000);
    if (!result?.taskId || !result?.targetId) throw new GreenboneAdapterError(502, 'greenbone_invalid_response', 'Greenbone did not return a scan task.');
    return { taskId: result.taskId, targetId: result.targetId };
  }
  async startScan(taskId: string): Promise<{ reportId: string | null; status: string }> { const result = await this.fetchJson(`${this.url()}/gmp/tasks/${encodeURIComponent(taskId)}/start`, { method: 'POST' }); return { reportId: null, status: result.status ?? 'queued' }; }
  async scanStatus(taskId: string): Promise<{ status: string; progress: number; reportId: string | null }> { const result = await this.fetchJson(`${this.url()}/gmp/tasks/${encodeURIComponent(taskId)}`); const status = String(result.status ?? 'unknown').toLowerCase(); return { status: /done|completed/.test(status) ? 'completed' : status, progress: Number(result.progress ?? (/done|completed/.test(status) ? 100 : 0)), reportId: result.latest_report_id ?? null }; }
  async reportFindings(reportId: string): Promise<{ scanEndedAt: Date; findings: any[] }> { const result = await this.fetchJson(`${this.url()}/gmp/reports/${encodeURIComponent(reportId)}/findings`); return { scanEndedAt: new Date(), findings: result.findings ?? [] }; }
  async collect(_since: Date): Promise<CanonicalObservation[]> { return []; }

  private assertConfigured(operation: string): void {
    if (!this.isConfigured()) throw new Error(`Greenbone adapter is not configured; cannot ${operation}. Set GREENBONE_ADAPTER_URL.`);
  }

  private async adapterFetch(url: string, init: RequestInit, timeoutMs = 30_000): Promise<any> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { ...init, signal: controller.signal });
      const text = await response.text();
      let body: any = null;
      try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
      if (response.ok) return body;

      const detail = body?.detail ?? body ?? {};
      const code = String(detail?.code ?? 'greenbone_adapter_unavailable');
      const publicMessage = this.publicMessage(code, response.status);
      this.logger.error(JSON.stringify({
        event: 'greenbone.adapter.request.failed', status: response.status,
        code, responseBody: body,
      }));
      throw new GreenboneAdapterError(response.status, code, publicMessage,
        typeof detail === 'object' && detail ? detail : undefined);
    } catch (error: any) {
      if (error instanceof GreenboneAdapterError) throw error;
      const timedOut = error?.name === 'AbortError';
      const code = timedOut ? 'greenbone_adapter_timeout' : 'greenbone_adapter_unavailable';
      this.logger.error(JSON.stringify({ event: 'greenbone.adapter.request.failed', code, error: String(error?.message ?? error) }));
      throw new GreenboneAdapterError(503, code,
        timedOut ? 'The Greenbone adapter timed out.' : 'The Greenbone adapter is unavailable.');
    } finally {
      clearTimeout(timer);
    }
  }

  private publicMessage(code: string, status: number): string {
    switch (code) {
      case 'invalid_scan_profile': return 'The selected scan profile is not supported.';
      case 'greenbone_configuration_unavailable': return 'The selected scan configuration is not installed or has not been provisioned.';
      case 'greenbone_task_creation_failed': return 'Greenbone could not create the scan task.';
      default: return status === 503 ? 'The Greenbone adapter or GMP service is unavailable.' : 'Greenbone could not start the scan.';
    }
  }
}
