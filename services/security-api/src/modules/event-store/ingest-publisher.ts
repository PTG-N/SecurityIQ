import { HttpException, Logger } from '@nestjs/common';
import { eventId } from './event-id';
import { EventStoreConfig } from './event-store.config';

/** The envelope row: exactly the fields services/ingest (envelope.Row) accepts. */
const ENVELOPE_FIELDS = [
  'tenant_id', 'event_key', 'event_type', 'severity', 'occurred_at', 'device_id', 'hostname', 'user_name', 'source_ip',
  'destination_ip', 'source_port', 'destination_port', 'process_name', 'process_path', 'command_line', 'file_path', 'file_hash',
  'rule_id', 'rule_description', 'mitre_technique', 'mitre_tactic', 'registry_key', 'registry_value', 'response_status',
  'raw_event', 'metadata',
] as const;

export interface PublishBatch {
  tenantId: string;
  deviceId: string;
  receivedAt: Date;
  schemaVersion: string;
  agentVersion: string;
  dropped: number;
  /** security_event rows as toSecurityEventRow maps them. */
  rows: Record<string, unknown>[];
}

/** 503 + Retry-After: the agent keeps the batch in its spool and re-sends it. */
export class PipelineUnavailableError extends HttpException {
  constructor() {
    super({ type: 'https://securityiq/errors/event-pipeline', title: 'Event pipeline unavailable; retry later', status: 503 }, 503);
  }
}

export function toEnvelopeRow(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { id: eventId(String(row.tenant_id), String(row.event_key)) };
  for (const f of ENVELOPE_FIELDS) out[f] = row[f] ?? null;
  return out;
}

/**
 * agent-control -> ingest service (POST /v1/publish, bearer token). The
 * ingest service answers 202 only after every message of the batch is
 * stored in JetStream; anything else is PipelineUnavailableError.
 */
export class IngestPublisher {
  private readonly logger = new Logger('event-pipeline');

  constructor(private readonly cfg: Pick<EventStoreConfig, 'ingestUrl' | 'ingestToken'>, private readonly fetchImpl: typeof fetch = fetch,
    private readonly timeoutMs = 15000) {}

  async publish(b: PublishBatch): Promise<{ messages: number; duplicates: number }> {
    const body = JSON.stringify({
      v: 1, tenant_id: b.tenantId, device_id: b.deviceId, received_at: b.receivedAt.toISOString(),
      schema_version: b.schemaVersion.slice(0, 32), agent_version: b.agentVersion.slice(0, 64), dropped: Math.max(0, Math.floor(b.dropped) || 0),
      rows: b.rows.map(toEnvelopeRow),
    });
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.cfg.ingestUrl}/v1/publish`, {
        method: 'POST', body, signal: ctl.signal,
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.cfg.ingestToken}` },
      });
    } catch (err) {
      this.logger.warn(`device ${b.deviceId}: ingest service unreachable: ${(err as Error).message}`);
      throw new PipelineUnavailableError();
    } finally {
      clearTimeout(timer);
    }
    const text = await res.text().catch(() => '');
    if (res.status !== 202) {
      // 400 here means agent-control and the ingest service disagree about
      // a validated row: a bug, logged loudly; the agent keeps the batch.
      const level = res.status === 503 ? 'warn' : 'error';
      this.logger[level](`device ${b.deviceId}: ingest service answered ${res.status}: ${text.slice(0, 300)}`);
      throw new PipelineUnavailableError();
    }
    try {
      const j = JSON.parse(text);
      return { messages: Number(j.messages ?? 0), duplicates: Number(j.duplicates ?? 0) };
    } catch {
      return { messages: 0, duplicates: 0 };
    }
  }

  /** GET /status of the ingest service (operators; token required). */
  async status(): Promise<Record<string, any> | null> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    try {
      const res = await this.fetchImpl(`${this.cfg.ingestUrl}/status`, { headers: { Authorization: `Bearer ${this.cfg.ingestToken}` }, signal: ctl.signal });
      return res.ok ? ((await res.json()) as Record<string, any>) : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}
