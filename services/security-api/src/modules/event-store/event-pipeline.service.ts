import { Inject, Injectable, Optional } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AgentEventStore } from './event-store';
import { EVENT_STORE_CONFIG, EventStoreConfig } from './event-store.config';
import { IngestPublisher } from './ingest-publisher';

export const INGEST_PUBLISHER = Symbol('INGEST_PUBLISHER');

/** Loss reasons recorded by agent-control (EDR-01.3). */
export type AgentLossReason = 'device_dropped' | 'server_rejected';

/**
 * Adds to the per-device, per-day loss counters in the caller's tenant
 * transaction (agent_event_loss, forced RLS). Both modes.
 */
export async function recordAgentLoss(m: EntityManager, tenantId: string, deviceId: string, reason: AgentLossReason, events: number): Promise<void> {
  const n = Math.floor(events);
  if (!(n > 0)) return;
  await m.query(
    `INSERT INTO agent_event_loss (tenant_id, device_id, day, reason, events, batches, last_at)
     VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date, $3, $4, 1, now())
     ON CONFLICT (tenant_id, device_id, day, reason)
     DO UPDATE SET events = agent_event_loss.events + EXCLUDED.events, batches = agent_event_loss.batches + 1, last_at = now()`,
    [tenantId, deviceId, reason, Math.min(n, 1_000_000)]);
}

/** GET /api/v1/event-pipeline/status: mode, queue, writer, latency and loss. */
@Injectable()
export class EventPipelineService {
  constructor(
    @Inject(EVENT_STORE_CONFIG) private readonly cfg: EventStoreConfig,
    private readonly store: AgentEventStore,
    @Optional() @Inject(INGEST_PUBLISHER) private readonly publisher?: IngestPublisher | null,
  ) {}

  get mode() { return this.cfg.mode; }

  async status(m: EntityManager, tenantId: string, days = 7) {
    const since = new Date(Date.now() - days * 86_400_000);
    const loss = await m.query(
      `SELECT reason, device_id, sum(events)::bigint AS events, sum(batches)::bigint AS batches, max(last_at) AS last_at
         FROM agent_event_loss WHERE tenant_id = $1 AND day >= $2::date GROUP BY reason, device_id ORDER BY events DESC LIMIT 200`,
      [tenantId, since.toISOString().slice(0, 10)]);
    const [hb] = await m.query(
      `SELECT coalesce(sum(h.events_dropped), 0)::bigint AS dropped, count(*) FILTER (WHERE h.events_dropped > 0)::int AS devices
         FROM agent_heartbeat h WHERE h.tenant_id = $1`, [tenantId]);
    const totals: Record<string, number> = { device_dropped: 0, server_rejected: 0 };
    for (const r of loss ?? []) totals[r.reason] = (totals[r.reason] ?? 0) + Number(r.events);
    const last24h = await this.store.count({ tenantId, since: new Date(Date.now() - 86_400_000), limit: 1 }, m);
    const out: Record<string, any> = {
      mode: this.cfg.mode,
      backend: this.store.backend,
      events24h: last24h.events,
      devices24h: last24h.devices,
      lastEventReceivedAt: last24h.lastReceivedAt,
      loss: {
        windowDays: days,
        totals,
        heartbeatEventsDropped: Number(hb?.dropped ?? 0),
        devicesReportingDrops: Number(hb?.devices ?? 0),
        byDevice: (loss ?? []).map((r: any) => ({ reason: r.reason, deviceId: r.device_id, events: Number(r.events), batches: Number(r.batches), lastAt: r.last_at })),
      },
      retention: { searchableDays: this.cfg.mode === 'pipeline' ? 180 : null, archive: 'not configured (EVENT-PIPELINE.md section 4)' },
    };
    if (this.cfg.mode === 'pipeline' && this.publisher) {
      const s = await this.publisher.status();
      out.pipeline = s ? {
        reachable: true, natsConnected: s.nats_connected === true, clickhouseOk: s.clickhouse_ok === true,
        queue: s.stream ? { messages: s.stream.messages, bytes: s.stream.bytes, maxBytes: s.stream.max_bytes,
          oldestPendingAgeSeconds: s.stream.oldest_pending_age_seconds, maxAgeSeconds: s.stream.max_age_seconds } : null,
        consumer: s.consumer ?? null,
        writer: { storedEvents: s.stored_events, storedMessages: s.stored_messages, insertFailures: s.insert_failures,
          lastInsertAt: s.last_insert_at ?? null, lastError: s.last_error || null },
        published: { messages: s.published_messages, events: s.published_events, duplicates: s.duplicate_messages, failures: s.publish_failures },
        serverLoss: s.loss ?? {},
      } : { reachable: false };
      // NFR-04: how long events took from the API to searchable, last hour.
      out.latency = await this.store.latencyLastHour(tenantId);
    }
    return out;
  }
}
