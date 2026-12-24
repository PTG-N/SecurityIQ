import { Injectable, Logger, ServiceUnavailableException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import {
  ChStatement, EventField, EventQuery, EventQueryError, StoredEvent, UUID_RE, chCount, chCountBy, chDistinct, chFind, chLatestByDevice, chPairs, fromChRow, fromPgRow,
  pgCount, pgCountBy, pgDistinct, pgFind, pgLatestByDevice, pgPairs,
} from './event-query';
import { EventStoreConfig } from './event-store.config';

export interface EventCount {
  events: number;
  devices: number;
  lastReceivedAt: Date | null;
}

export interface EventPair {
  a: string;
  b: string;
  events: number;
  lastSeen: Date;
  lastId: string;
}

export interface EventGroup {
  key: string | null;
  events: number;
  devices: number;
}

/**
 * The one way to read agent events (docs/agent/EVENT-PIPELINE.md). Every
 * method takes a typed EventQuery whose tenantId scopes every statement;
 * no method accepts SQL. `m` is the caller's tenant-bound EntityManager:
 * the PostgreSQL store runs on it (row-level security), the ClickHouse store
 * ignores it and scopes by its own tenant predicate plus the row policy.
 */
export abstract class AgentEventStore {
  abstract readonly backend: 'postgres' | 'clickhouse';
  abstract find(q: EventQuery, m: EntityManager): Promise<StoredEvent[]>;
  abstract count(q: EventQuery, m: EntityManager): Promise<EventCount>;
  abstract countBy(q: EventQuery, field: EventField, m: EntityManager): Promise<EventGroup[]>;
  abstract distinct(q: EventQuery, field: EventField, m: EntityManager): Promise<string[]>;
  /** When each device's latest event was received (silence checks). */
  abstract latestByDevice(q: EventQuery, m: EntityManager): Promise<Map<string, Date>>;
  /** Distinct (a, b) pairs with their count, last time and last event id (relationship graphs). */
  abstract pairs(q: EventQuery, a: EventField, b: EventField, m: EntityManager): Promise<EventPair[]>;
  /**
   * Events by id (evidence references). ClickHouse also looks in
   * security_event for ids it does not hold: rows stored before the
   * pipeline was switched on keep their PostgreSQL ids.
   */
  async byIds(tenantId: string, ids: string[], m: EntityManager): Promise<StoredEvent[]> {
    const valid = [...new Set(ids.filter((x) => typeof x === 'string' && UUID_RE.test(x)).map((x) => x.toLowerCase()))].slice(0, 10000);
    if (!valid.length) return [];
    return this.find({ tenantId, ids: valid, limit: valid.length }, m);
  }

  /** Pipeline latency over the last hour (ClickHouse only; null otherwise). */
  async latencyLastHour(_tenantId: string): Promise<PipelineLatency | null> { return null; }
}

export interface PipelineLatency {
  events: number;
  /** API accepted -> searchable in ClickHouse. */
  pipelineMs: { p50: number; p95: number; p99: number; max: number };
  /** On the device -> searchable (includes the agent's batching and clock skew). */
  endToEndMs: { p50: number; p95: number; p99: number };
}

/** Fallback mode: security_event, on the caller's RLS-bound connection. */
@Injectable()
export class PostgresEventStore extends AgentEventStore {
  readonly backend = 'postgres' as const;

  async find(q: EventQuery, m: EntityManager): Promise<StoredEvent[]> {
    const st = pgFind(q);
    return ((await m.query(st.sql, st.params)) ?? []).map(fromPgRow);
  }

  async count(q: EventQuery, m: EntityManager): Promise<EventCount> {
    const st = pgCount(q);
    const [r] = (await m.query(st.sql, st.params)) ?? [];
    return { events: Number(r?.n ?? 0), devices: Number(r?.devices ?? 0), lastReceivedAt: r?.last_received ? new Date(r.last_received) : null };
  }

  async countBy(q: EventQuery, field: EventField, m: EntityManager): Promise<EventGroup[]> {
    const st = pgCountBy(q, field);
    return ((await m.query(st.sql, st.params)) ?? []).map((r: any) => ({ key: r.key ?? null, events: Number(r.n), devices: Number(r.devices) }));
  }

  async distinct(q: EventQuery, field: EventField, m: EntityManager): Promise<string[]> {
    const st = pgDistinct(q, field);
    return ((await m.query(st.sql, st.params)) ?? []).map((r: any) => String(r.key));
  }

  async latestByDevice(q: EventQuery, m: EntityManager): Promise<Map<string, Date>> {
    const st = pgLatestByDevice(q);
    return new Map(((await m.query(st.sql, st.params)) ?? []).map((r: any) => [String(r.key), new Date(r.last)]));
  }

  async pairs(q: EventQuery, a: EventField, b: EventField, m: EntityManager): Promise<EventPair[]> {
    const st = pgPairs(q, a, b);
    return ((await m.query(st.sql, st.params)) ?? []).map((r: any) => ({ a: String(r.a), b: String(r.b), events: Number(r.n),
      lastSeen: new Date(r.last_seen), lastId: String(r.last_id) }));
  }
}

/** Minimal ClickHouse HTTP client for the reader user. */
export class ClickHouseHttp {
  private readonly logger = new Logger('clickhouse');

  constructor(private readonly cfg: Pick<EventStoreConfig, 'clickhouseUrl' | 'clickhouseUser' | 'clickhousePassword' | 'queryTimeoutSeconds'>,
    private readonly fetchImpl: typeof fetch = fetch) {}

  /**
   * Runs one SELECT as the reader. `tenantId` goes in SQL_siq_tenant, which
   * the reader's row policy requires: a query without it is refused by the
   * server, and rows of any other tenant are never returned.
   */
  async select(tenantId: string, st: ChStatement): Promise<any[]> {
    const qs = new URLSearchParams();
    qs.set('SQL_siq_tenant', tenantId.toLowerCase());
    qs.set('max_execution_time', String(this.cfg.queryTimeoutSeconds));
    qs.set('output_format_json_quote_64bit_integers', '0');
    qs.set('default_format', 'JSON');
    for (const [k, v] of Object.entries(st.params)) qs.set(`param_${k}`, v);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), (this.cfg.queryTimeoutSeconds + 5) * 1000);
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.cfg.clickhouseUrl}/?${qs.toString()}`, {
        method: 'POST', body: st.sql, signal: ctl.signal,
        headers: { 'X-ClickHouse-User': this.cfg.clickhouseUser, 'X-ClickHouse-Key': this.cfg.clickhousePassword, 'Content-Type': 'text/plain' },
      });
    } catch (err) {
      this.logger.warn(`event store unreachable: ${(err as Error).message}`);
      throw new ServiceUnavailableException('The event store is unavailable; try again shortly.');
    } finally {
      clearTimeout(timer);
    }
    const text = await res.text();
    if (!res.ok) {
      // The server's message goes to the log only (it can quote the query).
      this.logger.warn(`event store query failed: HTTP ${res.status} ${text.slice(0, 400)}`);
      throw new ServiceUnavailableException('The event store could not answer this query.');
    }
    return (JSON.parse(text).data ?? []) as any[];
  }
}

/** Pipeline mode: siq.events in ClickHouse. */
export class ClickHouseEventStore extends AgentEventStore {
  readonly backend = 'clickhouse' as const;

  constructor(private readonly ch: ClickHouseHttp, private readonly db: string) {
    super();
  }

  async find(q: EventQuery): Promise<StoredEvent[]> {
    return (await this.ch.select(q.tenantId, chFind(q, this.db))).map(fromChRow);
  }

  async count(q: EventQuery): Promise<EventCount> {
    const [r] = await this.ch.select(q.tenantId, chCount(q, this.db));
    const last = Number(r?.last_ms ?? 0);
    return { events: Number(r?.n ?? 0), devices: Number(r?.devices ?? 0), lastReceivedAt: last > 0 ? new Date(last) : null };
  }

  async countBy(q: EventQuery, field: EventField): Promise<EventGroup[]> {
    return (await this.ch.select(q.tenantId, chCountBy(q, field, this.db)))
      .map((r: any) => ({ key: r.key === '' ? null : r.key, events: Number(r.n), devices: Number(r.devices) }));
  }

  async distinct(q: EventQuery, field: EventField): Promise<string[]> {
    return (await this.ch.select(q.tenantId, chDistinct(q, field, this.db))).map((r: any) => String(r.key));
  }

  async latestByDevice(q: EventQuery): Promise<Map<string, Date>> {
    return new Map((await this.ch.select(q.tenantId, chLatestByDevice(q, this.db))).map((r: any) => [String(r.key), new Date(Number(r.last_ms))]));
  }

  async pairs(q: EventQuery, a: EventField, b: EventField): Promise<EventPair[]> {
    return (await this.ch.select(q.tenantId, chPairs(q, a, b, this.db))).map((r: any) => ({ a: String(r.a), b: String(r.b), events: Number(r.n),
      lastSeen: new Date(Number(r.last_ms)), lastId: String(r.last_id) }));
  }

  async byIds(tenantId: string, ids: string[], m: EntityManager): Promise<StoredEvent[]> {
    const found = await super.byIds(tenantId, ids, m);
    const have = new Set(found.map((e) => e.id));
    const missing = [...new Set(ids.filter((x) => typeof x === 'string' && UUID_RE.test(x)).map((x) => x.toLowerCase()))].filter((x) => !have.has(x));
    if (!missing.length || !m) return found;
    const st = pgFind({ tenantId, ids: missing.slice(0, 10000), limit: Math.min(missing.length, 10000) });
    const old = ((await m.query(st.sql, st.params)) ?? []).map(fromPgRow);
    return [...found, ...old].sort((a, b) => b.occurred_at.getTime() - a.occurred_at.getTime());
  }

  async latencyLastHour(tenantId: string): Promise<PipelineLatency | null> {
    if (!UUID_RE.test(tenantId)) throw new EventQueryError('an event query needs the tenant id');
    const [r] = await this.ch.select(tenantId, {
      sql: `SELECT count() AS n,
              quantile(0.5)(p) AS p50, quantile(0.95)(p) AS p95, quantile(0.99)(p) AS p99, max(p) AS pmax,
              quantile(0.5)(e) AS e50, quantile(0.95)(e) AS e95, quantile(0.99)(e) AS e99
              FROM (SELECT toFloat64(dateDiff('millisecond', received_at, ingested_at)) AS p,
                           toFloat64(dateDiff('millisecond', occurred_at, ingested_at)) AS e
                      FROM ${this.db}.events WHERE tenant_id = {tenant:UUID} AND ingested_at > now64(3) - INTERVAL 1 HOUR AND clock_adjusted = 0)`,
      params: { tenant: tenantId.toLowerCase() },
    });
    const v = (x: unknown) => (Number.isFinite(Number(x)) ? Math.round(Number(x)) : 0);
    return { events: Number(r?.n ?? 0), pipelineMs: { p50: v(r?.p50), p95: v(r?.p95), p99: v(r?.p99), max: v(r?.pmax) },
      endToEndMs: { p50: v(r?.e50), p95: v(r?.e95), p99: v(r?.e99) } };
  }
}
