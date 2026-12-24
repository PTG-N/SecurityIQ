import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AlertsService } from '../alerts/alerts.service';
import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { StoredEvent } from '../event-store/event-query';
import { raiseForDetection } from '../soc/alert-raiser';
import { bindTenant, isUuid } from '../soc/util';
import { DetectionContentService } from './content.service';
import { Compiled, DetException, Engine, EngineEvent, EVENT_TYPES, Hit, matchException, riskScore } from './engine';
import { DetectionLibrary } from './library.provider';

const RULE_ID_RE = /^SIQ-(WIN|LNX|ANY)-[A-Z][A-Z0-9]{1,5}-[0-9]{3}$/;
const WINDOW_MS = 10 * 60_000;
const BATCH = 5000;
const MAX_ENGINES = 50_000;

/** Seconds an event must have been stored before it is read (see the SOC pipeline's SETTLE_SECONDS). */
export const SETTLE_MS = { postgres: 30_000, clickhouse: 15_000 } as const;

/** A stored event in the agent event shape the engine reads (metadata.agent holds the payloads). */
export function toEngineEvent(s: StoredEvent): EngineEvent {
  const a = s.metadata?.agent ?? {};
  const pick = (o: any) => (o && typeof o === 'object' && !Array.isArray(o) ? o : null);
  return {
    event_key: s.event_key, event_type: s.event_type, severity: s.severity, occurred_at: new Date(s.occurred_at), device_id: s.device_id,
    user_name: s.user_name, module: s.module,
    process: pick(a.process) ?? (s.process_name || s.command_line ? { process_name: s.process_name, process_path: s.process_path, command_line: s.command_line } : null),
    file: pick(a.file) ?? (s.file_path ? { file_path: s.file_path, file_hash: s.file_hash } : null),
    registry: pick(a.registry) ?? (s.registry_key ? { registry_key: s.registry_key, registry_value: s.registry_value } : null),
    network: pick(a.network) ?? pick(s.network) ?? (s.domain || s.destination_ip || s.source_ip
      ? { domain: s.domain, destination_ip: s.destination_ip, source_ip: s.source_ip, destination_port: s.destination_port, source_port: s.source_port } : null),
    raw_event: s.raw_event,
  };
}

/** The hour bucket both the device and the server use in the detection key. */
export const detectionKey = (device: string, rule: string, at: Date) => `sdr:${device}:${rule}:${at.toISOString().slice(0, 13)}`;

interface TenantState {
  key: string;
  status: Map<string, 'shadow' | 'active'>;
  compiled: Compiled[];
  exceptions: Map<string, DetException[]>;
  types: string[];
  engines: Map<string, Engine>;
}

export interface HitInput {
  rule: Compiled;
  deviceId: string;
  source: 'agent' | 'server';
  anchor: EngineEvent;
  anchorKey: string;
  occurredAt: Date;
  eventId: string | null;
  ruleVersion: number;
  rulesetVersion: string | null;
  correlation: Record<string, unknown> | null;
}

/**
 * The server half of EDR-02 (DETECTION-CONTENT.md 5): evaluates each
 * tenant's shadow and active rules over new agent events in the event store
 * (PostgreSQL or ClickHouse), takes the agent's own `engine: sdr` detection
 * events, and turns active hits into one detection and one alert through
 * the SOC raiser. Every 10 s.
 */
@Injectable()
export class DetectionContentEngine implements OnModuleDestroy {
  private readonly logger = new Logger('detection-content-engine');
  private readonly tenants = new Map<string, TenantState>();
  private readonly signalStore = new PostgresEventStore();
  private running = false;
  private stopped = false;
  lastRun: { at: Date; tookMs: number; error: string | null; hits: number } | null = null;
  /** Tests only: override the settle delay. */
  settleOverrideMs: number | null = null;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly alerts: AlertsService,
    private readonly store: AgentEventStore,
    private readonly lib: DetectionLibrary,
    private readonly content: DetectionContentService,
  ) {}

  onModuleDestroy() { this.stopped = true; }
  get backend(): 'postgres' | 'clickhouse' { return this.store.backend; }

  @Interval(10_000)
  async tick(): Promise<void> {
    if (this.running || this.stopped || process.env.DETECTION_CONTENT_ENGINE_ENABLED === 'false' || !this.lib.loaded) return;
    this.running = true;
    const started = Date.now();
    let error: string | null = null, hits = 0;
    try {
      const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        try { hits += (await this.runTenant(t.id)).hits; } catch (err) {
          error = String((err as Error)?.message ?? err).slice(0, 500);
          this.logger.error(`tenant ${t.id}: ${error}`);
          await this.ds.transaction(async (m) => {
            await bindTenant(m, t.id);
            await m.query(`UPDATE detection_content_cursor SET last_error = $2, last_run_at = now() WHERE tenant_id = $1`, [t.id, error]);
          }).catch(() => undefined);
        }
      }
    } finally {
      this.lastRun = { at: new Date(), tookMs: Date.now() - started, error, hits };
      this.running = false;
    }
  }

  private async tenantState(m: EntityManager, tenantId: string): Promise<TenantState> {
    await this.content.ensureRules(m, tenantId);
    const rows: any[] = await m.query(
      `SELECT rule_key, status FROM detection_rule WHERE tenant_id = $1 AND domain = 'edr_behaviour' AND status IN ('shadow', 'active') ORDER BY rule_key`, [tenantId]);
    const exc: any[] = await m.query(
      `SELECT id, rule_id, field, op, value, expires_at FROM detection_content_exception WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now()`, [tenantId]);
    const key = JSON.stringify([this.lib.version, rows.map((r) => `${r.rule_key}:${r.status}`), exc.map((x) => x.id).sort()]);
    const cur = this.tenants.get(tenantId);
    if (cur && cur.key === key) return cur;
    const status = new Map<string, 'shadow' | 'active'>();
    const compiled: Compiled[] = [];
    for (const r of rows) {
      const lr = this.lib.rule(r.rule_key);
      if (!lr) continue;
      status.set(r.rule_key, r.status);
      compiled.push(lr.compiled);
    }
    const exceptions = new Map<string, DetException[]>();
    for (const x of exc) {
      const v: DetException = { id: x.id, rule: x.rule_id, field: x.field, op: x.op, value: x.value, expires_at: new Date(x.expires_at).toISOString() };
      exceptions.set(x.rule_id, [...(exceptions.get(x.rule_id) ?? []), v]);
    }
    const types = [...new Set(compiled.flatMap((c) => [...c.types]))];
    // Rule state changed: correlation state starts again (documented).
    const st: TenantState = { key, status, compiled, exceptions, types, engines: new Map() };
    this.tenants.set(tenantId, st);
    return st;
  }

  private async cursor(m: EntityManager, tenantId: string, pipeline: 'raw' | 'signal'): Promise<Date> {
    await m.query(
      `INSERT INTO detection_content_cursor (tenant_id, pipeline, cursor_at) VALUES ($1, $2, now() - interval '10 minutes') ON CONFLICT DO NOTHING`,
      [tenantId, pipeline]);
    const [c] = await m.query(`SELECT cursor_at FROM detection_content_cursor WHERE tenant_id = $1 AND pipeline = $2 FOR UPDATE`, [tenantId, pipeline]);
    return new Date(c.cursor_at);
  }

  private async advance(m: EntityManager, tenantId: string, pipeline: 'raw' | 'signal', to: Date, processed: number, hits: number) {
    await m.query(
      `UPDATE detection_content_cursor SET cursor_at = $3, last_run_at = now(), last_error = NULL, processed = processed + $4, hits = hits + $5
        WHERE tenant_id = $1 AND pipeline = $2`, [tenantId, pipeline, to, processed, hits]);
  }

  /** Read one settled window of events of the given types, halving it until it fits one batch. */
  private async window(m: EntityManager, store: AgentEventStore, tenantId: string, from: Date, settleMs: number, types: string[]) {
    const settled = Date.now() - settleMs;
    if (from.getTime() >= settled || !types.length) return { rows: [] as StoredEvent[], to: from, more: false };
    let to = Math.min(from.getTime() + WINDOW_MS, settled);
    let rows: StoredEvent[] = [];
    for (;;) {
      rows = await store.find({ tenantId, types, ingestedAfter: from, ingestedUntil: new Date(to), orderBy: 'ingested', order: 'asc', limit: BATCH + 1 }, m);
      if (rows.length <= BATCH) break;
      if (to - from.getTime() <= 1) { rows = rows.slice(0, BATCH); break; }
      to = from.getTime() + Math.max(1, Math.floor((to - from.getTime()) / 2));
    }
    return { rows, to: new Date(to), more: to < settled };
  }

  /** One pass for one tenant. Exposed for tests. */
  async runTenant(tenantId: string): Promise<{ raw: number; signal: number; hits: number }> {
    const out = { raw: 0, signal: 0, hits: 0 };
    for (let round = 0; round < 10; round++) {
      const r = await this.ds.transaction(async (m) => {
        await bindTenant(m, tenantId);
        const st = await this.tenantState(m, tenantId);
        const from = await this.cursor(m, tenantId, 'raw');
        const w = await this.window(m, this.store, tenantId, from, this.settleOverrideMs ?? SETTLE_MS[this.store.backend], st.compiled.length ? st.types : [...EVENT_TYPES]);
        const hits = st.compiled.length ? await this.evaluateRaw(m, tenantId, st, w.rows) : 0;
        await this.advance(m, tenantId, 'raw', w.to, w.rows.length, hits);
        return { n: w.rows.length, hits, more: w.more };
      });
      out.raw += r.n; out.hits += r.hits;
      if (!r.more) break;
    }
    for (let round = 0; round < 10; round++) {
      const r = await this.ds.transaction(async (m) => {
        await bindTenant(m, tenantId);
        const st = await this.tenantState(m, tenantId);
        const from = await this.cursor(m, tenantId, 'signal');
        const w = await this.window(m, this.signalStore, tenantId, from, this.settleOverrideMs ?? SETTLE_MS.postgres, ['detection']);
        let hits = 0;
        for (const s of w.rows) {
          const raw = s.raw_event ?? {};
          if (raw.engine !== 'sdr' || !s.device_id || !s.rule_id || !RULE_ID_RE.test(s.rule_id)) continue;
          const lr = this.lib.rule(s.rule_id);
          if (!lr || !st.status.has(s.rule_id)) continue;
          const anchor = toEngineEvent(s);
          const anchorAt = typeof raw.anchor_occurred_at === 'string' && !Number.isNaN(Date.parse(raw.anchor_occurred_at)) ? new Date(raw.anchor_occurred_at) : new Date(s.occurred_at);
          if (await this.recordHit(m, tenantId, st, {
            rule: lr.compiled, deviceId: s.device_id, source: 'agent', anchor,
            anchorKey: typeof raw.anchor_event_key === 'string' && raw.anchor_event_key ? raw.anchor_event_key.slice(0, 200) : s.event_key,
            occurredAt: anchorAt, eventId: isUuid(s.id) ? s.id : null, ruleVersion: Number(raw.rule_version) || lr.compiled.rule.version,
            rulesetVersion: typeof raw.ruleset_version === 'string' ? raw.ruleset_version.slice(0, 64) : null,
            correlation: raw.correlation && typeof raw.correlation === 'object' ? raw.correlation : null,
          })) hits++;
        }
        await this.advance(m, tenantId, 'signal', w.to, w.rows.length, hits);
        return { n: w.rows.length, hits, more: w.more };
      });
      out.signal += r.n; out.hits += r.hits;
      if (!r.more) break;
    }
    return out;
  }

  private async evaluateRaw(m: EntityManager, tenantId: string, st: TenantState, rows: StoredEvent[]): Promise<number> {
    if (!rows.length) return 0;
    const devices = [...new Set(rows.map((r) => r.device_id).filter(Boolean))];
    const plat: Array<{ device_id: string; platform: string }> = await m.query(
      `SELECT device_id, platform FROM device_agent WHERE tenant_id = $1 AND device_id = ANY($2)`, [tenantId, devices]);
    const platformOf = new Map(plat.map((p) => [p.device_id, p.platform]));
    const sorted = [...rows].filter((r) => r.device_id).sort((a, b) =>
      a.device_id.localeCompare(b.device_id) || new Date(a.occurred_at).getTime() - new Date(b.occurred_at).getTime());
    let hits = 0;
    for (const s of sorted) {
      const platform = platformOf.get(s.device_id);
      if (!platform) continue;
      let eng = st.engines.get(s.device_id);
      if (!eng) {
        if (st.engines.size >= MAX_ENGINES) st.engines.delete(st.engines.keys().next().value as string);
        eng = new Engine(platform, st.compiled);
        st.engines.set(s.device_id, eng);
      }
      const ev = toEngineEvent(s);
      for (const h of eng.evaluate(ev)) {
        if (await this.recordHit(m, tenantId, st, this.serverHit(h, s))) hits++;
      }
    }
    return hits;
  }

  private serverHit(h: Hit, s: StoredEvent): HitInput {
    return {
      rule: h.rule, deviceId: s.device_id, source: 'server', anchor: h.anchor, anchorKey: s.event_key, occurredAt: h.anchor.occurred_at,
      eventId: isUuid(s.id) ? s.id : null, ruleVersion: h.rule.rule.version, rulesetVersion: null,
      correlation: h.rule.rule.correlation ? { type: h.rule.rule.correlation.type, count: h.count, timespan_s: h.rule.rule.correlation.timespan_s, group: h.group } : null,
    };
  }

  /**
   * Record one hit. Shadow hits and suppressed hits are only recorded; an
   * active hit becomes (or extends) the detection with the shared key and
   * raises its alert through the SOC raiser. Returns false for a repeat.
   */
  async recordHit(m: EntityManager, tenantId: string, st: TenantState, h: HitInput): Promise<boolean> {
    const r = h.rule.rule;
    const lifecycle = st.status.get(r.id);
    if (!lifecycle) return false;
    const exceptionId = matchException(st.exceptions.get(r.id), h.anchor, new Date());
    const p = h.anchor.process ?? {}, f = h.anchor.file ?? {}, g = h.anchor.registry ?? {}, n = h.anchor.network ?? {};
    const cut = (v: unknown, k = 500) => (typeof v === 'string' && v ? v.slice(0, k) : undefined);
    const evidence = {
      event_type: h.anchor.event_type, user_name: cut(h.anchor.user_name, 200), process_name: cut(p.process_name, 200), command_line: cut(p.command_line),
      parent_name: cut(p.parent_name, 200), file_path: cut(f.file_path), registry_key: cut(g.registry_key), registry_value: cut(g.registry_value, 200),
      domain: cut(n.domain, 300), destination_ip: cut(n.destination_ip, 64), source_ip: cut(n.source_ip, 64), correlation: h.correlation ?? undefined,
    };
    const outcome = exceptionId ? 'suppressed' : lifecycle === 'shadow' ? 'shadow' : 'raised';
    const ins = await m.query(
      `INSERT INTO detection_content_hit (tenant_id, rule_id, rule_version, device_id, source, lifecycle, outcome, anchor_event_key, anchor_event_type,
                                          occurred_at, exception_id, ruleset_version, evidence, latency_ms)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14)
       ON CONFLICT (tenant_id, rule_id, device_id, anchor_event_key, source) DO NOTHING RETURNING id`,
      [tenantId, r.id, h.ruleVersion, h.deviceId, h.source, lifecycle, outcome, h.anchorKey, h.anchor.event_type, h.occurredAt, exceptionId,
        h.rulesetVersion, JSON.stringify(evidence), Math.max(0, Date.now() - h.occurredAt.getTime())]);
    if (!ins.length) return false;
    if (outcome !== 'raised') return true;
    const hitId = ins[0].id;
    const [crit] = await m.query(`SELECT business_criticality FROM endpoint WHERE tenant_id = $1 AND device_id = $2`, [tenantId, h.deviceId]);
    const criticality = crit?.business_criticality ?? 'medium';
    const risk = riskScore(r.severity, r.confidence, criticality);
    const key = detectionKey(h.deviceId, r.id, h.occurredAt);
    const what = [evidence.process_name && `process ${evidence.process_name}`, evidence.command_line && `command line "${evidence.command_line.slice(0, 200)}"`,
      evidence.file_path && `file ${evidence.file_path}`, evidence.registry_key && `registry ${evidence.registry_key}${evidence.registry_value ? `\\${evidence.registry_value}` : ''}`,
      evidence.domain && `domain ${evidence.domain}`, evidence.source_ip && `source ${evidence.source_ip}`].filter(Boolean).join(', ');
    const explanation = `${r.description} Matched ${what || h.anchor.event_type}${h.correlation ? ` (${(h.correlation as any).count} events in ${(h.correlation as any).timespan_s} s)` : ''}. `
      + `ATT&CK ${r.attack.technique} (${r.attack.tactic}); severity ${r.severity}, confidence ${r.confidence}, asset criticality ${criticality}, risk ${risk}.`;
    const ev = [{ id: h.eventId ?? hitId, kind: 'detection_content_hit', hit_id: hitId, source: h.source, event_key: h.anchorKey, ...evidence, occurred_at: h.occurredAt.toISOString() }];
    const [row] = await m.query(
      `INSERT INTO detection (tenant_id, detection_key, rule_id, rule_version, name, device_id, severity, technique, mitre_technique, mitre_tactic,
                              confidence, explanation, evidence, actionable, status, detected_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'behaviour_rule', $8, $9, $10, $11, $12::jsonb, true, 'new', $13)
       ON CONFLICT (tenant_id, detection_key) DO UPDATE SET
         detected_at = GREATEST(detection.detected_at, EXCLUDED.detected_at),
         evidence = (SELECT coalesce(jsonb_agg(x ORDER BY n), '[]'::jsonb) FROM (
                       SELECT x, n FROM jsonb_array_elements(EXCLUDED.evidence || detection.evidence) WITH ORDINALITY AS t(x, n) ORDER BY n LIMIT 20) s),
         updated_at = now()
       RETURNING *`,
      [tenantId, key, r.id, String(r.version), r.title.slice(0, 300), h.deviceId, r.severity, r.attack.technique, r.attack.tactic, r.confidence,
        explanation.slice(0, 2000), JSON.stringify(ev), h.occurredAt]);
    const res = await raiseForDetection(this.alerts, m, tenantId, row, h.eventId ?? undefined);
    if (res !== 'raised') {
      await m.query(`UPDATE detection_content_hit SET outcome = 'generation_off', detection_key = $3, risk_score = $4, criticality = $5 WHERE tenant_id = $1 AND id = $2`,
        [tenantId, hitId, key, risk, criticality]);
      return true;
    }
    const meta = { rule_id: r.id, rule_version: r.version, title: r.title, technique: r.attack.technique, technique_name: r.attack.technique_name, tactic: r.attack.tactic,
      severity: r.severity, confidence: r.confidence, criticality, risk_score: risk, source: h.source, detection_key: key,
      first_latency_ms: Math.max(0, Date.now() - h.occurredAt.getTime()) };
    const [alert] = rowsOfQuery(await m.query(
      `UPDATE alert SET metadata = jsonb_set(coalesce(metadata, '{}'::jsonb), '{detection_content}',
              CASE WHEN metadata ? 'detection_content'
                   THEN (metadata -> 'detection_content') || jsonb_build_object('risk_score', GREATEST((metadata -> 'detection_content' ->> 'risk_score')::int, $3::int),
                                                                                 'criticality', $4::text, 'hits', coalesce((metadata -> 'detection_content' ->> 'hits')::int, 1) + 1)
                   ELSE $5::jsonb || '{"hits": 1}'::jsonb END),
              updated_at = now()
        WHERE tenant_id = $1 AND alert_key = $2 RETURNING id`, [tenantId, `AGENT:${key}`, risk, criticality, JSON.stringify(meta)]));
    await m.query(`UPDATE detection_content_hit SET detection_key = $3, alert_id = $4, risk_score = $5, criticality = $6 WHERE tenant_id = $1 AND id = $2`,
      [tenantId, hitId, key, alert?.id ?? null, risk, criticality]);
    return true;
  }
}

function rowsOfQuery(r: any): any[] {
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && typeof r[1] === 'number') return r[0];
  return r ?? [];
}
