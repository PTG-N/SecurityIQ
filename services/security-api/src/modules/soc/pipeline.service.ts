import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AlertsService } from '../alerts/alerts.service';
import { raiseForDetection, raiseForVulnerability } from './alert-raiser';
import { cidrContains, urlHost } from './threat-intel/indicators';
import { bindTenant, SEV_RANK } from './util';
import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { RAW_TELEMETRY_TYPES, StoredEvent, isRawTelemetryRow } from '../event-store/event-query';

/** A stored event in the pipeline's row shape. */
export function toEventRow(e: StoredEvent): EventRow {
  return { id: e.id, event_key: e.event_key, event_type: e.event_type, severity: e.severity, occurred_at: e.occurred_at.toISOString(),
    rat: e.received_at.toISOString(), device_id: e.device_id, hostname: e.hostname, user_name: e.user_name, destination_ip: e.destination_ip,
    source_ip: e.source_ip, file_hash: e.file_hash, file_path: e.file_path, process_name: e.process_name, rule_id: e.rule_id,
    rule_description: e.rule_description, mitre_technique: e.mitre_technique, mitre_tactic: e.mitre_tactic, url: null, domain: e.domain,
    module: e.module, raw_event: e.raw_event };
}

/**
 * The SOC pipeline (docs/agent/scope/soc.md): agent detection events to
 * detections and alerts, live IOC matching, vulnerability alerting.
 *
 * Every 20 s, per tenant, in a tenant-bound transaction. The cursor is the
 * `received_at` of the last processed agent event. Only events received at
 * least SETTLE_SECONDS ago are read, so an upload transaction that started
 * earlier has committed before its rows are passed (no event is skipped and
 * none is read twice).
 */
export const SETTLE_SECONDS = 60;
/** Pipeline mode: raw events are read this long after they became searchable, in windows of at most RAW_WINDOW_MS. */
export const RAW_SETTLE_SECONDS = 15;
const RAW_WINDOW_MS = 10 * 60_000;
const RAW_BATCH = 20000;
const BATCH = 5000;
const FIRST_RUN_LOOKBACK = '24 hours';

export interface EventRow {
  id: string; event_key: string; event_type: string; severity: string; occurred_at: string; rat: string;
  device_id: string | null; hostname: string | null; user_name: string | null; destination_ip: string | null; source_ip: string | null;
  file_hash: string | null; file_path: string | null; process_name: string | null; rule_id: string | null; rule_description: string | null;
  mitre_technique: string | null; mitre_tactic: string | null; url: string | null; domain: string | null; module: string | null; raw_event: any;
}

export interface MatchCandidate { field: 'file_hash' | 'destination_ip' | 'source_ip' | 'domain' | 'url'; value: string; types: string[] }

/** What an agent event offers for IOC matching. Pure. */
export function candidates(e: Pick<EventRow, 'event_type' | 'file_hash' | 'destination_ip' | 'source_ip' | 'domain' | 'url'>): MatchCandidate[] {
  const out: MatchCandidate[] = [];
  if (e.file_hash && /^[0-9a-f]{64}$/.test(e.file_hash.toLowerCase())) out.push({ field: 'file_hash', value: e.file_hash.toLowerCase(), types: ['sha256'] });
  const ipType = (ip: string) => (ip.includes(':') ? 'ipv6' : 'ipv4');
  if (e.destination_ip) out.push({ field: 'destination_ip', value: e.destination_ip.toLowerCase(), types: [ipType(e.destination_ip)] });
  // An inbound logon's source address is the remote party.
  if (e.source_ip && e.event_type === 'logon') out.push({ field: 'source_ip', value: e.source_ip.toLowerCase(), types: [ipType(e.source_ip)] });
  const domains = new Set<string>();
  if (e.domain) domains.add(e.domain.toLowerCase().replace(/\.$/, ''));
  if (e.url) {
    out.push({ field: 'url', value: e.url, types: ['url'] });
    const h = urlHost(e.url);
    if (h) domains.add(h);
  }
  for (const d of domains) out.push({ field: 'domain', value: d, types: ['domain'] });
  return out;
}

/** A domain and its parent domains (not the bare TLD), so `evil.example` matches `a.evil.example`. */
export function domainSuffixes(d: string): string[] {
  const parts = d.split('.');
  const out: string[] = [];
  for (let i = 0; i < parts.length - 1; i++) out.push(parts.slice(i).join('.'));
  return out;
}

export const iocDetectionKey = (device: string, indicatorId: string) => `ioc:${device}:${indicatorId}`;
const DETECTION_SEV = (s: string) => (['critical', 'high', 'medium', 'low'].includes(s) ? s : 'low');

@Injectable()
export class SocPipelineService implements OnModuleDestroy {
  private readonly logger = new Logger('soc-pipeline');
  private running = false;
  private stopped = false;
  lastRun: { at: Date; tookMs: number; error: string | null } | null = null;

  constructor(@InjectDataSource() private readonly ds: DataSource, private readonly alerts: AlertsService,
    private readonly store: AgentEventStore = new PostgresEventStore()) {}

  onModuleDestroy() { this.stopped = true; }

  @Interval(20_000)
  async tick(): Promise<void> {
    if (this.running || this.stopped || process.env.SOC_PIPELINE_ENABLED === 'false') return;
    this.running = true;
    const started = Date.now();
    let error: string | null = null;
    try {
      const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        try { await this.runTenant(t.id); } catch (err) {
          error = String((err as Error)?.message ?? err).slice(0, 500);
          this.logger.error(`tenant ${t.id}: ${error}`);
          await this.ds.transaction(async (m) => {
            await bindTenant(m, t.id);
            await m.query(`UPDATE soc_pipeline_cursor SET last_error = $2, last_run_at = now() WHERE tenant_id = $1 AND pipeline = 'events'`, [t.id, error]);
          }).catch(() => undefined);
        }
      }
    } finally {
      this.lastRun = { at: new Date(), tookMs: Date.now() - started, error };
      this.running = false;
    }
  }

  /** One full pass for one tenant. Exposed for reconcile and tests. */
  async runTenant(tenantId: string): Promise<{ events: number; detections: number; iocMatches: number; alerts: number; suppressed: number; vulnAlerts: number; engineAlerts: number }> {
    const totals = { events: 0, detections: 0, iocMatches: 0, alerts: 0, suppressed: 0, vulnAlerts: 0, engineAlerts: 0 };
    for (let round = 0; round < 20; round++) {
      const r = await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); return this.eventsBatch(m, tenantId); });
      totals.events += r.events; totals.detections += r.detections; totals.iocMatches += r.iocMatches;
      totals.alerts += r.alerts; totals.suppressed += r.suppressed;
      if (!r.more) break;
    }
    if (this.store.backend === 'clickhouse') {
      // Pipeline mode: raw telemetry is only in the event store; match it there too.
      for (let round = 0; round < 20; round++) {
        const r = await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); return this.rawEventsBatch(m, tenantId); });
        totals.events += r.events; totals.iocMatches += r.iocMatches; totals.alerts += r.alerts; totals.suppressed += r.suppressed;
        if (!r.more) break;
      }
    }
    const v = await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); return this.vulnAndEngine(m, tenantId); });
    totals.vulnAlerts = v.vulnAlerts; totals.engineAlerts = v.engineAlerts; totals.suppressed += v.suppressed;
    return totals;
  }

  /** Process one batch of agent events after the cursor. */
  async eventsBatch(m: EntityManager, tenantId: string) {
    const out = { events: 0, detections: 0, iocMatches: 0, alerts: 0, suppressed: 0, more: false };
    const [cur] = await m.query(`SELECT cursor_at::text AS c FROM soc_pipeline_cursor WHERE tenant_id = $1 AND pipeline = 'events' FOR UPDATE`, [tenantId]);
    const cursor: string = cur?.c ?? (await m.query(`SELECT (now() - interval '${FIRST_RUN_LOOKBACK}')::text AS c`))[0].c;
    const cols = `id, event_key, event_type, severity, occurred_at::text AS occurred_at, received_at::text AS rat, device_id, hostname, user_name,
      host(destination_ip) AS destination_ip, host(source_ip) AS source_ip, file_hash, file_path, process_name, rule_id, rule_description,
      mitre_technique, mitre_tactic, url, metadata->'agent'->'network'->>'domain' AS domain, metadata->'agent'->>'module' AS module, raw_event`;
    let rows: EventRow[] = await m.query(
      `SELECT ${cols} FROM security_event
        WHERE tenant_id = $1 AND source = 'AGENT' AND received_at > $2::timestamptz AND received_at <= now() - interval '${SETTLE_SECONDS} seconds'
        ORDER BY received_at LIMIT ${BATCH}`, [tenantId, cursor]);
    let next = cursor;
    if (rows.length) {
      if (rows.length === BATCH) {
        // Never split rows that share one received_at (one upload transaction).
        const last = rows[rows.length - 1].rat;
        rows = rows.filter((r) => r.rat !== last);
        const same: EventRow[] = await m.query(`SELECT ${cols} FROM security_event WHERE tenant_id = $1 AND source = 'AGENT' AND received_at = $2::timestamptz LIMIT 50000`, [tenantId, last]);
        rows.push(...same);
        out.more = true;
        next = last;
      } else next = rows[rows.length - 1].rat;
    }
    out.events = rows.length;

    for (const e of rows.filter((x) => x.event_type === 'detection' && x.device_id)) {
      const r = await this.agentDetection(m, tenantId, e);
      if (r) { out.detections += 1; out[r === 'raised' ? 'alerts' : 'suppressed'] += 1; }
    }
    const ioc = await this.matchIndicators(m, tenantId, rows, 'live', null);
    out.iocMatches += ioc.matches; out.alerts += ioc.alerts; out.suppressed += ioc.suppressed;

    await m.query(
      `INSERT INTO soc_pipeline_cursor (tenant_id, pipeline, cursor_at, last_run_at, last_error, processed)
       VALUES ($1, 'events', $2::timestamptz, now(), NULL, $3)
       ON CONFLICT (tenant_id, pipeline) DO UPDATE SET cursor_at = EXCLUDED.cursor_at, last_run_at = now(), last_error = NULL,
         processed = soc_pipeline_cursor.processed + EXCLUDED.processed`, [tenantId, next, rows.length]);
    return out;
  }

  /**
   * Pipeline mode (docs/agent/EVENT-PIPELINE.md): live IOC matching over the
   * raw telemetry that is stored only in ClickHouse. The cursor is the time
   * the event became searchable (ingested_at), settled by RAW_SETTLE_SECONDS;
   * a window that holds more than RAW_BATCH events is halved until it fits,
   * so no event is skipped or read twice.
   */
  async rawEventsBatch(m: EntityManager, tenantId: string) {
    const out = { events: 0, iocMatches: 0, alerts: 0, suppressed: 0, more: false };
    const [cur] = await m.query(`SELECT cursor_at FROM event_store_cursor WHERE tenant_id = $1 AND pipeline = 'ioc_raw' FOR UPDATE`, [tenantId]);
    const from: Date = cur?.cursor_at ? new Date(cur.cursor_at) : new Date(Date.now() - 24 * 3600_000);
    const settled = Date.now() - RAW_SETTLE_SECONDS * 1000;
    if (from.getTime() >= settled) return out;
    let to = Math.min(from.getTime() + RAW_WINDOW_MS, settled);
    let rows: StoredEvent[] = [];
    for (;;) {
      rows = await this.store.find({ tenantId, types: [...RAW_TELEMETRY_TYPES], ingestedAfter: from, ingestedUntil: new Date(to),
        orderBy: 'ingested', order: 'asc', limit: RAW_BATCH + 1 }, m);
      if (rows.length <= RAW_BATCH) break;
      if (to - from.getTime() <= 1) {
        this.logger.warn(`tenant ${tenantId}: more than ${RAW_BATCH} raw events became searchable in one millisecond; matching the first ${RAW_BATCH}`);
        rows = rows.slice(0, RAW_BATCH);
        break;
      }
      to = from.getTime() + Math.max(1, Math.floor((to - from.getTime()) / 2));
    }
    out.more = to < settled;
    const live = rows.filter((e) => isRawTelemetryRow(e)).map(toEventRow);
    out.events = live.length;
    const ioc = await this.matchIndicators(m, tenantId, live, 'live', null);
    out.iocMatches += ioc.matches; out.alerts += ioc.alerts; out.suppressed += ioc.suppressed;
    await m.query(
      `INSERT INTO event_store_cursor (tenant_id, pipeline, cursor_at, last_run_at, last_error, processed)
       VALUES ($1, 'ioc_raw', $2, now(), NULL, $3)
       ON CONFLICT (tenant_id, pipeline) DO UPDATE SET cursor_at = EXCLUDED.cursor_at, last_run_at = now(), last_error = NULL,
         processed = event_store_cursor.processed + EXCLUDED.processed`, [tenantId, new Date(to), live.length]);
    return out;
  }

  /** An agent `detection` event becomes a detection (one per device and rule) and an alert. */
  private async agentDetection(m: EntityManager, tenantId: string, e: EventRow): Promise<'raised' | 'suppressed' | null> {
    // Behaviour-rule hits (raw_event.engine = sdr) belong to the detection-content engine (DETECTION-CONTENT.md 5).
    if (e.raw_event?.engine === 'sdr') return null;
    const rule = (e.rule_id || e.rule_description || `${e.module ?? 'agent'}.detection`).slice(0, 200);
    const key = `agent:${e.device_id}:${rule}`.slice(0, 400);
    const seen = await m.query(`SELECT 1 FROM detection WHERE tenant_id = $1 AND detection_key = $2 AND evidence @> $3::jsonb`,
      [tenantId, key, JSON.stringify([{ id: e.id }])]);
    if (seen.length) return null;
    const evidence = [{ id: e.id, kind: 'agent_event', event_key: e.event_key, event_type: e.event_type, occurred_at: e.occurred_at,
      module: e.module, file_path: e.file_path, file_hash: e.file_hash, process_name: e.process_name }];
    const what = [e.file_path && `file ${e.file_path}`, e.process_name && `process ${e.process_name}`].filter(Boolean).join(', ');
    const explanation = `The SecurityIQ agent's ${e.module ?? 'agent'} module reported ${rule}${what ? ` (${what})` : ''}${e.rule_description && e.rule_description !== rule ? `: ${e.rule_description}` : ''}.`;
    const [row] = await m.query(
      `INSERT INTO detection (tenant_id, detection_key, rule_id, rule_version, name, device_id, severity, technique, mitre_technique, mitre_tactic,
                              confidence, explanation, evidence, actionable, status, detected_at)
       VALUES ($1, $2, $3, 'agent', $4, $5, $6, $7, $8, $9, 0.9, $10, $11::jsonb, true, 'new', $12)
       ON CONFLICT (tenant_id, detection_key) DO UPDATE SET
         detected_at = GREATEST(detection.detected_at, EXCLUDED.detected_at),
         severity = CASE WHEN array_position(ARRAY['low','medium','high','critical'], EXCLUDED.severity)
                             > array_position(ARRAY['low','medium','high','critical'], detection.severity) THEN EXCLUDED.severity ELSE detection.severity END,
         evidence = (SELECT coalesce(jsonb_agg(x ORDER BY n), '[]'::jsonb) FROM (
                       SELECT x, n FROM jsonb_array_elements(EXCLUDED.evidence || detection.evidence) WITH ORDINALITY AS t(x, n) ORDER BY n LIMIT 20) s),
         updated_at = now()
       RETURNING *`,
      [tenantId, key, rule, (e.rule_description || rule).slice(0, 300), e.device_id, DETECTION_SEV(e.severity), e.module === 'prevent' ? 'malware' : 'process_behavior',
        e.mitre_technique, e.mitre_tactic, explanation.slice(0, 2000), JSON.stringify(evidence), e.occurred_at]);
    return raiseForDetection(this.alerts, m, tenantId, row, e.id);
  }

  /**
   * Match events against active, unexpired indicators. Used live (new events)
   * and by retro-hunts. Returns counts; every write is idempotent.
   */
  async matchIndicators(m: EntityManager, tenantId: string, rows: EventRow[], mode: 'live' | 'retro', huntId: string | null) {
    const out = { matches: 0, alerts: 0, suppressed: 0, devices: new Set<string>() };
    const perEvent = rows.map((e) => ({ e, c: candidates(e) })).filter((x) => x.c.length);
    if (!perEvent.length) return out;
    const hashes = new Set<string>(); const ips = new Set<string>(); const domains = new Set<string>(); const urls = new Set<string>();
    for (const { c } of perEvent) for (const x of c) {
      if (x.field === 'file_hash') hashes.add(x.value);
      else if (x.field === 'destination_ip' || x.field === 'source_ip') ips.add(x.value);
      else if (x.field === 'domain') domainSuffixes(x.value).forEach((d) => domains.add(d));
      else urls.add(x.value);
    }
    // Lane ti (THREAT-INTEL.md 2): false positives never match, CIDR blocks
    // match the addresses inside them, and allow-listed values are skipped.
    const inds: any[] = await m.query(
      `SELECT id, type, value, confidence, severity, tlp, source, description FROM ti_indicator
        WHERE tenant_id = $1 AND active AND NOT false_positive AND (valid_until IS NULL OR valid_until > now())
          AND ((type = 'sha256' AND value = ANY($2)) OR (type IN ('ipv4', 'ipv6') AND value = ANY($3))
               OR (type = 'domain' AND value = ANY($4)) OR (type = 'url' AND value = ANY($5))
               OR (type = 'cidr' AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS ip(v) WHERE ip.v::inet <<= ti_indicator.value::cidr)))`,
      [tenantId, [...hashes], [...ips], [...domains], [...urls]]);
    if (!inds.length) return out;
    const allow = await allowedValues(m, tenantId, [...hashes], [...ips], [...domains]);
    const index = new Map<string, any[]>();
    const cidrs = inds.filter((i) => i.type === 'cidr');
    for (const i of inds) {
      const k = `${i.type === 'ipv6' ? 'ipv4' : i.type}|${i.value}`;
      index.set(k, [...(index.get(k) ?? []), i]);
    }
    for (const { e, c } of perEvent) {
      for (const x of c) {
        if (allow.covers(x.field, x.value)) continue;
        let hits: any[] = [];
        if (x.field === 'file_hash') hits = index.get(`sha256|${x.value}`) ?? [];
        else if (x.field === 'destination_ip' || x.field === 'source_ip') {
          hits = [...(index.get(`ipv4|${x.value}`) ?? []), ...cidrs.filter((i) => cidrContains(i.value, x.value))];
        } else if (x.field === 'url') hits = index.get(`url|${x.value}`) ?? [];
        else hits = domainSuffixes(x.value).flatMap((d) => index.get(`domain|${d}`) ?? []);
        for (const ind of hits) {
          const ins = await m.query(
            `INSERT INTO ti_match (tenant_id, indicator_id, event_id, event_key, event_type, device_id, matched_field, matched_value, occurred_at, mode, hunt_id, detection_key)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (tenant_id, indicator_id, event_id) DO NOTHING RETURNING id`,
            [tenantId, ind.id, e.id, e.event_key, e.event_type, e.device_id, x.field, x.value.slice(0, 2048), e.occurred_at, mode, huntId,
              e.device_id ? iocDetectionKey(e.device_id, ind.id) : null]);
          if (!ins.length) continue;
          out.matches += 1;
          if (e.device_id) out.devices.add(e.device_id);
          await m.query(`UPDATE ti_indicator SET last_seen = GREATEST(last_seen, $3::timestamptz) WHERE tenant_id = $1 AND id = $2`, [tenantId, ind.id, e.occurred_at]);
          if (!e.device_id) continue;
          const r = await this.iocDetection(m, tenantId, e, ind, x, ins[0].id, mode);
          out[r === 'raised' ? 'alerts' : 'suppressed'] += 1;
        }
      }
    }
    return out;
  }

  private async iocDetection(m: EntityManager, tenantId: string, e: EventRow, ind: any, x: MatchCandidate, matchId: string, mode: string) {
    const ruleId = `SIQ.IOC.${String(ind.type).toUpperCase()}`;
    const key = iocDetectionKey(e.device_id!, ind.id);
    const name = `Threat intelligence match: ${ind.type} indicator (${ind.source === 'manual' ? 'manual' : `feed ${ind.source}`})`;
    const explanation = `${mode === 'retro' ? 'A retro-hunt found' : 'The agent reported'} ${e.event_type} with ${x.field} ${x.value.slice(0, 300)}, `
      + `which matches an active ${ind.type} indicator (confidence ${ind.confidence}, TLP:${String(ind.tlp).toUpperCase()}).`;
    const evidence = [{ id: e.id, kind: 'ioc_match', match_id: matchId, indicator_id: ind.id, event_key: e.event_key, event_type: e.event_type,
      field: x.field, value: x.value.slice(0, 300), occurred_at: e.occurred_at, mode }];
    const [row] = await m.query(
      `INSERT INTO detection (tenant_id, detection_key, rule_id, rule_version, name, device_id, severity, technique, confidence, explanation, evidence, actionable, status, detected_at)
       VALUES ($1, $2, $3, 'ti', $4, $5, $6, 'threat_intel', $7, $8, $9::jsonb, true, 'new', $10)
       ON CONFLICT (tenant_id, detection_key) DO UPDATE SET detected_at = GREATEST(detection.detected_at, EXCLUDED.detected_at),
         evidence = (SELECT coalesce(jsonb_agg(x ORDER BY n), '[]'::jsonb) FROM (
                       SELECT x, n FROM jsonb_array_elements(EXCLUDED.evidence || detection.evidence) WITH ORDINALITY AS t(x, n) ORDER BY n LIMIT 20) s),
         updated_at = now()
       RETURNING *`,
      [tenantId, key, ruleId, name, e.device_id, DETECTION_SEV(ind.severity), Math.min(1, Math.max(0, ind.confidence / 100)),
        explanation, JSON.stringify(evidence), e.occurred_at]);
    return raiseForDetection(this.alerts, m, tenantId, row, e.id);
  }

  /** Vulnerability alert policy, and posture-engine detections that have no alert. */
  async vulnAndEngine(m: EntityManager, tenantId: string) {
    const out = { vulnAlerts: 0, engineAlerts: 0, suppressed: 0 };
    const [p] = await m.query(`SELECT * FROM soc_vuln_alert_policy WHERE tenant_id = $1`, [tenantId]);
    if (p?.enabled) {
      const minRank = SEV_RANK[p.min_severity] ?? 4;
      const sevs = Object.keys(SEV_RANK).filter((s) => SEV_RANK[s] >= minRank && s !== 'info');
      const rows: any[] = await m.query(
        `SELECT f.device_id, f.hostname, f.vuln_id, f.cve_id, f.component, f.severity, f.cvss_score, f.kev, f.summary, f.first_seen_at
           FROM vuln_finding f
          WHERE f.tenant_id = $1 AND f.state = 'open'
            AND (($2 AND f.kev) OR (f.severity = ANY($3) AND ($4::numeric IS NULL OR f.cvss_score >= $4::numeric)))
            AND NOT EXISTS (SELECT 1 FROM alert a WHERE a.tenant_id = f.tenant_id AND a.alert_key = 'AGENT:VULN:' || f.device_id || ':' || f.vuln_id)
          ORDER BY f.kev DESC, f.cvss_score DESC NULLS LAST LIMIT 500`,
        [tenantId, p.kev_always, sevs, p.min_cvss]);
      for (const f of rows) {
        const r = await raiseForVulnerability(this.alerts, m, tenantId, f);
        if (r === 'raised') out.vulnAlerts += 1; else out.suppressed += 1;
      }
    }
    const dets: any[] = await m.query(
      `SELECT d.* FROM detection d
        WHERE d.tenant_id = $1 AND d.detected_at > now() - interval '30 days'
          AND NOT EXISTS (SELECT 1 FROM alert a WHERE a.tenant_id = d.tenant_id AND a.alert_key = 'AGENT:' || d.detection_key)
          AND NOT EXISTS (SELECT 1 FROM soc_alert_suppressed s WHERE s.tenant_id = d.tenant_id AND s.alert_key = 'AGENT:' || d.detection_key)
        ORDER BY d.detected_at DESC LIMIT 500`, [tenantId]);
    for (const d of dets) {
      const r = await raiseForDetection(this.alerts, m, tenantId, d);
      if (r === 'raised') out.engineAlerts += 1; else out.suppressed += 1;
    }
    return out;
  }
}

/**
 * Active allow-list entries that cover any candidate value (lane ti,
 * THREAT-INTEL.md 2.1): exact hashes and addresses, CIDR blocks holding an
 * address, a domain or any of its parents (also for a URL's host).
 */
export async function allowedValues(m: EntityManager, tenantId: string, hashes: string[], ips: string[], domains: string[]) {
  const rows: Array<{ type: string; value: string }> = (hashes.length + ips.length + domains.length) ? await m.query(
    `SELECT type, value FROM ti_allow WHERE tenant_id = $1 AND removed_at IS NULL AND (expires_at IS NULL OR expires_at > now())
        AND ((type IN ('sha256', 'sha1', 'md5') AND value = ANY($2)) OR (type IN ('ipv4', 'ipv6') AND value = ANY($3))
             OR (type = 'domain' AND value = ANY($4))
             OR (type = 'cidr' AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS ip(v) WHERE ip.v::inet <<= ti_allow.value::cidr)))`,
    [tenantId, hashes, ips, domains]) : [];
  const exact = new Set(rows.filter((r) => r.type !== 'cidr').map((r) => r.value));
  const blocks = rows.filter((r) => r.type === 'cidr').map((r) => r.value);
  const ip = (v: string) => exact.has(v) || blocks.some((b) => cidrContains(b, v));
  const dom = (d: string) => domainSuffixes(d).some((s) => exact.has(s));
  return {
    size: rows.length,
    covers(field: string, value: string): boolean {
      if (field === 'file_hash') return exact.has(value);
      if (field === 'destination_ip' || field === 'source_ip') return ip(value);
      if (field === 'domain') return dom(value);
      if (field === 'url') { const h = urlHost(value); return !!h && dom(h); }
      return false;
    },
  };
}
