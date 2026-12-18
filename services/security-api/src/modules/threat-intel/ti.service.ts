import { ConflictException, Injectable, Logger, NotFoundException, OnModuleDestroy, Optional } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { Readable } from 'node:stream';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentArtifactReleaseService } from '../agent-control/agent-artifact-release.service';
import { domainSuffixes } from '../soc/pipeline.service';
import { HASH_TYPES, inferType, INDICATOR_TYPES, IndicatorType, normalise, urlHost } from '../soc/threat-intel/indicators';
import { sha256hex } from '../soc/threat-intel/feeds';
import { redact, ThreatIntelService } from '../soc/threat-intel/threat-intel.service';
import { bad, bindTenant, intIn, oneOf, optStr, reqStr, rowsOf, TLP_RANK, uuid } from '../soc/util';
import { BUILTIN_FEEDS, builtinFeed, BuiltinFeed } from './catalogue';
import {
  contentHash, deviceValue, encodeSet, INDICATOR_SET_KIND, Layer, LAYER_MODES, Layers, lineType, nextVersion, SetEntry,
} from './device-set';

const actorOf = (p: Principal) => p.email ?? p.userId;
const ALLOW_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'cidr'] as const;
const MAX_ALLOW = 10_000;

/** Server defaults (THREAT-INTEL.md 3.2): audit for IPs and domains, block for high-confidence hashes. */
export const DEFAULT_PROTECTION = {
  hash: { mode: 'block', min_confidence: 90 } as Layer,
  domain: { mode: 'audit', min_confidence: 70 } as Layer,
  ip: { mode: 'audit', min_confidence: 70 } as Layer,
  max_hashes: 200_000, max_domains: 100_000, max_ips: 50_000, auto_publish: true,
};

/** Score SQL (device-set.ts `score`), with each built-in feed's weight; manual 1.0, any other source 0.9. */
const WEIGHT_SQL = `CASE i.source WHEN 'manual' THEN 1.0 ${BUILTIN_FEEDS.map((f) => `WHEN '${f.id}' THEN ${f.weight.toFixed(2)}`).join(' ')} ELSE 0.9 END`;
export const SCORE_SQL = `LEAST(100, GREATEST(0, round(i.confidence * ${WEIGHT_SQL}
  * (CASE WHEN i.valid_until IS NULL OR now() - i.listed_at <= interval '7 days' THEN 1.0
          ELSE GREATEST(0.5, 1 - 0.5 * (extract(epoch FROM now() - i.listed_at) - 604800) / GREATEST(1, extract(epoch FROM i.valid_until - i.listed_at) - 604800)) END)
  + LEAST(15, 5 * i.sighting_devices))))::int`;

const LIVE = `i.active AND NOT i.false_positive AND (i.valid_until IS NULL OR i.valid_until > now())`;

/**
 * Threat intelligence as a production capability (docs/agent/THREAT-INTEL.md):
 * built-in feeds with schedules, licences and health; curation (allow list,
 * false positives, score, bulk expire/revoke); the signed indicator set
 * pushed to agents and its status per device; matches and device blocks.
 * Builds on the soc lane's indicator store (ThreatIntelService).
 */
@Injectable()
export class TiService implements OnModuleDestroy {
  private readonly logger = new Logger('threat-intel');
  private stopped = false;
  private feedLoop = false;
  private publishLoop = false;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly store: ThreatIntelService,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
  ) {}

  onModuleDestroy() { this.stopped = true; }
  private get m(): EntityManager { return this.ctx.manager; }
  private online() { return process.env.TI_FEED_ONLINE !== 'false'; }

  // ── Feeds ──────────────────────────────────────────────────────────────────

  private async feedOn(m: EntityManager, tenantId: string, f: BuiltinFeed): Promise<{ enabled: boolean; confidence: number; setting: any }> {
    const [s] = await m.query(`SELECT * FROM ti_feed_setting WHERE tenant_id = $1 AND feed_id = $2`, [tenantId, f.id]);
    const enabled = s ? s.enabled === true : f.defaultEnabled && process.env.TI_BUILTIN_FEEDS !== 'off';
    return { enabled, confidence: s?.confidence ?? f.confidence, setting: s ?? null };
  }

  async catalogue(p: Principal) {
    const rows: any[] = await this.m.query(`SELECT * FROM ti_feed WHERE tenant_id = $1`, [p.tenantId]);
    const counts: any[] = await this.m.query(
      `SELECT source, count(*) FILTER (WHERE ${LIVE})::int AS active, count(*)::int AS total FROM ti_indicator i WHERE tenant_id = $1 GROUP BY source`, [p.tenantId]);
    const imports: any[] = await this.m.query(
      `SELECT DISTINCT ON (feed_id) feed_id, id, mode, source, status, started_at, finished_at, records, added, updated, expired, rejected, capped, error, triggered_by
         FROM ti_feed_import WHERE tenant_id = $1 ORDER BY feed_id, id DESC`, [p.tenantId]);
    const now = Date.now();
    const items = [];
    for (const f of BUILTIN_FEEDS) {
      const on = await this.feedOn(this.m, p.tenantId, f);
      const r = rows.find((x) => x.feed_id === f.id);
      const last = imports.find((x) => x.feed_id === f.id) ?? null;
      const ageH = r?.last_success_at ? Math.round(((now - new Date(r.last_success_at).getTime()) / 3600_000) * 10) / 10 : null;
      let health: 'disabled' | 'fresh' | 'stale' | 'failing' | 'missing';
      if (!on.enabled) health = 'disabled';
      else if (r?.last_status === 'failed') health = 'failing';
      else if (!r?.last_success_at) health = 'missing';
      else health = ageH !== null && ageH > f.intervalHours * 2 ? 'stale' : 'fresh';
      const due = r?.last_attempt_at ? new Date(new Date(r.last_attempt_at).getTime() + f.intervalHours * 3600_000) : new Date();
      const c = counts.find((x) => x.source === f.id);
      items.push({
        feed_id: f.id, name: f.name, publisher: f.publisher, url: f.url, types: f.types, interval_hours: f.intervalHours,
        confidence: on.confidence, default_confidence: f.confidence, valid_days: f.validDays, max_rows: f.maxRows, max_bytes: f.maxBytes,
        weight: f.weight, tlp: 'clear', licence: f.licence, enabled: on.enabled, default_enabled: f.defaultEnabled,
        licence_acknowledged: on.setting?.licence_ack_at ? { by: on.setting.licence_ack_by, at: on.setting.licence_ack_at } : null,
        needs_auth_key: f.auth === 'abusech', auth_key_configured: f.auth === 'abusech' ? !!process.env.TI_ABUSECH_AUTH_KEY : null,
        health, age_hours: ageH, last_success_at: r?.last_success_at ?? null, last_attempt_at: r?.last_attempt_at ?? null,
        last_error: r?.last_error ?? null, next_due_at: on.enabled && this.online() ? due : null,
        indicators_active: c?.active ?? 0, indicators_total: c?.total ?? 0, last_import: last,
      });
    }
    return {
      items, online_enabled: this.online(),
      note: 'Data feeds only: each is a fixed https file parsed by SecurityIQ. Licence-gated feeds stay off until someone acknowledges the licence. '
        + 'No built-in hash feed is free for commercial use; hash indicators come from manual entries, files, signed bundles or a licensed feed.',
      kev_context: await this.kevContext(p),
    };
  }

  private async kevContext(p: Principal) {
    try {
      const [k] = await this.m.query(`SELECT count(*)::int AS entries, max(date_added) AS latest_added FROM vuln_kev`);
      const [f] = await this.m.query(`SELECT count(*)::int AS open, count(DISTINCT device_id)::int AS devices FROM vuln_finding WHERE tenant_id = $1 AND state = 'open' AND kev`, [p.tenantId]);
      return { source: 'CISA KEV, imported by vuln-intel', entries: k.entries, latest_added: k.latest_added, open_kev_findings: f.open, devices_with_kev: f.devices };
    } catch {
      return { source: 'CISA KEV, imported by vuln-intel', available: false };
    }
  }

  async setFeed(p: Principal, id: string, body: any) {
    const f = builtinFeed(String(id));
    if (!f) throw new NotFoundException(`No built-in feed ${id}`);
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const cur = await this.feedOn(this.m, p.tenantId, f);
    const enabled = body?.enabled === undefined ? cur.enabled : body.enabled;
    if (typeof enabled !== 'boolean') bad('enabled must be true or false');
    const confidence = body?.confidence === undefined ? cur.setting?.confidence ?? null : body.confidence === null ? null : intIn(body.confidence, 'confidence', 0, 100, f.confidence);
    let ackBy = cur.setting?.licence_ack_by ?? null;
    let ackAt = cur.setting?.licence_ack_at ?? null;
    if (f.licence.commercial === 'subscription' && enabled && !cur.enabled) {
      if (body?.licence_ack !== true) bad(`${f.id}: ${f.licence.summary} Send licence_ack: true to confirm the organisation holds the licence.`);
      ackBy = actorOf(p); ackAt = new Date();
    }
    await this.m.query(
      `INSERT INTO ti_feed_setting (tenant_id, feed_id, enabled, confidence, licence_ack_by, licence_ack_at, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, now())
       ON CONFLICT (tenant_id, feed_id) DO UPDATE SET enabled = EXCLUDED.enabled, confidence = EXCLUDED.confidence,
         licence_ack_by = EXCLUDED.licence_ack_by, licence_ack_at = EXCLUDED.licence_ack_at, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [p.tenantId, f.id, enabled, confidence, ackBy, ackAt, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.feed_settings', targetType: 'ti_feed', targetId: f.id,
      payload: { enabled, confidence, licence_ack: f.licence.commercial === 'subscription' ? !!ackAt : undefined, reason, from: { enabled: cur.enabled, confidence: cur.setting?.confidence ?? null } } });
    return (await this.catalogue(p)).items.find((x) => x.feed_id === f.id);
  }

  async feedImports(p: Principal, id: string, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 200, 50);
    const fid = reqStr(id, 'feed id', 1, 64);
    const items = await this.m.query(
      `SELECT id, feed_id, mode, source, status, started_at, finished_at, records, added, updated, expired, rejected, capped, error, triggered_by, files
         FROM ti_feed_import WHERE tenant_id = $1 AND feed_id = $2 ORDER BY id DESC LIMIT ${limit}`, [p.tenantId, fid]);
    return { feed_id: fid, items };
  }

  private async fetchFeed(f: BuiltinFeed): Promise<Buffer> {
    const headers: Record<string, string> = { 'User-Agent': 'SecurityIQ-threat-intel/1' };
    if (f.auth === 'abusech') {
      const key = process.env.TI_ABUSECH_AUTH_KEY;
      if (!key) throw new Error('this feed needs an abuse.ch Auth-Key: set TI_ABUSECH_AUTH_KEY on the server');
      headers['Auth-Key'] = key;
    }
    const res = await fetch(f.url, { signal: AbortSignal.timeout(120_000), redirect: 'follow', headers });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(f.url).host}`);
    if (new URL(res.url).protocol !== 'https:') throw new Error('the feed redirected to a non-https URL');
    const reader = res.body?.getReader();
    if (!reader) throw new Error('empty response');
    const chunks: Buffer[] = [];
    let n = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      n += value.length;
      if (n > f.maxBytes) { await reader.cancel(); throw new Error(`feed larger than ${f.maxBytes} bytes`); }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  }

  /** Import one built-in feed's file (or record the fetch failure), then rescore. */
  async importBuiltin(tenantId: string, f: BuiltinFeed, data: Buffer | null, error: string | undefined, by: string, source = f.url) {
    const conf = await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); return (await this.feedOn(m, tenantId, f)).confidence; });
    const res = await this.store.importFile(tenantId, {
      feedId: f.id, name: f.name, kind: 'online', format: 'builtin', url: f.url, intervalHours: f.intervalHours, mode: 'online', source, by,
      data, error, defaults: { type: f.type, confidence: conf, tlp: 'clear' }, scope: 'full', validDays: f.validDays, maxRows: f.maxRows,
      provenance: data ? { url: f.url, file_sha256: sha256hex(data), verified: 'tls', licence: f.licence.name, publisher: f.publisher } : {},
    });
    await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); await this.rescore(m, tenantId); });
    return res;
  }

  async syncFeed(p: Principal, id: string) {
    const f = builtinFeed(String(id));
    if (!f) throw new NotFoundException(`No built-in feed ${id}`);
    if (!this.online()) bad('online feed downloads are switched off on this server (TI_FEED_ONLINE=false); import a signed bundle instead');
    if (!(await this.feedOn(this.m, p.tenantId, f)).enabled) bad(`${f.id} is switched off for this tenant`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.sync_requested', targetType: 'ti_feed', targetId: f.id, payload: { mode: 'builtin' } });
    let data: Buffer | null = null; let error: string | undefined;
    try { data = await this.fetchFeed(f); } catch (err) { error = (err as Error).message; }
    return this.importBuiltin(p.tenantId, f, data, error, `user:${actorOf(p)}`);
  }

  /** Every 10 minutes: built-in feeds that are on and due, for every tenant. */
  @Interval(600_000)
  async scheduledFeeds(): Promise<void> {
    if (this.stopped || this.feedLoop || !this.online()) return;
    this.feedLoop = true;
    try {
      const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        for (const f of BUILTIN_FEEDS) {
          if (this.stopped) return;
          try {
            const due = await this.ds.transaction(async (m) => {
              await bindTenant(m, t.id);
              if (!(await this.feedOn(m, t.id, f)).enabled) return false;
              const [r] = await m.query(`SELECT last_attempt_at FROM ti_feed WHERE tenant_id = $1 AND feed_id = $2`, [t.id, f.id]);
              return !r?.last_attempt_at || Date.now() - new Date(r.last_attempt_at).getTime() >= f.intervalHours * 3600_000;
            });
            if (!due) continue;
            let data: Buffer | null = null; let error: string | undefined;
            try { data = await this.fetchFeed(f); } catch (err) { error = (err as Error).message; }
            const r = await this.importBuiltin(t.id, f, data, error, 'schedule');
            if (r.status === 'failed') this.logger.warn(`feed ${f.id} for tenant ${t.id}: ${r.error}`);
          } catch (err) { this.logger.error(`feed ${f.id} for tenant ${t.id}: ${(err as Error).message}`); }
        }
      }
    } finally { this.feedLoop = false; }
  }

  // ── Score and ageing ───────────────────────────────────────────────────────

  /** Recompute sightings (30 days, distinct devices) and scores for one tenant. */
  async rescore(m: EntityManager, tenantId: string): Promise<number> {
    await m.query(
      `UPDATE ti_indicator i SET sighting_devices = s.n FROM (
         SELECT indicator_id, count(DISTINCT device_id)::int AS n FROM ti_match WHERE tenant_id = $1 AND occurred_at > now() - interval '30 days' GROUP BY 1) s
        WHERE i.tenant_id = $1 AND i.id = s.indicator_id AND i.sighting_devices <> s.n`, [tenantId]);
    await m.query(
      `UPDATE ti_indicator i SET sighting_devices = 0 WHERE i.tenant_id = $1 AND i.sighting_devices > 0
          AND NOT EXISTS (SELECT 1 FROM ti_match x WHERE x.tenant_id = i.tenant_id AND x.indicator_id = i.id AND x.occurred_at > now() - interval '30 days')`, [tenantId]);
    return rowsOf(await m.query(
      `UPDATE ti_indicator i SET score = ${SCORE_SQL} WHERE i.tenant_id = $1 AND i.score IS DISTINCT FROM ${SCORE_SQL} RETURNING 1`, [tenantId])).length;
  }

  // ── Indicators ─────────────────────────────────────────────────────────────

  async search(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 50);
    const offset = intIn(q?.offset, 'offset', 0, 10_000_000, 0);
    const params: unknown[] = [p.tenantId];
    const where = ['i.tenant_id = $1'];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replace(/\?/g, `$${params.length}`)); };
    const state = oneOf(q?.state, 'state', ['live', 'expired', 'revoked', 'false_positive', 'all'] as const, 'live');
    if (state === 'live') where.push(LIVE.replace(/\bi\./g, 'i.'));
    if (state === 'expired') where.push('i.revoked_at IS NULL AND NOT i.false_positive AND (NOT i.active OR i.valid_until <= now())');
    if (state === 'revoked') where.push('i.revoked_at IS NOT NULL');
    if (state === 'false_positive') where.push('i.false_positive');
    if (q?.type) add('i.type = ?', oneOf(q.type, 'type', INDICATOR_TYPES));
    const src = optStr(q?.source, 'source', 64); if (src) add('i.source = ?', src);
    if (q?.min_score !== undefined) add('coalesce(i.score, i.confidence) >= ?', intIn(q.min_score, 'min_score', 0, 100, 0));
    if (q?.max_score !== undefined) add('coalesce(i.score, i.confidence) <= ?', intIn(q.max_score, 'max_score', 0, 100, 100));
    const clearance = await this.store.clearance(p);
    const text = optStr(q?.q, 'q', 256);
    if (text) {
      add(`(i.value ILIKE ? OR i.description ILIKE ?)`, `%${text.toLowerCase().replace(/[%_\\]/g, (c) => `\\${c}`)}%`);
      params.push(['clear', 'green', 'amber', 'amber+strict', 'red'], clearance);
      where.push(`array_position($${params.length - 1}::text[], i.tlp) <= array_position($${params.length - 1}::text[], $${params.length})`);
    }
    const sort = oneOf(q?.sort, 'sort', ['score', 'updated', 'matches'] as const, 'score');
    const order = sort === 'score' ? 'coalesce(i.score, i.confidence) DESC, i.updated_at DESC' : sort === 'matches' ? 'matches DESC, i.updated_at DESC' : 'i.updated_at DESC';
    const rows: any[] = await this.m.query(
      `SELECT i.id, i.type, i.value, i.confidence, coalesce(i.score, i.confidence) AS score, i.severity, i.tlp, i.source, i.description, i.tags,
              i.first_seen, i.last_seen, i.listed_at, i.valid_until, i.active, i.revoked_at, i.false_positive, i.fp_reason, i.sighting_devices,
              (${LIVE}) AS live, (SELECT count(*) FROM ti_match x WHERE x.tenant_id = i.tenant_id AND x.indicator_id = i.id)::int AS matches
         FROM ti_indicator i WHERE ${where.join(' AND ')} ORDER BY ${order}, i.id LIMIT ${limit} OFFSET ${offset}`, params);
    const [{ total }] = await this.m.query(`SELECT count(*)::int AS total FROM ti_indicator i WHERE ${where.join(' AND ')}`, params);
    return { total, limit, offset, clearance, state, items: rows.map((r) => redact(r, clearance)) };
  }

  private async allowCovering(m: EntityManager, tenantId: string, type: string, value: string): Promise<any[]> {
    const vals = type === 'domain' ? domainSuffixes(value) : type === 'url' ? domainSuffixes(urlHost(value) ?? '') : [value];
    const ip = type === 'ipv4' || type === 'ipv6' ? value : null;
    return m.query(
      `SELECT id, type, value, reason, created_by, created_at, expires_at FROM ti_allow
        WHERE tenant_id = $1 AND removed_at IS NULL AND (expires_at IS NULL OR expires_at > now())
          AND (value = ANY($2) OR ($3::text IS NOT NULL AND type = 'cidr' AND $3::inet <<= value::cidr)
               OR ($4 = 'cidr' AND type IN ('ipv4', 'ipv6') AND value::inet <<= $5::cidr))`,
      [tenantId, vals, ip, type, type === 'cidr' ? value : '0.0.0.0/32']);
  }

  async detail(p: Principal, id: string) {
    const base: any = await this.store.indicator(p, id);
    const [row] = await this.m.query(
      `SELECT i.score, i.false_positive, i.fp_reason, i.fp_by, i.fp_at, i.listed_at, i.sighting_devices, i.confidence, i.source, i.valid_until, i.type, i.value
         FROM ti_indicator i WHERE i.tenant_id = $1 AND i.id = $2`, [p.tenantId, base.id]);
    const f = builtinFeed(row.source);
    const weight = row.source === 'manual' ? 1 : f?.weight ?? 0.9;
    const allow = await this.allowCovering(this.m, p.tenantId, row.type, row.value);
    const blocks = await this.deviceEvents(p, { type: row.type, value: row.value, limit: 50 });
    const lt = lineType(row.type);
    const settings = await this.protection(p);
    const layer = lt === 'ip' ? settings.layers.ip : lt === 'domain' ? settings.layers.domain : lt ? settings.layers.hash : null;
    const onDevices = !!layer && layer.mode !== 'off' && !row.false_positive && !allow.length && (row.score ?? row.confidence) >= layer.min_confidence && base.live && base.tlp !== 'red';
    return {
      ...base, score: row.score ?? row.confidence, false_positive: row.false_positive,
      false_positive_detail: row.false_positive ? { reason: row.fp_reason, by: row.fp_by, at: row.fp_at } : null,
      score_breakdown: { confidence: row.confidence, source_weight: weight, listed_at: row.listed_at, valid_until: row.valid_until, sighting_devices: row.sighting_devices,
        formula: 'confidence × source weight × age factor (1.0 for 7 days after listing, then down to 0.5 at expiry) + 5 per sighting device (max 15)' },
      allow_listed: allow.length > 0, allow_entries: allow,
      device_protection: { layer: lt === 'ip' ? 'ip' : lt === 'domain' ? 'domain' : lt ? 'hash' : null, mode: layer?.mode ?? 'not pushed (URL indicators are matched on the server)',
        min_confidence: layer?.min_confidence ?? null, in_device_set: onDevices },
      device_events: blocks.items,
    };
  }

  async markFalsePositive(p: Principal, id: string, body: any) {
    const iid = uuid(id, 'id');
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const rows = rowsOf(await this.m.query(
      `UPDATE ti_indicator SET false_positive = true, fp_reason = $3, fp_by = $4, fp_at = now(), updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND NOT false_positive RETURNING type, value`, [p.tenantId, iid, reason, actorOf(p)]));
    if (!rows.length) throw new NotFoundException(`No indicator ${iid} that is not already a false positive`);
    let allowId: string | null = null;
    if (body?.allow === true && (ALLOW_TYPES as readonly string[]).includes(rows[0].type)) {
      allowId = (await this.addAllowRow(p, rows[0].type, rows[0].value, `false positive: ${reason}`.slice(0, 500), null)).id;
    }
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.false_positive_marked', targetType: 'ti_indicator', targetId: iid,
      payload: { reason, allow_entry: allowId } });
    return { ...(await this.detail(p, iid)), allow_entry_added: allowId };
  }

  async clearFalsePositive(p: Principal, id: string, body: any) {
    const iid = uuid(id, 'id');
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const rows = rowsOf(await this.m.query(
      `UPDATE ti_indicator SET false_positive = false, fp_reason = NULL, fp_by = NULL, fp_at = NULL, updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND false_positive RETURNING id`, [p.tenantId, iid]));
    if (!rows.length) throw new NotFoundException(`Indicator ${iid} is not marked false positive`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.false_positive_cleared', targetType: 'ti_indicator', targetId: iid, payload: { reason } });
    return this.detail(p, iid);
  }

  async matchFalsePositive(p: Principal, matchId: string, body: any) {
    const mid = uuid(matchId, 'match id');
    const [mt] = await this.m.query(`SELECT indicator_id FROM ti_match WHERE tenant_id = $1 AND id = $2`, [p.tenantId, mid]);
    if (!mt) throw new NotFoundException(`No match ${mid}`);
    return this.markFalsePositive(p, mt.indicator_id, body);
  }

  async bulk(p: Principal, body: any) {
    const action = oneOf(body?.action, 'action', ['expire', 'revoke'] as const);
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const f = body?.filter;
    if (!f || typeof f !== 'object') bad('filter is required: source, type, ids, max_score and/or older_than_days');
    const params: unknown[] = [p.tenantId];
    const where = ['tenant_id = $1', 'revoked_at IS NULL'];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replace('?', `$${params.length}`)); };
    if (f.source !== undefined) add('source = ?', reqStr(f.source, 'filter.source', 1, 64));
    if (f.type !== undefined) add('type = ?', oneOf(f.type, 'filter.type', INDICATOR_TYPES));
    if (f.ids !== undefined) {
      if (!Array.isArray(f.ids) || !f.ids.length || f.ids.length > 5000) bad('filter.ids must hold 1–5000 ids');
      add('id = ANY(?::uuid[])', f.ids.map((x: unknown, i: number) => uuid(x, `filter.ids[${i}]`)));
    }
    if (f.max_score !== undefined) add('coalesce(score, confidence) <= ?', intIn(f.max_score, 'filter.max_score', 0, 100, 0));
    if (f.older_than_days !== undefined) add(`listed_at < now() - (?::int * interval '1 day')`, intIn(f.older_than_days, 'filter.older_than_days', 1, 3650, 30));
    if (where.length === 2) bad('give at least one filter: source, type, ids, max_score or older_than_days');
    if (action === 'expire') where.push('active AND (valid_until IS NULL OR valid_until > now())');
    const set = action === 'expire'
      ? `active = false, valid_until = least(coalesce(valid_until, now()), now()), updated_at = now()`
      : `active = false, revoked_at = now(), revoked_by = $${params.length + 1}, updated_at = now()`;
    if (action === 'revoke') params.push(actorOf(p));
    const rows = rowsOf(await this.m.query(
      `UPDATE ti_indicator SET ${set} WHERE id IN (SELECT id FROM ti_indicator WHERE ${where.join(' AND ')} LIMIT 100000) RETURNING id`, params));
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: `threat_intel.bulk_${action}`, targetType: 'ti_indicator', targetId: `${rows.length} indicators`,
      payload: { reason, filter: { source: f.source, type: f.type, ids: Array.isArray(f.ids) ? f.ids.length : undefined, max_score: f.max_score, older_than_days: f.older_than_days }, changed: rows.length } });
    return { action, changed: rows.length, capped: rows.length >= 100000 };
  }

  // ── Allow list ─────────────────────────────────────────────────────────────

  async allowList(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 1000, 200);
    const includeRemoved = q?.include_removed === 'true';
    const items = await this.m.query(
      `SELECT a.*, (a.expires_at IS NOT NULL AND a.expires_at <= now()) AS expired,
              (SELECT count(*) FROM ti_indicator i WHERE i.tenant_id = a.tenant_id AND i.value = a.value AND ${LIVE})::int AS indicators_suppressed
         FROM ti_allow a WHERE a.tenant_id = $1 ${includeRemoved ? '' : 'AND a.removed_at IS NULL'} ORDER BY a.created_at DESC LIMIT ${limit}`, [p.tenantId]);
    const [{ active }] = await this.m.query(`SELECT count(*)::int AS active FROM ti_allow WHERE tenant_id = $1 AND removed_at IS NULL AND (expires_at IS NULL OR expires_at > now())`, [p.tenantId]);
    return { active, max: MAX_ALLOW, items: items.map(({ tenant_id: _t, ...r }: any) => r) };
  }

  private async addAllowRow(p: Principal, type: string, value: string, reason: string, expires: Date | null) {
    const [{ n }] = await this.m.query(`SELECT count(*)::int AS n FROM ti_allow WHERE tenant_id = $1 AND removed_at IS NULL`, [p.tenantId]);
    if (n >= MAX_ALLOW) bad(`the allow list holds at most ${MAX_ALLOW} entries`);
    const rows = await this.m.query(
      `INSERT INTO ti_allow (tenant_id, type, value, reason, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (tenant_id, type, value) WHERE removed_at IS NULL DO NOTHING RETURNING id, type, value`,
      [p.tenantId, type, value, reason, actorOf(p), expires]);
    if (!rows.length) {
      const [cur] = await this.m.query(`SELECT id, type, value FROM ti_allow WHERE tenant_id = $1 AND type = $2 AND value = $3 AND removed_at IS NULL`, [p.tenantId, type, value]);
      return cur;
    }
    return rows[0];
  }

  async addAllow(p: Principal, body: any) {
    const raw = reqStr(body?.value, 'value', 1, 253);
    const type = body?.type !== undefined ? oneOf(body.type, 'type', ALLOW_TYPES) : inferType(raw);
    if (!type || !(ALLOW_TYPES as readonly string[]).includes(type)) bad('allow-list entries are hashes (SHA-256, SHA-1, MD5), domains, IP addresses or CIDR blocks');
    let value: string;
    try { value = normalise(type as IndicatorType, raw); } catch (err) { bad((err as Error).message); }
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const days = body?.expires_days === undefined || body?.expires_days === null ? null : intIn(body.expires_days, 'expires_days', 1, 3650, 30);
    const existing = await this.m.query(`SELECT 1 FROM ti_allow WHERE tenant_id = $1 AND type = $2 AND value = $3 AND removed_at IS NULL`, [p.tenantId, type, value!]);
    if (existing.length) throw new ConflictException(`${value!} is already allow-listed`);
    const row = await this.addAllowRow(p, type, value!, reason, days ? new Date(Date.now() + days * 86400_000) : null);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.allow_added', targetType: 'ti_allow', targetId: row.id,
      payload: { type, value: value!, reason, expires_days: days } });
    return { ...row, reason, expires_days: days };
  }

  async removeAllow(p: Principal, id: string, body: any) {
    const aid = uuid(id, 'id');
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const rows = rowsOf(await this.m.query(
      `UPDATE ti_allow SET removed_at = now(), removed_by = $3 WHERE tenant_id = $1 AND id = $2 AND removed_at IS NULL RETURNING id, type, value`, [p.tenantId, aid, actorOf(p)]));
    if (!rows.length) throw new NotFoundException(`No active allow-list entry ${aid}`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.allow_removed', targetType: 'ti_allow', targetId: aid,
      payload: { type: rows[0].type, value: rows[0].value, reason } });
    return { ...rows[0], removed: true };
  }

  // ── Device protection ──────────────────────────────────────────────────────

  private async settingsFor(m: EntityManager, tenantId: string) {
    const [r] = await m.query(`SELECT * FROM ti_protection WHERE tenant_id = $1`, [tenantId]);
    if (!r) return { ...DEFAULT_PROTECTION, layers: { hash: DEFAULT_PROTECTION.hash, domain: DEFAULT_PROTECTION.domain, ip: DEFAULT_PROTECTION.ip } as Layers, default: true, row: null };
    const layers: Layers = { hash: { mode: r.hash_mode, min_confidence: r.hash_min }, domain: { mode: r.domain_mode, min_confidence: r.domain_min }, ip: { mode: r.ip_mode, min_confidence: r.ip_min } };
    return { layers, max_hashes: r.max_hashes, max_domains: r.max_domains, max_ips: r.max_ips, auto_publish: r.auto_publish, default: false, row: r };
  }

  async protection(p: Principal) {
    const s = await this.settingsFor(this.m, p.tenantId);
    const [last] = await this.m.query(`SELECT version, published_at, published_by, counts, layers, size, trigger FROM ti_device_set WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1`, [p.tenantId]);
    return {
      layers: s.layers, max_hashes: s.max_hashes, max_domains: s.max_domains, max_ips: s.max_ips, auto_publish: s.auto_publish, default: s.default,
      updated_by: s.row?.updated_by ?? null, updated_at: s.row?.updated_at ?? null, reason: s.row?.reason ?? null,
      latest_set: last ?? null, publishing_available: !!this.releases,
      notes: {
        hash: 'prevent: block quarantines through the automatic-quarantine path (decision 10 safeguards); audit reports only.',
        domain: 'webfilter: needs the webfilter module enabled with upstream resolvers on the device.',
        ip: 'firewall: audit reports connections; block adds managed rules only when APPLY_FIREWALL_POLICY applies the firewall section; the control plane is never blocked.',
        tlp: 'TLP:RED indicators are never pushed to devices.',
      },
    };
  }

  async setProtection(p: Principal, body: any) {
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const cur = await this.settingsFor(this.m, p.tenantId);
    const layer = (v: any, name: keyof Layers): Layer => {
      if (v === undefined) return cur.layers[name];
      if (!v || typeof v !== 'object') bad(`${name} must be an object with mode and min_confidence`);
      return { mode: oneOf(v.mode ?? cur.layers[name].mode, `${name}.mode`, LAYER_MODES), min_confidence: intIn(v.min_confidence ?? cur.layers[name].min_confidence, `${name}.min_confidence`, 0, 100, 0) };
    };
    const next = {
      hash: layer(body?.hash, 'hash'), domain: layer(body?.domain, 'domain'), ip: layer(body?.ip, 'ip'),
      max_hashes: intIn(body?.max_hashes ?? cur.max_hashes, 'max_hashes', 0, 500_000, cur.max_hashes),
      max_domains: intIn(body?.max_domains ?? cur.max_domains, 'max_domains', 0, 200_000, cur.max_domains),
      max_ips: intIn(body?.max_ips ?? cur.max_ips, 'max_ips', 0, 100_000, cur.max_ips),
      auto_publish: body?.auto_publish === undefined ? cur.auto_publish : body.auto_publish,
    };
    if (typeof next.auto_publish !== 'boolean') bad('auto_publish must be true or false');
    await this.m.query(
      `INSERT INTO ti_protection (tenant_id, hash_mode, hash_min, domain_mode, domain_min, ip_mode, ip_min, max_hashes, max_domains, max_ips, auto_publish, reason, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now())
       ON CONFLICT (tenant_id) DO UPDATE SET hash_mode = EXCLUDED.hash_mode, hash_min = EXCLUDED.hash_min, domain_mode = EXCLUDED.domain_mode, domain_min = EXCLUDED.domain_min,
         ip_mode = EXCLUDED.ip_mode, ip_min = EXCLUDED.ip_min, max_hashes = EXCLUDED.max_hashes, max_domains = EXCLUDED.max_domains, max_ips = EXCLUDED.max_ips,
         auto_publish = EXCLUDED.auto_publish, reason = EXCLUDED.reason, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [p.tenantId, next.hash.mode, next.hash.min_confidence, next.domain.mode, next.domain.min_confidence, next.ip.mode, next.ip.min_confidence,
        next.max_hashes, next.max_domains, next.max_ips, next.auto_publish, reason, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.protection_set', targetType: 'ti_protection', targetId: p.tenantId,
      payload: { from: { layers: cur.layers, max_hashes: cur.max_hashes, max_domains: cur.max_domains, max_ips: cur.max_ips, auto_publish: cur.auto_publish }, to: next, reason } });
    return this.protection(p);
  }

  /** The entries the devices should hold now (live, not false positive, not allow-listed, not TLP:RED, at or above each layer's minimum, capped by score). */
  async buildEntries(m: EntityManager, tenantId: string, s: { layers: Layers; max_hashes: number; max_domains: number; max_ips: number }) {
    const entries: SetEntry[] = [];
    const dropped = { invalid: 0, allow_listed: 0, capped: 0 };
    const allowRows: any[] = await m.query(
      `SELECT type, value FROM ti_allow WHERE tenant_id = $1 AND removed_at IS NULL AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at LIMIT ${MAX_ALLOW}`, [tenantId]);
    const allowed = new Set(allowRows.map((r) => r.value));
    const pick = async (types: string[], layer: Layer, cap: number) => {
      if (layer.mode === 'off' || cap === 0) return;
      const rows: any[] = await m.query(
        `SELECT i.type, i.value, max(coalesce(i.score, i.confidence))::int AS score FROM ti_indicator i
          WHERE i.tenant_id = $1 AND ${LIVE} AND i.type = ANY($2) AND i.tlp <> 'red' AND coalesce(i.score, i.confidence) >= $3
          GROUP BY i.type, i.value ORDER BY 3 DESC, 2 LIMIT ${cap + 1000}`, [tenantId, types, layer.min_confidence]);
      let n = 0;
      for (const r of rows) {
        const lt = lineType(r.type)!;
        if (!deviceValue(lt, r.value)) { dropped.invalid++; continue; }
        if (allowed.has(r.value) || (r.type === 'domain' && domainSuffixes(r.value).some((d) => allowed.has(d)))) { dropped.allow_listed++; continue; }
        if (n >= cap) { dropped.capped++; continue; }
        entries.push({ type: lt, value: r.value, score: r.score });
        n++;
      }
    };
    await pick(['sha256'], s.layers.hash, s.max_hashes);
    await pick(['sha1', 'md5'], s.layers.hash, Math.min(100_000, s.max_hashes));
    await pick(['domain'], s.layers.domain, s.max_domains);
    await pick(['ipv4', 'ipv6', 'cidr'], s.layers.ip, s.max_ips);
    for (const a of allowRows) {
      const lt = lineType(a.type, true);
      if (lt && deviceValue(lt, a.value)) entries.push({ type: lt, value: a.value });
    }
    return { entries, dropped };
  }

  /** Publish a new indicator-set version when its content changed (or force). */
  async publishFor(m: EntityManager, tenantId: string, actor: string, trigger: 'manual' | 'auto', force = false) {
    if (!this.releases) return { published: false, reason: 'artefact releases are not available on this server (no artefact store configured)' };
    const s = await this.settingsFor(m, tenantId);
    const { entries, dropped } = await this.buildEntries(m, tenantId, s);
    const hash = contentHash(s.layers, entries);
    const [last] = await m.query(`SELECT version, content_sha256, published_at FROM ti_device_set WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1`, [tenantId]);
    if (!force && last?.content_sha256 === hash) return { published: false, reason: 'unchanged', version: last.version };
    if (!last && !entries.length && trigger === 'auto') return { published: false, reason: 'no indicators or allow entries yet' };
    const version = nextVersion(last?.version ?? null);
    const body = encodeSet(version, new Date(), s.layers, entries);
    const counts: Record<string, number> = {};
    for (const e of entries) counts[e.type] = (counts[e.type] ?? 0) + 1;
    const row = await this.releases.publish(m, tenantId, actor, { kind: INDICATOR_SET_KIND, version, platform: 'any', arch: 'any', body: Readable.from([body]), declaredLength: body.length });
    await m.query(
      `INSERT INTO ti_device_set (tenant_id, version, content_sha256, size, counts, layers, trigger, published_by) VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8)`,
      [tenantId, version, hash, body.length, JSON.stringify({ ...counts, dropped }), JSON.stringify(s.layers), trigger, actor]);
    await this.audit.append(m, { tenantId, actor, action: 'threat_intel.device_set_published', targetType: 'ti_device_set', targetId: version,
      payload: { trigger, counts, dropped, size: body.length, sha256: row.sha256, layers: s.layers } });
    return { published: true, version, size: body.length, sha256: row.sha256, counts, dropped, layers: s.layers };
  }

  async publish(p: Principal, body: any) {
    const reason = optStr(body?.reason, 'reason', 500) ?? null;
    await this.rescore(this.m, p.tenantId);
    const r = await this.publishFor(this.m, p.tenantId, actorOf(p), 'manual', body?.force === true);
    if (reason) await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.device_set_publish_requested', targetType: 'ti_device_set', targetId: String((r as any).version ?? ''), payload: { reason, result: r } });
    return r;
  }

  /** Every 5 minutes: rescore, then publish a changed set (at most every TI_PUBLISH_MIN_MINUTES, default 15). */
  @Interval(300_000)
  async autoPublish(): Promise<void> {
    if (this.stopped || this.publishLoop || !this.releases) return;
    this.publishLoop = true;
    const minMinutes = Math.max(1, Number(process.env.TI_PUBLISH_MIN_MINUTES ?? 15) || 15);
    try {
      const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        if (this.stopped) return;
        try {
          await this.ds.transaction(async (m) => {
            await bindTenant(m, t.id);
            await this.rescore(m, t.id);
            const s = await this.settingsFor(m, t.id);
            if (!s.auto_publish) return;
            const [last] = await m.query(`SELECT published_at FROM ti_device_set WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1`, [t.id]);
            if (last && Date.now() - new Date(last.published_at).getTime() < minMinutes * 60_000) return;
            const r = await this.publishFor(m, t.id, 'schedule', 'auto');
            if (r.published) this.logger.log(`indicator set ${(r as any).version} published for tenant ${t.id}`);
          });
        } catch (err) { this.logger.error(`indicator set for tenant ${t.id}: ${(err as Error).message}`); }
      }
    } finally { this.publishLoop = false; }
  }

  async versions(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 200, 50);
    const items = await this.m.query(
      `SELECT version, content_sha256, size, counts, layers, trigger, published_by, published_at FROM ti_device_set WHERE tenant_id = $1 ORDER BY id DESC LIMIT ${limit}`, [p.tenantId]);
    return { items };
  }

  async devices(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 1000, 200);
    const [latest] = await this.m.query(`SELECT version, published_at FROM ti_device_set WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1`, [p.tenantId]);
    const rows: any[] = await this.m.query(
      `SELECT d.device_id, d.hostname, d.platform, d.status, d.last_heartbeat_at,
              h.update_status -> '${INDICATOR_SET_KIND}' AS update, h.artifacts_held -> '${INDICATOR_SET_KIND}' AS held, h.module_health
         FROM device_agent d LEFT JOIN agent_heartbeat h ON h.tenant_id = d.tenant_id AND h.device_id = d.device_id
        WHERE d.tenant_id = $1 AND d.status = 'active' ORDER BY d.hostname LIMIT ${limit}`, [p.tenantId]);
    const mod = (health: any, name: string) => {
      const x = Array.isArray(health) ? health.find((h: any) => h?.module === name) : null;
      if (!x) return null;
      const v = /indicators:([0-9A-Za-z._-]+)/.exec(String(x.detail ?? ''));
      return { state: x.state ?? null, indicator_set: v?.[1] ?? null, detail: String(x.detail ?? '').slice(0, 300) };
    };
    const items = rows.map((r) => {
      const held = r.held?.version ?? (r.update?.state === 'applied' ? r.update.version : null) ?? null;
      return {
        device_id: r.device_id, hostname: r.hostname, platform: r.platform, last_heartbeat_at: r.last_heartbeat_at,
        set_version: held, update: r.update ?? null, current: !!latest && held === latest.version,
        modules: { prevent: mod(r.module_health, 'prevent'), webfilter: mod(r.module_health, 'webfilter'), firewall: mod(r.module_health, 'firewall') },
      };
    });
    return {
      latest_version: latest?.version ?? null, latest_published_at: latest?.published_at ?? null,
      summary: { devices: items.length, current: items.filter((i) => i.current).length, behind: items.filter((i) => i.set_version && !i.current).length,
        none: items.filter((i) => !i.set_version).length, failed: items.filter((i) => i.update?.state === 'failed').length },
      items,
    };
  }

  // ── Matches and blocks ─────────────────────────────────────────────────────

  private async deviceEvents(p: Principal, q: { type?: string; value?: string; device?: string; days?: number; limit: number }) {
    const params: unknown[] = [p.tenantId, q.days ?? 30];
    const where = [`e.tenant_id = $1 AND e.source = 'AGENT' AND e.occurred_at > now() - ($2::int * interval '1 day')`,
      `((e.event_type = 'web_block' AND e.raw_event ->> 'reason' = 'threat_intel')
        OR (e.event_type = 'firewall_block' AND e.rule_id LIKE 'ti-indicator%')
        OR (e.event_type IN ('detection', 'scan_result') AND e.rule_id = 'SIQ.ThreatIntel.Hash'))`];
    if (q.device) { params.push(q.device); where.push(`e.device_id = $${params.length}`); }
    if (q.value) {
      params.push(q.value);
      const n = params.length;
      if (q.type && HASH_TYPES.includes(q.type as IndicatorType)) where.push(`(e.file_hash = $${n} OR e.raw_event::text LIKE '%' || $${n} || '%')`);
      else if (q.type === 'domain') where.push(`(lower(e.metadata -> 'agent' -> 'network' ->> 'domain') = $${n} OR lower(e.metadata -> 'agent' -> 'network' ->> 'domain') LIKE '%.' || $${n})`);
      else if (q.type === 'cidr') where.push(`(e.destination_ip <<= $${n}::cidr OR e.source_ip <<= $${n}::cidr)`);
      else where.push(`(host(e.destination_ip) = $${n} OR host(e.source_ip) = $${n})`);
    }
    const items = await this.m.query(
      `SELECT e.id, e.event_key, e.event_type, e.occurred_at, e.device_id, e.hostname, e.rule_id, e.response_status, e.file_path, e.file_hash,
              host(e.destination_ip) AS destination_ip, host(e.source_ip) AS source_ip, e.metadata -> 'agent' -> 'network' ->> 'domain' AS domain,
              e.metadata -> 'agent' ->> 'module' AS module, e.raw_event -> 'threat_intel' AS threat_intel, e.raw_event -> 'auto_quarantine' AS auto_quarantine,
              CASE WHEN e.event_type = 'web_block' THEN 'domain' WHEN e.event_type = 'firewall_block' THEN 'ip' ELSE 'hash' END AS layer
         FROM security_event e WHERE ${where.join(' AND ')} ORDER BY e.occurred_at DESC LIMIT ${q.limit}`, params);
    return { items };
  }

  async matches(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const days = intIn(q?.days, 'days', 1, 90, 7);
    const device = optStr(q?.device, 'device', 128);
    const clearance = await this.store.clearance(p);
    const params: unknown[] = [p.tenantId, days];
    if (device) params.push(device);
    const server: any[] = await this.m.query(
      `SELECT x.id, x.indicator_id, x.event_id, x.event_type, x.device_id, x.matched_field, x.matched_value, x.occurred_at, x.matched_at, x.mode, x.detection_key,
              i.type, i.tlp, i.source, coalesce(i.score, i.confidence) AS score, i.false_positive
         FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id
        WHERE x.tenant_id = $1 AND x.matched_at > now() - ($2::int * interval '1 day') ${device ? 'AND x.device_id = $3' : ''}
        ORDER BY x.matched_at DESC LIMIT ${limit}`, params);
    const dev = await this.deviceEvents(p, { device: device ?? undefined, days, limit });
    const [counts] = await this.m.query(
      `SELECT count(*) FILTER (WHERE e.event_type <> 'scan_result' AND e.event_type <> 'detection' AND e.response_status = 'blocked')::int AS blocked,
              count(*) FILTER (WHERE (e.event_type <> 'scan_result' AND e.event_type <> 'detection' AND e.response_status = 'detected')
                                  OR (e.event_type = 'scan_result' AND e.raw_event ->> 'verdict' = 'suspicious'))::int AS audited,
              count(*) FILTER (WHERE e.event_type = 'detection' AND e.raw_event -> 'auto_quarantine' ->> 'status' = 'quarantined')::int AS quarantined,
              count(*) FILTER (WHERE e.event_type = 'detection')::int AS hash_detections
         FROM security_event e WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.occurred_at > now() - ($2::int * interval '1 day')
          AND ((e.event_type = 'web_block' AND e.raw_event ->> 'reason' = 'threat_intel') OR (e.event_type = 'firewall_block' AND e.rule_id LIKE 'ti-indicator%')
               OR (e.event_type IN ('detection', 'scan_result') AND e.rule_id = 'SIQ.ThreatIntel.Hash'))`, [p.tenantId, days]);
    return {
      days, clearance,
      server_matches: server.map((r) => ((TLP_RANK[r.tlp] ?? 4) > TLP_RANK[clearance] ? { ...r, matched_value: null, withheld: true } : { ...r, withheld: false })),
      device_events: dev.items, device_counts: counts,
      note: 'Server matches come from the soc pipeline (60–80 s after the event); device events are what the agents blocked or reported themselves.',
    };
  }

  async overview(p: Principal) {
    const summary = await this.store.summary(p);
    const cat = await this.catalogue(p);
    const devices = await this.devices(p, { limit: 1000 });
    const prot = await this.protection(p);
    const m = await this.matches(p, { days: 7, limit: 10 });
    const [cur] = await this.m.query(
      `SELECT count(*) FILTER (WHERE false_positive)::int AS false_positives, (SELECT count(*) FROM ti_allow a WHERE a.tenant_id = $1 AND a.removed_at IS NULL)::int AS allow_entries
         FROM ti_indicator WHERE tenant_id = $1`, [p.tenantId]);
    return {
      indicators: summary.indicators, matches: summary.matches, feed_status: summary.feed_status,
      feeds: cat.items.map((f) => ({ feed_id: f.feed_id, name: f.name, enabled: f.enabled, health: f.health, indicators_active: f.indicators_active, last_success_at: f.last_success_at })),
      curation: cur, protection: { layers: prot.layers, latest_set: prot.latest_set, devices: devices.summary },
      device_counts_7d: m.device_counts, recent_device_events: m.device_events, kev_context: cat.kev_context,
      data_state: summary.data_state,
    };
  }
}
