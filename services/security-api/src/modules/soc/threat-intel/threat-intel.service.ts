import { ConflictException, Injectable, Logger, NotFoundException, OnModuleDestroy } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { EventRow, SocPipelineService, toEventRow } from '../pipeline.service';
import { AgentEventStore, PostgresEventStore } from '../../event-store/event-store';
import { EventQuery } from '../../event-store/event-query';
import { bad, bindTenant, intIn, oneOf, optStr, reqStr, rowsOf, SEVERITIES, tags as parseTags, Tlp, TLP_RANK, TLPS, uuid } from '../util';
import {
  FeedFormat, listBundleDirs, OnlineFeed, parseFeed, parseFeedConfig, ParsedFeed, parsePublicKey, readBundleDir,
  sha256hex, VerifiedBundle, verifyBundle,
} from './feeds';
import { parseBuiltin } from '../../threat-intel/parsers';
import { BUILTIN_FEEDS, builtinFeed } from '../../threat-intel/catalogue';
import { HASH_TYPES, inferType, INDICATOR_TYPES, IndicatorType, normalise, severityFor, urlHost, verdict } from './indicators';

const actorOf = (p: Principal) => p.email ?? p.userId;
const DEFAULT_CLEARANCE: Tlp = 'amber';
// The API parses JSON bodies up to 256 KB (body-limits.ts); base64 adds a third.
const MAX_UPLOAD_BYTES = 180 * 1024;

export function tiConfig() {
  const { feeds, errors } = parseFeedConfig(process.env.TI_FEEDS);
  return {
    online: process.env.TI_FEED_ONLINE !== 'false',
    feeds, errors,
    bundleDir: process.env.TI_FEED_BUNDLE_DIR || undefined,
    bundleAuto: process.env.TI_FEED_BUNDLE_AUTO === 'true',
    serverKeys: (process.env.TI_BUNDLE_PUBLIC_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  };
}

export interface ImportResult { feed_id: string; import_id: number; status: 'succeeded' | 'failed'; records: number; added: number; updated: number; expired: number; rejected: number; capped?: number; error?: string }

/** Redact an indicator above the caller's TLP clearance. */
export function redact<T extends { tlp: string; value?: string | null; description?: string | null }>(row: T, clearance: Tlp): T & { withheld: boolean } {
  if ((TLP_RANK[row.tlp] ?? 4) > TLP_RANK[clearance]) return { ...row, value: null, description: null, withheld: true };
  return { ...row, withheld: false };
}

@Injectable()
export class ThreatIntelService implements OnModuleDestroy {
  private readonly logger = new Logger('threat-intel');
  private importing = false;
  private stopped = false;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly pipeline: SocPipelineService,
    private readonly store: AgentEventStore = new PostgresEventStore(),
  ) {}

  onModuleDestroy() { this.stopped = true; }
  private get m(): EntityManager { return this.ctx.manager; }

  // ── Clearance ──────────────────────────────────────────────────────────────

  async clearance(p: Principal, m: EntityManager = this.m): Promise<Tlp> {
    const [r] = await m.query(`SELECT max_tlp FROM ti_tlp_clearance WHERE tenant_id = $1`, [p.tenantId]);
    return (r?.max_tlp as Tlp) ?? DEFAULT_CLEARANCE;
  }

  async getClearance(p: Principal) {
    const [r] = await this.m.query(`SELECT max_tlp, reason, updated_by, updated_at FROM ti_tlp_clearance WHERE tenant_id = $1`, [p.tenantId]);
    const [w] = await this.m.query(
      `SELECT count(*) FILTER (WHERE array_position($2::text[], tlp) > array_position($2::text[], $3))::int AS withheld, count(*)::int AS total
         FROM ti_indicator WHERE tenant_id = $1 AND active`, [p.tenantId, TLPS, r?.max_tlp ?? DEFAULT_CLEARANCE]);
    return { max_tlp: r?.max_tlp ?? DEFAULT_CLEARANCE, default: !r, reason: r?.reason ?? null, updated_by: r?.updated_by ?? null, updated_at: r?.updated_at ?? null,
      levels: TLPS, indicators_withheld: w.withheld, indicators_active: w.total,
      note: 'Indicator values and descriptions above this TLP are withheld in the console and API. Matching on endpoints still uses every active indicator.' };
  }

  async setClearance(p: Principal, body: any) {
    const tlp = oneOf(body?.max_tlp, 'max_tlp', TLPS);
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const before = await this.clearance(p);
    await this.m.query(
      `INSERT INTO ti_tlp_clearance (tenant_id, max_tlp, reason, updated_by, updated_at) VALUES ($1, $2, $3, $4, now())
       ON CONFLICT (tenant_id) DO UPDATE SET max_tlp = EXCLUDED.max_tlp, reason = EXCLUDED.reason, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [p.tenantId, tlp, reason, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.tlp_clearance_set', targetType: 'tlp_clearance', targetId: p.tenantId,
      payload: { from: before, to: tlp, reason } });
    return this.getClearance(p);
  }

  // ── Trusted bundle keys ────────────────────────────────────────────────────

  private async trustedKeys(m: EntityManager, tenantId: string) {
    const out: Array<{ keyId: string; raw: Buffer; origin: string }> = [];
    for (const k of tiConfig().serverKeys) {
      try { const pk = parsePublicKey(k); out.push({ ...pk, origin: 'server' }); } catch (err) { this.logger.warn(`TI_BUNDLE_PUBLIC_KEYS: ${(err as Error).message}`); }
    }
    const rows: any[] = await m.query(`SELECT key_id, public_key FROM ti_bundle_key WHERE tenant_id = $1 AND revoked_at IS NULL`, [tenantId]);
    for (const r of rows) { try { out.push({ ...parsePublicKey(r.public_key), origin: 'tenant' }); } catch { /* validated on insert */ } }
    return out;
  }

  async bundleKeys(p: Principal) {
    const rows = await this.m.query(`SELECT key_id, label, added_by, added_at, revoked_at FROM ti_bundle_key WHERE tenant_id = $1 ORDER BY added_at`, [p.tenantId]);
    const server = tiConfig().serverKeys.flatMap((k) => { try { return [{ key_id: parsePublicKey(k).keyId, label: 'TI_BUNDLE_PUBLIC_KEYS', origin: 'server' }]; } catch { return []; } });
    return { items: [...server, ...rows.map((r: any) => ({ ...r, origin: 'tenant' }))] };
  }

  async addBundleKey(p: Principal, body: any) {
    let pk: { raw: Buffer; keyId: string };
    try { pk = parsePublicKey(reqStr(body?.public_key, 'public_key', 40, 64)); } catch (err) { bad((err as Error).message); }
    const label = reqStr(body?.label, 'label', 3, 100);
    const rows = await this.m.query(
      `INSERT INTO ti_bundle_key (tenant_id, key_id, public_key, label, added_by) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (tenant_id, key_id) DO NOTHING RETURNING key_id`, [p.tenantId, pk!.keyId, pk!.raw.toString('base64'), label, actorOf(p)]);
    if (!rows.length) throw new ConflictException(`key ${pk!.keyId} is already registered`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.bundle_key_added', targetType: 'ti_bundle_key', targetId: pk!.keyId, payload: { label } });
    return { key_id: pk!.keyId, label };
  }

  async revokeBundleKey(p: Principal, keyId: string) {
    if (!/^[0-9a-f]{16}$/.test(keyId)) bad('key id must be 16 hex characters');
    const rows = rowsOf(await this.m.query(`UPDATE ti_bundle_key SET revoked_at = now() WHERE tenant_id = $1 AND key_id = $2 AND revoked_at IS NULL RETURNING key_id`, [p.tenantId, keyId]));
    if (!rows.length) throw new NotFoundException(`no active key ${keyId}`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.bundle_key_revoked', targetType: 'ti_bundle_key', targetId: keyId });
    return { key_id: keyId, revoked: true };
  }

  // ── Feeds and imports ──────────────────────────────────────────────────────

  async feeds(p: Principal) {
    const cfg = tiConfig();
    const rows: any[] = await this.m.query(`SELECT * FROM ti_feed WHERE tenant_id = $1 ORDER BY feed_id`, [p.tenantId]);
    const counts: any[] = await this.m.query(
      `SELECT source, count(*) FILTER (WHERE active AND (valid_until IS NULL OR valid_until > now()))::int AS active, count(*)::int AS total
         FROM ti_indicator WHERE tenant_id = $1 GROUP BY source`, [p.tenantId]);
    const imports: any[] = await this.m.query(
      `SELECT DISTINCT ON (feed_id) feed_id, id, mode, source, status, started_at, finished_at, records, added, updated, expired, rejected, error, triggered_by
         FROM ti_feed_import WHERE tenant_id = $1 ORDER BY feed_id, id DESC`, [p.tenantId]);
    // Lane ti: the built-in feeds (modules/threat-intel/catalogue.ts) are listed whether or not they ran yet.
    const settings: any[] = await this.m.query(`SELECT feed_id, enabled FROM ti_feed_setting WHERE tenant_id = $1`, [p.tenantId]);
    const builtinOn = (id: string) => {
      const b = builtinFeed(id);
      if (!b) return false;
      const s = settings.find((x) => x.feed_id === id);
      return s ? s.enabled === true : b.defaultEnabled && process.env.TI_BUILTIN_FEEDS !== 'off';
    };
    const ids = new Set<string>([...rows.map((r) => r.feed_id), ...cfg.feeds.map((f) => f.id), ...BUILTIN_FEEDS.map((f) => f.id)]);
    const now = Date.now();
    const items = [...ids].sort().map((id) => {
      const r = rows.find((x) => x.feed_id === id);
      const b = builtinFeed(id);
      const c = cfg.feeds.find((x) => x.id === id) ?? (b && builtinOn(id) ? { id, name: b.name, url: b.url, format: 'builtin', intervalHours: b.intervalHours } : undefined);
      const kind = c || b ? 'online' : r?.kind ?? 'bundle';
      const interval = c?.intervalHours ?? r?.interval_hours ?? null;
      const ageH = r?.last_success_at ? Math.round(((now - new Date(r.last_success_at).getTime()) / 3600_000) * 10) / 10 : null;
      let state: 'fresh' | 'stale' | 'missing' | 'failing' | 'manual';
      if (kind === 'manual') state = 'manual';
      else if (b && !builtinOn(id) && !r?.last_success_at) state = 'missing';
      else if (!r?.last_success_at) state = r?.last_status === 'failed' ? 'failing' : 'missing';
      else if (r.last_status === 'failed') state = 'failing';
      else state = interval && ageH !== null && ageH > interval * 2 ? 'stale' : kind === 'bundle' && ageH !== null && ageH > 24 * 14 ? 'stale' : 'fresh';
      const cnt = counts.find((x) => x.source === id);
      return {
        feed_id: id, name: c?.name ?? b?.name ?? r?.name ?? id, kind, format: c?.format ?? r?.format ?? null, url: c?.url ?? b?.url ?? r?.url ?? null,
        configured: !!c, builtin: !!b, enabled: b ? builtinOn(id) : true, licence: b?.licence ?? null, interval_hours: interval, state, age_hours: ageH,
        last_success_at: r?.last_success_at ?? null, last_attempt_at: r?.last_attempt_at ?? null, last_status: r?.last_status ?? null, last_error: r?.last_error ?? null,
        indicators_active: cnt?.active ?? 0, indicators_total: cnt?.total ?? 0,
        last_import: imports.find((i) => i.feed_id === id) ?? null,
      };
    });
    return {
      items,
      online_enabled: cfg.online,
      config_errors: cfg.errors,
      bundle_dir_configured: !!cfg.bundleDir,
      bundle_auto_import: cfg.bundleAuto,
      bundles: listBundleDirs(cfg.bundleDir),
      importing: this.importing,
      note: items.length ? null : 'No feed has been configured or imported. Add online feeds with TI_FEEDS, import a signed bundle, or add manual indicators.',
    };
  }

  async status(p: Principal) {
    const feeds = await this.feeds(p);
    const [ind] = await this.m.query(
      `SELECT count(*) FILTER (WHERE active AND (valid_until IS NULL OR valid_until > now()))::int AS active,
              count(*) FILTER (WHERE active AND valid_until <= now() + interval '7 days' AND valid_until > now())::int AS expiring_7d,
              max(updated_at) AS last_change
         FROM ti_indicator WHERE tenant_id = $1`, [p.tenantId]);
    const [mt] = await this.m.query(`SELECT count(*) FILTER (WHERE matched_at > now() - interval '24 hours')::int AS last_24h, max(matched_at) AS last_match FROM ti_match WHERE tenant_id = $1`, [p.tenantId]);
    const [cur] = await this.m.query(`SELECT cursor_at, last_run_at, last_error FROM soc_pipeline_cursor WHERE tenant_id = $1 AND pipeline = 'events'`, [p.tenantId]);
    const keys = await this.bundleKeys(p);
    const lagS = cur?.cursor_at ? Math.round((Date.now() - new Date(cur.cursor_at).getTime()) / 1000) : null;
    const automated = feeds.items.filter((f) => f.kind !== 'manual' && f.enabled);
    return {
      overall: automated.length === 0 ? 'not_configured' : automated.some((f) => f.state === 'failing') ? 'degraded' : automated.some((f) => f.state !== 'fresh') ? 'stale' : 'healthy',
      feeds: { total: feeds.items.length, fresh: feeds.items.filter((f) => f.state === 'fresh').length, stale: feeds.items.filter((f) => f.state === 'stale').length,
        failing: feeds.items.filter((f) => f.state === 'failing').length, missing: feeds.items.filter((f) => f.state === 'missing').length },
      indicators: { active: ind.active, expiring_7d: ind.expiring_7d, last_change: ind.last_change },
      matching: { live: true, last_match: mt.last_match, matches_24h: mt.last_24h, cursor_at: cur?.cursor_at ?? null, lag_seconds: lagS,
        last_run_at: cur?.last_run_at ?? null, last_error: cur?.last_error ?? null, scope: 'server-side, on every agent event: file SHA-256, remote IP, DNS name, URL' },
      online_enabled: feeds.online_enabled, config_errors: feeds.config_errors, trusted_bundle_keys: keys.items.filter((k: any) => !k.revoked_at).length,
      agent_side_blocking: { available: true, artefact: 'ARTIFACT_KIND_INDICATOR_SET',
        detail: 'A signed indicator set is pushed to every agent: prevent blocks hashes, webfilter domains, firewall addresses (audit or managed rules). See GET protection and protection/devices.' },
    };
  }

  /** POST sync: online feeds, a bundle from the bundle directory, or an uploaded signed bundle. */
  async sync(p: Principal, body: any) {
    const cfg = tiConfig();
    const by = `user:${actorOf(p)}`;
    if (body?.upload !== undefined) {
      const up = body.upload;
      const b64 = (v: unknown, f: string) => { if (typeof v !== 'string' || !/^[A-Za-z0-9+/=\s]*$/.test(v)) bad(`${f} must be base64`); return Buffer.from(v, 'base64'); };
      if (!up || typeof up !== 'object' || !Array.isArray(up.files) || up.files.length === 0 || up.files.length > 100) bad('upload must hold manifest, signature and 1–100 files');
      const manifest = b64(up.manifest, 'upload.manifest');
      const sig = b64(up.signature, 'upload.signature');
      const files = new Map<string, Buffer>();
      let total = manifest.length;
      for (const [i, f] of up.files.entries()) {
        if (typeof f?.path !== 'string' || f.path.length > 256) bad(`upload.files[${i}].path is required`);
        const data = b64(f.data, `upload.files[${i}].data`);
        total += data.length;
        if (total > MAX_UPLOAD_BYTES) bad(`an uploaded bundle may hold at most ${MAX_UPLOAD_BYTES} bytes; put larger bundles in the bundle directory`);
        files.set(f.path, data);
      }
      const trusted = await this.trustedKeys(this.m, p.tenantId);
      let vb: VerifiedBundle;
      try {
        vb = verifyBundle(manifest, sig, (path) => { const d = files.get(path); if (!d) throw new Error(`bundle file ${path} is missing`); return d; }, trusted);
      } catch (err) {
        await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.bundle_refused', targetType: 'ti_bundle', targetId: sha256hex(manifest).slice(0, 16), payload: { error: (err as Error).message } });
        bad((err as Error).message);
      }
      await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.sync_requested', targetType: 'ti_bundle', targetId: vb!.manifestSha256.slice(0, 16),
        payload: { mode: 'upload', key_id: vb!.keyId, files: vb!.files.map((f) => f.path) } });
      return { mode: 'bundle', key_id: vb!.keyId, results: await this.importBundle(p.tenantId, vb!, 'upload', by) };
    }
    if (body?.bundle !== undefined) {
      const name = reqStr(body.bundle, 'bundle', 1, 128);
      if (!cfg.bundleDir) bad('no bundle directory is configured on this server (TI_FEED_BUNDLE_DIR)');
      if (!listBundleDirs(cfg.bundleDir).includes(name)) throw new NotFoundException(`no bundle ${name} in the bundle directory`);
      let vb: VerifiedBundle;
      try { vb = readBundleDir(join(cfg.bundleDir!, name), await this.trustedKeys(this.m, p.tenantId)); } catch (err) { bad((err as Error).message); }
      await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.sync_requested', targetType: 'ti_bundle', targetId: name, payload: { mode: 'bundle', key_id: vb!.keyId } });
      return { mode: 'bundle', bundle: name, key_id: vb!.keyId, results: await this.importBundle(p.tenantId, vb!, `bundle: ${name}`, by) };
    }
    if (!cfg.online) bad('online feed downloads are switched off on this server (TI_FEED_ONLINE=false); import a signed bundle instead');
    let feeds = cfg.feeds;
    if (body?.feeds !== undefined) {
      if (!Array.isArray(body.feeds) || body.feeds.length > 50) bad('feeds must be an array of configured feed ids');
      const unknown = body.feeds.filter((f: unknown) => !cfg.feeds.some((c) => c.id === f));
      if (unknown.length) bad(`unknown feed(s): ${unknown.join(', ')}; configured: ${cfg.feeds.map((f) => f.id).join(', ') || 'none'}`);
      feeds = cfg.feeds.filter((c) => body.feeds.includes(c.id));
    }
    if (!feeds.length) bad('no online feed is configured (TI_FEEDS); import a signed bundle or add manual indicators');
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.sync_requested', targetType: 'ti_feed', targetId: feeds.map((f) => f.id).join(','), payload: { mode: 'online' } });
    const results: ImportResult[] = [];
    for (const f of feeds) results.push(await this.importOnline(p.tenantId, f, by));
    return { mode: 'online', results };
  }

  private async fetchFeed(f: OnlineFeed): Promise<Buffer> {
    const res = await fetch(f.url, { signal: AbortSignal.timeout(120_000), redirect: 'follow' });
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

  async importOnline(tenantId: string, f: OnlineFeed, by: string): Promise<ImportResult> {
    let data: Buffer;
    try { data = await this.fetchFeed(f); } catch (err) {
      return this.importFile(tenantId, { feedId: f.id, name: f.name, kind: 'online', format: f.format, url: f.url, intervalHours: f.intervalHours, mode: 'online',
        source: f.url, by, data: null, error: (err as Error).message, defaults: f, scope: 'full', validDays: f.validDays, provenance: {} });
    }
    return this.importFile(tenantId, { feedId: f.id, name: f.name, kind: 'online', format: f.format, url: f.url, intervalHours: f.intervalHours, mode: 'online',
      source: f.url, by, data, defaults: f, scope: 'full', validDays: f.validDays, provenance: { url: f.url, file_sha256: sha256hex(data), verified: 'tls' } });
  }

  async importBundle(tenantId: string, vb: VerifiedBundle, label: string, by: string): Promise<ImportResult[]> {
    const out: ImportResult[] = [];
    for (const f of vb.files) {
      out.push(await this.importFile(tenantId, { feedId: f.feed, name: f.name ?? f.feed, kind: 'bundle', format: f.format, url: null, intervalHours: null, mode: 'bundle',
        source: label, by, data: f.data,
        defaults: { type: f.type, confidence: f.confidence ?? builtinFeed(f.feed)?.confidence ?? 60, tlp: f.tlp ?? (f.format === 'builtin' ? 'clear' : 'green') },
        scope: f.scope ?? 'full', validDays: f.valid_days ?? builtinFeed(f.feed)?.validDays ?? 90, maxRows: builtinFeed(f.feed)?.maxRows,
        provenance: { bundle: label, file: f.path, file_sha256: f.sha256, manifest_sha256: vb.manifestSha256, bundle_key_id: vb.keyId, publisher: vb.manifest.publisher ?? null, verified: 'ed25519-signed-manifest' } }));
    }
    return out;
  }

  /** Import one feed file into one tenant, in its own tenant-bound transaction. */
  async importFile(tenantId: string, a: {
    feedId: string; name: string; kind: 'online' | 'bundle'; format: FeedFormat; url: string | null; intervalHours: number | null; mode: 'online' | 'bundle';
    source: string; by: string; data: Buffer | null; error?: string; defaults: { type?: IndicatorType; confidence?: number; tlp?: Tlp };
    scope: 'full' | 'delta'; validDays: number; provenance: Record<string, unknown>;
    /** Lane ti: at most this many distinct rows are stored; the rest are counted as capped. */
    maxRows?: number;
  }): Promise<ImportResult> {
    this.importing = true;
    try {
      const importId: number = await this.ds.transaction(async (m) => {
        await bindTenant(m, tenantId);
        await m.query(
          `INSERT INTO ti_feed (tenant_id, feed_id, name, kind, format, url, interval_hours, last_attempt_at) VALUES ($1, $2, $3, $4, $5, $6, $7, now())
           ON CONFLICT (tenant_id, feed_id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind, format = EXCLUDED.format, url = EXCLUDED.url,
             interval_hours = EXCLUDED.interval_hours, last_attempt_at = now()`,
          [tenantId, a.feedId, a.name.slice(0, 100), a.kind, a.format, a.url, a.intervalHours]);
        const [r] = await m.query(`INSERT INTO ti_feed_import (tenant_id, feed_id, mode, source, status, triggered_by) VALUES ($1, $2, $3, $4, 'running', $5) RETURNING id`,
          [tenantId, a.feedId, a.mode, a.source.slice(0, 500), a.by]);
        return Number(r.id);
      });
      const fail = async (msg: string): Promise<ImportResult> => {
        await this.ds.transaction(async (m) => {
          await bindTenant(m, tenantId);
          await m.query(`UPDATE ti_feed_import SET status = 'failed', finished_at = now(), error = $3 WHERE tenant_id = $1 AND id = $2`, [tenantId, importId, msg.slice(0, 2000)]);
          await m.query(`UPDATE ti_feed SET last_status = 'failed', last_error = $3, last_import_id = $4 WHERE tenant_id = $1 AND feed_id = $2`, [tenantId, a.feedId, msg.slice(0, 2000), importId]);
        });
        return { feed_id: a.feedId, import_id: importId, status: 'failed', records: 0, added: 0, updated: 0, expired: 0, rejected: 0, error: msg };
      };
      if (!a.data) return fail(a.error ?? 'no data');
      let parsed: ParsedFeed;
      try { parsed = a.format === 'builtin' ? parseBuiltin(a.feedId, a.data) : parseFeed(a.format, a.data, a.defaults); } catch (err) { return fail((err as Error).message); }
      try {
        return await this.ds.transaction(async (m) => {
          await bindTenant(m, tenantId);
          const prov = { ...a.provenance, feed: a.feedId, mode: a.mode, import_id: importId };
          const actorIds = new Map<string, string>();
          for (const x of parsed.actors) {
            const [r] = await m.query(
              `INSERT INTO ti_threat_actor (tenant_id, name, aliases, description, motivation, sophistication, tlp, source, external_id, provenance, created_by, first_seen, last_seen)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13)
               ON CONFLICT (tenant_id, source, name) DO UPDATE SET aliases = EXCLUDED.aliases, description = coalesce(EXCLUDED.description, ti_threat_actor.description),
                 motivation = coalesce(EXCLUDED.motivation, ti_threat_actor.motivation), sophistication = coalesce(EXCLUDED.sophistication, ti_threat_actor.sophistication),
                 provenance = EXCLUDED.provenance, last_seen = coalesce(EXCLUDED.last_seen, ti_threat_actor.last_seen), updated_at = now()
               RETURNING id`,
              [tenantId, x.name, x.aliases, x.description ?? null, x.motivation ?? null, x.sophistication ?? null, a.defaults.tlp ?? 'green', a.feedId, x.externalId ?? null,
                JSON.stringify(prov), a.by, x.firstSeen ?? null, x.lastSeen ?? null]);
            actorIds.set(x.name, r.id);
          }
          const actorId = async (name?: string) => {
            if (!name) return null;
            if (actorIds.has(name)) return actorIds.get(name)!;
            const [r] = await m.query(`SELECT id FROM ti_threat_actor WHERE tenant_id = $1 AND name = $2 ORDER BY source = $3 DESC LIMIT 1`, [tenantId, name, a.feedId]);
            if (r) actorIds.set(name, r.id);
            return r?.id ?? null;
          };
          const campaignIds = new Map<string, string>();
          for (const x of parsed.campaigns) {
            const [r] = await m.query(
              `INSERT INTO ti_campaign (tenant_id, name, aliases, description, actor_id, tlp, source, external_id, provenance, created_by, first_seen, last_seen)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12)
               ON CONFLICT (tenant_id, source, name) DO UPDATE SET aliases = EXCLUDED.aliases, description = coalesce(EXCLUDED.description, ti_campaign.description),
                 actor_id = coalesce(EXCLUDED.actor_id, ti_campaign.actor_id), provenance = EXCLUDED.provenance, last_seen = coalesce(EXCLUDED.last_seen, ti_campaign.last_seen), updated_at = now()
               RETURNING id`,
              [tenantId, x.name, x.aliases, x.description ?? null, await actorId(x.actor), a.defaults.tlp ?? 'green', a.feedId, x.externalId ?? null, JSON.stringify(prov), a.by,
                x.firstSeen ?? null, x.lastSeen ?? null]);
            campaignIds.set(x.name, r.id);
          }
          const campaignId = async (name?: string) => {
            if (!name) return null;
            if (campaignIds.has(name)) return campaignIds.get(name)!;
            const [r] = await m.query(`SELECT id FROM ti_campaign WHERE tenant_id = $1 AND name = $2 ORDER BY source = $3 DESC LIMIT 1`, [tenantId, name, a.feedId]);
            if (r) campaignIds.set(name, r.id);
            return r?.id ?? null;
          };
          // Deduplicate within the file (last row wins).
          const uniq = new Map<string, (typeof parsed.indicators)[number]>();
          for (const i of parsed.indicators) uniq.set(`${i.type}|${i.value}`, i);
          let list = [...uniq.values()];
          let capped = 0;
          if (a.maxRows !== undefined && list.length > a.maxRows) { capped = list.length - a.maxRows; list = list.slice(0, a.maxRows); }
          let added = 0; let updated = 0;
          const defaultUntil = new Date(Date.now() + a.validDays * 86400_000);
          for (let off = 0; off < list.length; off += 1000) {
            const chunk = list.slice(off, off + 1000);
            const cols = { type: [] as string[], value: [] as string[], conf: [] as number[], sev: [] as string[], tlp: [] as string[], ref: [] as (string | null)[],
              desc: [] as (string | null)[], tags: [] as string[], camp: [] as (string | null)[], act: [] as (string | null)[], until: [] as string[] };
            for (const i of chunk) {
              const conf = i.confidence ?? a.defaults.confidence ?? 60;
              cols.type.push(i.type); cols.value.push(i.value); cols.conf.push(conf);
              cols.sev.push(i.severity ?? severityFor(conf)); cols.tlp.push(i.tlp ?? a.defaults.tlp ?? 'green'); cols.ref.push(i.externalId ?? null);
              cols.desc.push(i.description ?? null); cols.tags.push(JSON.stringify(i.tags ?? []));
              cols.camp.push(await campaignId(i.campaign)); cols.act.push(await actorId(i.actor));
              cols.until.push((i.validUntil ?? defaultUntil).toISOString());
            }
            const rows: any[] = await m.query(
              `INSERT INTO ti_indicator (tenant_id, type, value, confidence, severity, tlp, source, source_ref, description, tags, campaign_id, actor_id, provenance, valid_until, active, last_seen)
               SELECT $1, t.type, t.value, t.conf, t.sev, t.tlp, $2, t.ref, t.descr, ARRAY(SELECT jsonb_array_elements_text(t.tags::jsonb)), t.camp::uuid, t.act::uuid, $3::jsonb, t.until::timestamptz, true, now()
                 FROM unnest($4::text[], $5::text[], $6::int[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[])
                      AS t(type, value, conf, sev, tlp, ref, descr, tags, camp, act, until)
               ON CONFLICT (tenant_id, type, value, source) DO UPDATE SET confidence = EXCLUDED.confidence, severity = EXCLUDED.severity, tlp = EXCLUDED.tlp,
                 source_ref = EXCLUDED.source_ref, description = EXCLUDED.description, tags = EXCLUDED.tags,
                 campaign_id = coalesce(EXCLUDED.campaign_id, ti_indicator.campaign_id), actor_id = coalesce(EXCLUDED.actor_id, ti_indicator.actor_id),
                 provenance = EXCLUDED.provenance, valid_until = EXCLUDED.valid_until, last_seen = now(), listed_at = now(),
                 active = ti_indicator.revoked_at IS NULL, updated_at = now()
               RETURNING (xmax = 0) AS inserted`,
              [tenantId, a.feedId, JSON.stringify(prov), cols.type, cols.value, cols.conf, cols.sev, cols.tlp, cols.ref, cols.desc, cols.tags, cols.camp, cols.act, cols.until]);
            for (const r of rows) { if (r.inserted) added++; else updated++; }
          }
          let expired = 0;
          if (a.scope === 'full') {
            const ex = rowsOf(await m.query(
              `UPDATE ti_indicator SET active = false, valid_until = least(coalesce(valid_until, now()), now()), updated_at = now()
                WHERE tenant_id = $1 AND source = $2 AND active AND last_seen < now() RETURNING id`, [tenantId, a.feedId]));
            expired = ex.length;
          }
          const files = [{ name: a.provenance.file ?? a.source, sha256: a.provenance.file_sha256, bytes: a.data!.length, format: a.format, scope: a.scope,
            reject_reasons: parsed.rejectReasons }];
          await m.query(
            `UPDATE ti_feed_import SET status = 'succeeded', finished_at = now(), files = $3::jsonb, records = $4, added = $5, updated = $6, expired = $7, rejected = $8,
                    capped = $9
              WHERE tenant_id = $1 AND id = $2`,
            [tenantId, importId, JSON.stringify(files), parsed.indicators.length, added, updated, expired, parsed.rejected, capped]);
          await m.query(`UPDATE ti_feed SET last_status = 'succeeded', last_error = NULL, last_success_at = now(), last_import_id = $3 WHERE tenant_id = $1 AND feed_id = $2`,
            [tenantId, a.feedId, importId]);
          return { feed_id: a.feedId, import_id: importId, status: 'succeeded' as const, records: parsed.indicators.length, added, updated, expired, rejected: parsed.rejected, capped };
        });
      } catch (err) { return fail((err as Error).message); }
    } finally { this.importing = false; }
  }

  /** Hourly: due online feeds and, when auto-import is on, new bundles, for every tenant. */
  @Cron('0 13 * * * *')
  async scheduled(): Promise<void> {
    if (this.stopped) return;
    const cfg = tiConfig();
    if (!cfg.feeds.length && !(cfg.bundleDir && cfg.bundleAuto)) return;
    const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
    for (const t of tenants) {
      try {
        if (cfg.online) {
          for (const f of cfg.feeds) {
            const [r] = await this.ds.transaction(async (m) => { await bindTenant(m, t.id); return m.query(`SELECT last_attempt_at FROM ti_feed WHERE tenant_id = $1 AND feed_id = $2`, [t.id, f.id]); });
            if (r?.last_attempt_at && Date.now() - new Date(r.last_attempt_at).getTime() < f.intervalHours * 3600_000) continue;
            await this.importOnline(t.id, f, 'schedule');
          }
        }
        if (cfg.bundleDir && cfg.bundleAuto) {
          const seen: any[] = await this.ds.transaction(async (m) => { await bindTenant(m, t.id); return m.query(`SELECT DISTINCT source FROM ti_feed_import WHERE tenant_id = $1 AND mode = 'bundle'`, [t.id]); });
          for (const name of listBundleDirs(cfg.bundleDir)) {
            if (seen.some((s) => s.source === `bundle: ${name}`)) continue;
            try {
              const keys = await this.ds.transaction(async (m) => { await bindTenant(m, t.id); return this.trustedKeys(m, t.id); });
              await this.importBundle(t.id, readBundleDir(join(cfg.bundleDir, name), keys), `bundle: ${name}`, 'schedule');
            } catch (err) { this.logger.warn(`bundle ${name} refused for tenant ${t.id}: ${(err as Error).message}`); }
          }
        }
      } catch (err) { this.logger.error(`scheduled threat-intel import for ${t.id}: ${(err as Error).message}`); }
    }
  }

  // ── Indicators ─────────────────────────────────────────────────────────────

  private indicatorCols = `i.id, i.type, i.value, i.confidence, i.severity, i.tlp, i.source, i.source_ref, i.description, i.tags, i.campaign_id, i.actor_id,
    i.first_seen, i.last_seen, i.valid_until, i.active, i.revoked_at, i.created_at, i.updated_at,
    (i.active AND (i.valid_until IS NULL OR i.valid_until > now())) AS live,
    c.name AS campaign, a.name AS actor`;

  async indicators(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 50);
    const offset = intIn(q?.offset, 'offset', 0, 10_000_000, 0);
    const params: unknown[] = [p.tenantId];
    const where = ['i.tenant_id = $1'];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replace('?', `$${params.length}`)); };
    const state = oneOf(q?.state, 'state', ['active', 'inactive', 'all'] as const, 'active');
    if (state === 'active') where.push('i.active AND (i.valid_until IS NULL OR i.valid_until > now())');
    if (state === 'inactive') where.push('NOT (i.active AND (i.valid_until IS NULL OR i.valid_until > now()))');
    if (q?.type) add('i.type = ?', oneOf(q.type, 'type', INDICATOR_TYPES));
    const src = optStr(q?.source, 'source', 64); if (src) add('i.source = ?', src);
    if (q?.tlp) add('i.tlp = ?', oneOf(q.tlp, 'tlp', TLPS));
    if (q?.campaign_id) add('i.campaign_id = ?', uuid(q.campaign_id, 'campaign_id'));
    if (q?.actor_id) add('i.actor_id = ?', uuid(q.actor_id, 'actor_id'));
    if (q?.min_confidence !== undefined) add('i.confidence >= ?', intIn(q.min_confidence, 'min_confidence', 0, 100, 0));
    if (q?.matched === 'true') where.push('EXISTS (SELECT 1 FROM ti_match x WHERE x.tenant_id = i.tenant_id AND x.indicator_id = i.id)');
    const text = optStr(q?.q, 'q', 256);
    if (text) add('(i.value ILIKE ? OR i.description ILIKE $' + (params.length + 1) + ')', `%${text.toLowerCase().replace(/[%_\\]/g, (c) => `\\${c}`)}%`);
    const clearance = await this.clearance(p);
    // Values above clearance must not be searchable by value either.
    if (text) where.push(`array_position($${params.length + 1}::text[], i.tlp) <= array_position($${params.length + 1}::text[], $${params.length + 2})`);
    if (text) { params.push(TLPS, clearance); }
    const rows: any[] = await this.m.query(
      `SELECT ${this.indicatorCols}, (SELECT count(*) FROM ti_match x WHERE x.tenant_id = i.tenant_id AND x.indicator_id = i.id)::int AS matches
         FROM ti_indicator i LEFT JOIN ti_campaign c ON c.id = i.campaign_id LEFT JOIN ti_threat_actor a ON a.id = i.actor_id
        WHERE ${where.join(' AND ')} ORDER BY i.updated_at DESC, i.id LIMIT ${limit} OFFSET ${offset}`, params);
    const [{ total }] = await this.m.query(`SELECT count(*)::int AS total FROM ti_indicator i WHERE ${where.join(' AND ')}`, params);
    return { total, limit, offset, clearance, items: rows.map((r) => redact(r, clearance)) };
  }

  async indicator(p: Principal, id: string) {
    const iid = uuid(id, 'id');
    const [row] = await this.m.query(
      `SELECT ${this.indicatorCols}, i.provenance, i.revoked_by FROM ti_indicator i LEFT JOIN ti_campaign c ON c.id = i.campaign_id LEFT JOIN ti_threat_actor a ON a.id = i.actor_id
        WHERE i.tenant_id = $1 AND i.id = $2`, [p.tenantId, iid]);
    if (!row) throw new NotFoundException(`No indicator ${iid}`);
    const clearance = await this.clearance(p);
    const matches = await this.m.query(
      `SELECT id, event_id, event_key, event_type, device_id, matched_field, matched_value, occurred_at, matched_at, mode, detection_key
         FROM ti_match WHERE tenant_id = $1 AND indicator_id = $2 ORDER BY occurred_at DESC LIMIT 100`, [p.tenantId, iid]);
    const [ms] = await this.m.query(`SELECT count(*)::int AS total, count(DISTINCT device_id)::int AS devices FROM ti_match WHERE tenant_id = $1 AND indicator_id = $2`, [p.tenantId, iid]);
    const imp = row.provenance?.import_id
      ? (await this.m.query(`SELECT id, feed_id, mode, source, status, started_at, finished_at, files FROM ti_feed_import WHERE tenant_id = $1 AND id = $2`, [p.tenantId, row.provenance.import_id]))[0] ?? null
      : null;
    const red = redact(row, clearance);
    return { ...red, provenance: red.withheld ? { feed: row.provenance?.feed ?? row.source } : row.provenance, import: imp,
      matches: { total: ms.total, devices: ms.devices, recent: red.withheld ? matches.map((x: any) => ({ ...x, matched_value: null })) : matches } };
  }

  async createIndicator(p: Principal, body: any) {
    const value = reqStr(body?.value, 'value', 1, 2048);
    const type = body?.type !== undefined ? oneOf(body.type, 'type', INDICATOR_TYPES) : inferType(value);
    if (!type) bad('could not tell the indicator type; give type (sha256, sha1, md5, domain, ipv4, ipv6, url)');
    let norm: string;
    try { norm = normalise(type!, value); } catch (err) { bad((err as Error).message); }
    const confidence = intIn(body?.confidence, 'confidence', 0, 100, 80);
    const severity = body?.severity !== undefined ? oneOf(body.severity, 'severity', SEVERITIES) : severityFor(confidence);
    const tlp = oneOf(body?.tlp, 'tlp', TLPS, 'amber');
    const description = optStr(body?.description, 'description', 2000) ?? null;
    const tags = body?.tags === undefined ? [] : parseTags(body.tags);
    const days = intIn(body?.valid_days, 'valid_days', 1, 365, 90);
    const campaign = body?.campaign_id ? uuid(body.campaign_id, 'campaign_id') : null;
    const actor = body?.actor_id ? uuid(body.actor_id, 'actor_id') : null;
    if (campaign && !(await this.m.query(`SELECT 1 FROM ti_campaign WHERE tenant_id = $1 AND id = $2`, [p.tenantId, campaign])).length) throw new NotFoundException(`No campaign ${campaign}`);
    if (actor && !(await this.m.query(`SELECT 1 FROM ti_threat_actor WHERE tenant_id = $1 AND id = $2`, [p.tenantId, actor])).length) throw new NotFoundException(`No threat actor ${actor}`);
    await this.m.query(`INSERT INTO ti_feed (tenant_id, feed_id, name, kind) VALUES ($1, 'manual', 'Manual indicators', 'manual') ON CONFLICT DO NOTHING`, [p.tenantId]);
    const [row] = await this.m.query(
      `INSERT INTO ti_indicator (tenant_id, type, value, confidence, severity, tlp, source, description, tags, campaign_id, actor_id, provenance, valid_until, active)
       VALUES ($1, $2, $3, $4, $5, $6, 'manual', $7, $8, $9, $10, $11::jsonb, now() + ($12::int * interval '1 day'), true)
       ON CONFLICT (tenant_id, type, value, source) DO UPDATE SET confidence = EXCLUDED.confidence, severity = EXCLUDED.severity, tlp = EXCLUDED.tlp,
         description = EXCLUDED.description, tags = EXCLUDED.tags, campaign_id = EXCLUDED.campaign_id, actor_id = EXCLUDED.actor_id, provenance = EXCLUDED.provenance,
         valid_until = EXCLUDED.valid_until, active = true, revoked_at = NULL, revoked_by = NULL, last_seen = now(), listed_at = now(), updated_at = now()
       RETURNING id, (xmax = 0) AS inserted`,
      [p.tenantId, type, norm!, confidence, severity, tlp, description, tags, campaign, actor,
        JSON.stringify({ feed: 'manual', added_by: actorOf(p), added_at: new Date().toISOString() }), days]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: row.inserted ? 'threat_intel.indicator_added' : 'threat_intel.indicator_updated',
      targetType: 'ti_indicator', targetId: row.id, payload: { type, confidence, tlp, valid_days: days } });
    return this.indicator(p, row.id);
  }

  async revokeIndicator(p: Principal, id: string, body: any) {
    const iid = uuid(id, 'id');
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    const rows = rowsOf(await this.m.query(
      `UPDATE ti_indicator SET active = false, revoked_at = now(), revoked_by = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING id`,
      [p.tenantId, iid, actorOf(p)]));
    if (!rows.length) throw new NotFoundException(`No active indicator ${iid}`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.indicator_revoked', targetType: 'ti_indicator', targetId: iid, payload: { reason } });
    return this.indicator(p, iid);
  }

  // ── Lookups ────────────────────────────────────────────────────────────────

  /** Sightings in agent events, from the event store (ClickHouse in pipeline mode; docs/agent/EVENT-PIPELINE.md). */
  private async sightings(p: Principal, type: IndicatorType, value: string, days = 30) {
    const base: EventQuery = { tenantId: p.tenantId, since: new Date(Date.now() - days * 86_400_000) };
    let q: EventQuery;
    if (type === 'sha256') q = { ...base, fileHashes: [value] };
    else if (type === 'ipv4' || type === 'ipv6') q = { ...base, remoteIps: [value] };
    else if (type === 'domain') q = { ...base, domainOrSubdomainOf: value };
    else if (type === 'url') return { searched: false, reason: 'agent events carry no URL; url indicators are sighted by their host (domain)', events: 0, devices: 0, first_seen: null, last_seen: null, recent: [] };
    else return { searched: false, reason: `agent events carry SHA-256 file hashes only; ${type} cannot be sighted`, events: 0, devices: 0, first_seen: null, last_seen: null, recent: [] };
    const [count, recent, oldest] = await Promise.all([
      this.store.count({ ...q, limit: 1 }, this.m),
      this.store.find({ ...q, limit: 20 }, this.m),
      this.store.find({ ...q, limit: 1, order: 'asc' }, this.m),
    ]);
    return { searched: true, days, events: count.events, devices: count.devices, first_seen: oldest[0]?.occurred_at ?? null,
      last_seen: recent[0]?.occurred_at ?? null,
      recent: recent.map((e) => ({ id: e.id, event_key: e.event_key, event_type: e.event_type, device_id: e.device_id, hostname: e.hostname,
        occurred_at: e.occurred_at, file_path: e.file_path, process_name: e.process_name })) };
  }

  async reputation(p: Principal, q: any) {
    const raw = reqStr(q?.value, 'value', 1, 2048);
    const type = q?.type ? oneOf(q.type, 'type', INDICATOR_TYPES) : inferType(raw);
    if (!type) bad('could not tell the value type; give type (sha256, sha1, md5, domain, ipv4, ipv6, url)');
    let value: string;
    try { value = normalise(type!, raw); } catch (err) { bad((err as Error).message); }
    const clearance = await this.clearance(p);
    const values = [value!];
    const types: string[] = [type!];
    if (type === 'domain') { const parts = value!.split('.'); for (let i = 1; i < parts.length - 1; i++) values.push(parts.slice(i).join('.')); }
    if (type === 'url') { const h = urlHost(value!); if (h) { values.push(h); types.push('domain'); } }
    const inds: any[] = await this.m.query(
      `SELECT ${this.indicatorCols}, (i.valid_until IS NOT NULL AND i.valid_until <= now()) AS expired
         FROM ti_indicator i LEFT JOIN ti_campaign c ON c.id = i.campaign_id LEFT JOIN ti_threat_actor a ON a.id = i.actor_id
        WHERE i.tenant_id = $1 AND i.type = ANY($2) AND i.value = ANY($3) ORDER BY i.confidence DESC`, [p.tenantId, types, values]);
    const [mt] = inds.length
      ? await this.m.query(`SELECT count(*)::int AS matches, count(DISTINCT device_id)::int AS devices, max(occurred_at) AS last_match FROM ti_match WHERE tenant_id = $1 AND indicator_id = ANY($2::uuid[])`,
        [p.tenantId, inds.map((i) => i.id)])
      : [{ matches: 0, devices: 0, last_match: null }];
    return {
      value: value!, type,
      verdict: verdict(inds.map((i) => ({ active: i.active, confidence: i.confidence, expired: i.expired }))),
      max_confidence: inds.length ? Math.max(...inds.map((i) => i.confidence)) : null,
      indicators: inds.map((i) => redact(i, clearance)),
      sightings: await this.sightings(p, type!, value!),
      matches: mt,
      note: inds.length ? null : 'No indicator in the SecurityIQ store lists this value. Unknown is not the same as clean.',
    };
  }

  async hashLookup(p: Principal, q: any) {
    const raw = reqStr(q?.hash, 'hash', 32, 64).toLowerCase();
    const type = inferType(raw);
    if (!type || !HASH_TYPES.includes(type)) bad('hash must be an MD5, SHA-1 or SHA-256 hex digest');
    const rep = await this.reputation(p, { value: raw, type });
    const detections = type === 'sha256'
      ? await this.m.query(
        `SELECT id, event_key, event_type, device_id, hostname, occurred_at, rule_id, rule_description, file_path, response_status, metadata->'agent'->>'module' AS module
           FROM security_event WHERE tenant_id = $1 AND source = 'AGENT' AND event_type IN ('detection', 'scan_result', 'response_action') AND file_hash = $2
          ORDER BY occurred_at DESC LIMIT 20`, [p.tenantId, raw])
      : [];
    const feeds = [...new Set(rep.indicators.map((i: any) => i.source))];
    return { hash: raw, hash_type: type, verdict: rep.verdict, known_by: feeds, indicators: rep.indicators, sightings: rep.sightings,
      agent_detections: detections, matches: rep.matches,
      note: rep.indicators.length ? null : 'Not in the SecurityIQ indicator store or any imported hash feed. Unknown is not the same as clean.' };
  }

  // ── Campaigns and threat actors ────────────────────────────────────────────

  async campaigns(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const clearance = await this.clearance(p);
    const rows = await this.m.query(
      `SELECT c.id, c.name, c.aliases, c.description, c.objective, c.tlp, c.source, c.first_seen, c.last_seen, c.created_at, c.actor_id, a.name AS actor,
              (SELECT count(*) FROM ti_indicator i WHERE i.tenant_id = c.tenant_id AND i.campaign_id = c.id AND i.active)::int AS indicators,
              (SELECT count(*) FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = c.tenant_id AND i.campaign_id = c.id)::int AS matches,
              (SELECT count(DISTINCT x.device_id) FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = c.tenant_id AND i.campaign_id = c.id)::int AS devices
         FROM ti_campaign c LEFT JOIN ti_threat_actor a ON a.id = c.actor_id WHERE c.tenant_id = $1 ORDER BY c.last_seen DESC NULLS LAST, c.name LIMIT ${limit}`, [p.tenantId]);
    return { clearance, items: rows.map((r: any) => ((TLP_RANK[r.tlp] ?? 4) > TLP_RANK[clearance] ? { ...r, description: null, withheld: true } : { ...r, withheld: false })) };
  }

  async createCampaign(p: Principal, body: any) {
    const name = reqStr(body?.name, 'name', 2, 200);
    const actor = body?.actor_id ? uuid(body.actor_id, 'actor_id') : null;
    if (actor && !(await this.m.query(`SELECT 1 FROM ti_threat_actor WHERE tenant_id = $1 AND id = $2`, [p.tenantId, actor])).length) throw new NotFoundException(`No threat actor ${actor}`);
    const aliases = body?.aliases === undefined ? [] : parseTags(body.aliases);
    const rows = await this.m.query(
      `INSERT INTO ti_campaign (tenant_id, name, aliases, description, objective, actor_id, tlp, source, provenance, created_by, first_seen, last_seen)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'manual', $8::jsonb, $9, $10, $11) ON CONFLICT (tenant_id, source, name) DO NOTHING RETURNING id`,
      [p.tenantId, name, aliases, optStr(body?.description, 'description', 4000) ?? null, optStr(body?.objective, 'objective', 500) ?? null, actor,
        oneOf(body?.tlp, 'tlp', TLPS, 'amber'), JSON.stringify({ feed: 'manual', added_by: actorOf(p) }), actorOf(p),
        body?.first_seen ? this.date(body.first_seen, 'first_seen') : null, body?.last_seen ? this.date(body.last_seen, 'last_seen') : null]);
    if (!rows.length) throw new ConflictException(`a manual campaign named ${name} exists`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.campaign_added', targetType: 'ti_campaign', targetId: rows[0].id, payload: { name } });
    return this.campaign(p, rows[0].id);
  }

  private date(v: unknown, f: string): Date {
    const d = new Date(String(v));
    if (typeof v !== 'string' || Number.isNaN(d.getTime())) bad(`${f} must be an ISO date`);
    return d;
  }

  private async linked(p: Principal, col: 'campaign_id' | 'actor_id', id: string, clearance: Tlp) {
    const byType = await this.m.query(
      `SELECT type, count(*)::int AS n FROM ti_indicator WHERE tenant_id = $1 AND ${col} = $2 AND active GROUP BY type ORDER BY type`, [p.tenantId, id]);
    const sample = await this.m.query(
      `SELECT ${this.indicatorCols} FROM ti_indicator i LEFT JOIN ti_campaign c ON c.id = i.campaign_id LEFT JOIN ti_threat_actor a ON a.id = i.actor_id
        WHERE i.tenant_id = $1 AND i.${col} = $2 ORDER BY i.updated_at DESC LIMIT 50`, [p.tenantId, id]);
    const matches = await this.m.query(
      `SELECT x.device_id, count(*)::int AS matches, max(x.occurred_at) AS last_match FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id
        WHERE x.tenant_id = $1 AND i.${col} = $2 GROUP BY x.device_id ORDER BY 3 DESC LIMIT 50`, [p.tenantId, id]);
    return { indicators_by_type: byType, indicators: sample.map((r: any) => redact(r, clearance)), devices_matched: matches };
  }

  async campaign(p: Principal, id: string) {
    const cid = uuid(id, 'id');
    const [c] = await this.m.query(`SELECT c.*, a.name AS actor FROM ti_campaign c LEFT JOIN ti_threat_actor a ON a.id = c.actor_id WHERE c.tenant_id = $1 AND c.id = $2`, [p.tenantId, cid]);
    if (!c) throw new NotFoundException(`No campaign ${cid}`);
    const clearance = await this.clearance(p);
    const { tenant_id: _t, ...rest } = c;
    const withheld = (TLP_RANK[c.tlp] ?? 4) > TLP_RANK[clearance];
    return { ...rest, description: withheld ? null : c.description, withheld, ...(await this.linked(p, 'campaign_id', cid, clearance)) };
  }

  async actors(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const clearance = await this.clearance(p);
    const rows = await this.m.query(
      `SELECT a.id, a.name, a.aliases, a.description, a.motivation, a.sophistication, a.tlp, a.source, a.first_seen, a.last_seen, a.created_at,
              (SELECT count(*) FROM ti_campaign c WHERE c.tenant_id = a.tenant_id AND c.actor_id = a.id)::int AS campaigns,
              (SELECT count(*) FROM ti_indicator i WHERE i.tenant_id = a.tenant_id AND i.actor_id = a.id AND i.active)::int AS indicators,
              (SELECT count(*) FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = a.tenant_id AND i.actor_id = a.id)::int AS matches
         FROM ti_threat_actor a WHERE a.tenant_id = $1 ORDER BY a.last_seen DESC NULLS LAST, a.name LIMIT ${limit}`, [p.tenantId]);
    return { clearance, items: rows.map((r: any) => ((TLP_RANK[r.tlp] ?? 4) > TLP_RANK[clearance] ? { ...r, description: null, withheld: true } : { ...r, withheld: false })) };
  }

  async createActor(p: Principal, body: any) {
    const name = reqStr(body?.name, 'name', 2, 200);
    const aliases = body?.aliases === undefined ? [] : parseTags(body.aliases);
    const rows = await this.m.query(
      `INSERT INTO ti_threat_actor (tenant_id, name, aliases, description, motivation, sophistication, tlp, source, provenance, created_by, first_seen, last_seen)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'manual', $8::jsonb, $9, $10, $11) ON CONFLICT (tenant_id, source, name) DO NOTHING RETURNING id`,
      [p.tenantId, name, aliases, optStr(body?.description, 'description', 4000) ?? null, optStr(body?.motivation, 'motivation', 100) ?? null,
        optStr(body?.sophistication, 'sophistication', 100) ?? null, oneOf(body?.tlp, 'tlp', TLPS, 'amber'), JSON.stringify({ feed: 'manual', added_by: actorOf(p) }), actorOf(p),
        body?.first_seen ? this.date(body.first_seen, 'first_seen') : null, body?.last_seen ? this.date(body.last_seen, 'last_seen') : null]);
    if (!rows.length) throw new ConflictException(`a manual threat actor named ${name} exists`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.actor_added', targetType: 'ti_threat_actor', targetId: rows[0].id, payload: { name } });
    return this.actor(p, rows[0].id);
  }

  async actor(p: Principal, id: string) {
    const aid = uuid(id, 'id');
    const [a] = await this.m.query(`SELECT * FROM ti_threat_actor WHERE tenant_id = $1 AND id = $2`, [p.tenantId, aid]);
    if (!a) throw new NotFoundException(`No threat actor ${aid}`);
    const clearance = await this.clearance(p);
    const campaigns = await this.m.query(`SELECT id, name, tlp, first_seen, last_seen FROM ti_campaign WHERE tenant_id = $1 AND actor_id = $2 ORDER BY name`, [p.tenantId, aid]);
    const { tenant_id: _t, ...rest } = a;
    const withheld = (TLP_RANK[a.tlp] ?? 4) > TLP_RANK[clearance];
    return { ...rest, description: withheld ? null : a.description, withheld, campaigns, ...(await this.linked(p, 'actor_id', aid, clearance)) };
  }

  // ── IOC matching views and retro-hunt ──────────────────────────────────────

  async summary(p: Principal) {
    const byType = await this.m.query(
      `SELECT type, count(*)::int AS active FROM ti_indicator WHERE tenant_id = $1 AND active AND (valid_until IS NULL OR valid_until > now()) GROUP BY type ORDER BY type`, [p.tenantId]);
    const bySource = await this.m.query(
      `SELECT source, count(*)::int AS active FROM ti_indicator WHERE tenant_id = $1 AND active AND (valid_until IS NULL OR valid_until > now()) GROUP BY source ORDER BY 2 DESC`, [p.tenantId]);
    const [mt] = await this.m.query(
      `SELECT count(*) FILTER (WHERE matched_at > now() - interval '24 hours')::int AS last_24h,
              count(*) FILTER (WHERE matched_at > now() - interval '7 days')::int AS last_7d,
              count(*) FILTER (WHERE mode = 'retro')::int AS retro_total,
              count(DISTINCT device_id) FILTER (WHERE matched_at > now() - interval '7 days')::int AS devices_7d
         FROM ti_match WHERE tenant_id = $1`, [p.tenantId]);
    const clearance = await this.clearance(p);
    const top = await this.m.query(
      `SELECT i.id, i.type, i.value, i.tlp, i.source, i.confidence, count(*)::int AS matches, count(DISTINCT x.device_id)::int AS devices, max(x.occurred_at) AS last_match
         FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = $1 AND x.matched_at > now() - interval '30 days'
        GROUP BY i.id ORDER BY 7 DESC LIMIT 10`, [p.tenantId]);
    const hunts = await this.m.query(`SELECT id, requested_by, requested_at, finished_at, status, lookback_days, hashes, events_matched, devices, new_matches, error
         FROM ti_retro_hunt WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT 10`, [p.tenantId]);
    const status = await this.status(p);
    const active = byType.reduce((s: number, r: any) => s + r.active, 0);
    return { indicators: { active, by_type: byType, by_source: bySource }, matches: mt, top_indicators: top.map((r: any) => redact(r, clearance)),
      retro_hunts: hunts, last_retro_hunt: hunts[0] ?? null, matching: status.matching, feeds: status.feeds, feed_status: status.overall,
      data_state: active ? 'LIVE' : 'NO DATA', note: active ? null : 'The indicator store is empty: import a feed or bundle, or add manual indicators.' };
  }

  async retroHunt(p: Principal, body: any) {
    const days = intIn(body?.lookback_days, 'lookback_days', 1, 90, 30);
    let hashes: string[] = [];
    if (body?.hashes !== undefined) {
      if (!Array.isArray(body.hashes) || body.hashes.length === 0 || body.hashes.length > 1000) bad('hashes must be an array of 1–1000 SHA-256 values');
      hashes = [...new Set(body.hashes.map((h: unknown, i: number) => {
        if (typeof h !== 'string' || !/^[0-9a-fA-F]{64}$/.test(h.trim())) bad(`hashes[${i}] must be a SHA-256 hex digest (agent events carry SHA-256)`);
        return (h as string).trim().toLowerCase();
      }))] as string[];
    } else if (body?.all_active_indicators === true) {
      hashes = (await this.m.query(`SELECT value FROM ti_indicator WHERE tenant_id = $1 AND type = 'sha256' AND active AND (valid_until IS NULL OR valid_until > now()) LIMIT 50000`, [p.tenantId])).map((r: any) => r.value);
      if (!hashes.length) bad('there is no active SHA-256 indicator to hunt for');
    } else bad('give hashes (SHA-256 list) or all_active_indicators: true');
    const [hunt] = await this.m.query(
      `INSERT INTO ti_retro_hunt (tenant_id, requested_by, status, lookback_days, hashes, params) VALUES ($1, $2, 'running', $3, $4, $5::jsonb) RETURNING id`,
      [p.tenantId, actorOf(p), days, hashes.length, JSON.stringify({ all_active_indicators: body?.all_active_indicators === true, sample: hashes.slice(0, 20) })]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'threat_intel.retro_hunt', targetType: 'ti_retro_hunt', targetId: hunt.id, payload: { hashes: hashes.length, days } });
    // From the event store (ClickHouse in pipeline mode); hashes only, as before.
    const rows: EventRow[] = [];
    const since = new Date(Date.now() - days * 86_400_000);
    for (let off = 0; off < hashes.length && rows.length < 50000; off += 5000) {
      const found = await this.store.find({ tenantId: p.tenantId, fileHashes: hashes.slice(off, off + 5000), since, limit: Math.min(20000, 50000 - rows.length) }, this.m);
      rows.push(...found.map((e) => ({ ...toEventRow(e), destination_ip: null, source_ip: null, domain: null, url: null, raw_event: null })));
    }
    const res = await this.pipeline.matchIndicators(this.m, p.tenantId, rows, 'retro', hunt.id);
    const per = new Map<string, { hash: string; events: number; devices: Set<string>; first_seen: string; last_seen: string }>();
    for (const e of rows) {
      const k = e.file_hash!;
      const cur = per.get(k) ?? { hash: k, events: 0, devices: new Set<string>(), first_seen: e.occurred_at, last_seen: e.occurred_at };
      cur.events++; if (e.device_id) cur.devices.add(e.device_id);
      if (e.occurred_at < cur.first_seen) cur.first_seen = e.occurred_at;
      if (e.occurred_at > cur.last_seen) cur.last_seen = e.occurred_at;
      per.set(k, cur);
    }
    const known = new Set<string>((await this.m.query(`SELECT value FROM ti_indicator WHERE tenant_id = $1 AND type = 'sha256' AND value = ANY($2) AND active`, [p.tenantId, [...per.keys()]])).map((r: any) => r.value));
    const devices = new Set(rows.map((r) => r.device_id).filter(Boolean));
    await this.m.query(`UPDATE ti_retro_hunt SET status = 'succeeded', finished_at = now(), events_matched = $3, devices = $4, new_matches = $5 WHERE tenant_id = $1 AND id = $2`,
      [p.tenantId, hunt.id, rows.length, devices.size, res.matches]);
    return {
      hunt_id: hunt.id, status: 'succeeded', lookback_days: days, hashes: hashes.length, events_matched: rows.length, devices: devices.size,
      new_matches: res.matches, alerts_raised: res.alerts, alerts_suppressed: res.suppressed, truncated: rows.length >= 50000,
      found: [...per.values()].map((x) => ({ hash: x.hash, events: x.events, devices: [...x.devices], first_seen: x.first_seen, last_seen: x.last_seen, is_indicator: known.has(x.hash) })),
      not_found: hashes.filter((h) => !per.has(h)).length,
      note: 'Sightings of hashes that are not active indicators are reported but raise no detection; add them as indicators to alert on them.',
    };
  }

}
