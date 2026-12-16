import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException, OnModuleDestroy } from '@nestjs/common';
import { Interval, Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import {
  bundlePath, DEFAULT_OSV_ECOSYSTEMS, defaultFetcher, Feed, FEEDS, FeedFile, Fetcher, fetchEpss, fetchKev, fetchMsrc, fetchNvd, fetchOsv,
  listBundles,
} from './feeds/sources';
import { importBundle, ImportOutcome, runFeedImport } from './feeds/importer';
import { latestAssessment, VulnMatcher } from './matching/matcher';
import { CatalogPackage, remediationFor } from './remediation';

/** Hours after which a feed's last successful import counts as stale. */
export const STALE_HOURS: Record<Feed, number> = { osv: 48, nvd: 48, kev: 48, msrc: 24 * 35, epss: 72 };

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none', 'unknown'];
const STATES = ['open', 'fixed', 'accepted'];

function env(name: string, def: string): string {
  const v = process.env[name];
  return v === undefined || v === '' ? def : v;
}

export function vulnConfig() {
  const stale: Record<Feed, number> = { ...STALE_HOURS };
  for (const f of FEEDS) {
    const v = Number(process.env[`VULN_FEED_STALE_HOURS_${f.toUpperCase()}`]);
    if (Number.isFinite(v) && v > 0) stale[f] = v;
  }
  return {
    online: env('VULN_FEED_ONLINE', 'true') !== 'false',
    intervalHours: Math.max(1, Number(env('VULN_FEED_INTERVAL_HOURS', '24')) || 24),
    bundleDir: process.env.VULN_FEED_BUNDLE_DIR || undefined,
    bundleAuto: env('VULN_FEED_BUNDLE_AUTO', 'false') === 'true',
    osvEcosystems: env('VULN_OSV_ECOSYSTEMS', DEFAULT_OSV_ECOSYSTEMS.join(',')).split(',').map((s) => s.trim()).filter(Boolean),
    nvdFirstYear: Math.max(2002, Number(env('VULN_NVD_FIRST_YEAR', '2002')) || 2002),
    msrcMonths: Math.max(1, Number(env('VULN_MSRC_MONTHS', '24')) || 24),
    matchEnabled: env('VULN_MATCH_ENABLED', 'true') !== 'false',
    stale,
  };
}

type Q = Record<string, unknown>;
const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const int = (v: unknown, def: number, min: number, max: number) => {
  const n = Number(v);
  return Number.isInteger(n) ? Math.min(max, Math.max(min, n)) : def;
};

/**
 * Agent-based CVE matching (decision 14, batch V1): feed imports (online on a
 * schedule, admin action, offline bundles), the matcher loop, and the read
 * APIs behind the console's Vulnerability page.
 */
@Injectable()
export class VulnIntelService implements OnModuleDestroy {
  private readonly logger = new Logger('vuln-intel');
  private importing = false;
  private matching = false;
  private stopped = false;
  readonly matcher: VulnMatcher;
  fetcher: Fetcher = defaultFetcher();

  constructor(@InjectDataSource() private readonly ds: DataSource, private readonly audit: AuditService) {
    this.matcher = new VulnMatcher(ds, (m) => this.logger.log(m));
  }

  onModuleDestroy() { this.stopped = true; }

  // ── Imports ───────────────────────────────────────────────────────────────

  /** Serialise imports across API instances (session advisory lock) and within this one. */
  private async exclusive<T>(fn: () => Promise<T>): Promise<T> {
    if (this.importing) throw new ConflictException('a vulnerability feed import is already running');
    this.importing = true;
    const qr = this.ds.createQueryRunner();
    try {
      await qr.connect();
      const [{ ok }] = await qr.query('SELECT pg_try_advisory_lock(hashtext($1)) AS ok', ['securityiq/vuln-intel/import']);
      if (!ok) throw new ConflictException('a vulnerability feed import is already running on another API instance');
      try {
        return await fn();
      } finally {
        await qr.query('SELECT pg_advisory_unlock(hashtext($1))', ['securityiq/vuln-intel/import']).catch(() => undefined);
      }
    } finally {
      await qr.release().catch(() => undefined);
      this.importing = false;
    }
  }

  private async lastSuccess(feed: Feed): Promise<{ started_at: Date; source: string } | null> {
    const [r] = await this.ds.query(
      `SELECT started_at, source FROM vuln_feed_import WHERE feed = $1 AND status = 'succeeded' ORDER BY id DESC LIMIT 1`, [feed]);
    return r ? { started_at: new Date(r.started_at), source: r.source } : null;
  }

  /** Download, verify and load the public feeds. */
  async importOnline(feeds: Feed[], triggeredBy: string): Promise<ImportOutcome[]> {
    const cfg = vulnConfig();
    return this.exclusive(async () => {
      const out: ImportOutcome[] = [];
      for (const feed of feeds) {
        let source = '';
        let acquire: () => Promise<FeedFile[]>;
        switch (feed) {
          case 'kev':
            source = 'online: CISA KEV';
            acquire = () => fetchKev(this.fetcher);
            break;
          case 'epss':
            source = 'online: FIRST EPSS daily scores';
            acquire = () => fetchEpss(this.fetcher);
            break;
          case 'msrc': {
            const last = await this.lastSuccess('msrc');
            const since = last ? new Date(last.started_at.getTime() - 2 * 86400_000) : new Date(Date.now() - cfg.msrcMonths * 31 * 86400_000);
            source = `online: MSRC CVRF documents released since ${since.toISOString().slice(0, 10)}`;
            acquire = () => fetchMsrc(this.fetcher, since);
            break;
          }
          case 'osv':
            source = `online: OSV ${cfg.osvEcosystems.join(', ')}`;
            acquire = () => fetchOsv(this.fetcher, cfg.osvEcosystems);
            break;
          case 'nvd': {
            // The yearly files once, then the 8-day "modified" file while imports stay regular.
            const last = await this.lastSuccess('nvd');
            const fullDone = (await this.ds.query(`SELECT 1 FROM vuln_feed_import WHERE feed = 'nvd' AND status = 'succeeded' AND source LIKE '%years%' LIMIT 1`)).length > 0;
            const recent = !!last && Date.now() - last.started_at.getTime() < 7 * 86400_000;
            const names = fullDone && recent ? ['modified'] : [];
            if (!names.length) for (let y = cfg.nvdFirstYear; y <= new Date().getUTCFullYear(); y++) names.push(String(y));
            source = names.length === 1 ? 'online: NVD modified' : `online: NVD years ${names[0]}-${names[names.length - 1]}`;
            acquire = () => fetchNvd(this.fetcher, names);
            break;
          }
          default:
            throw new BadRequestException(`unknown feed ${feed}`);
        }
        const r = await runFeedImport(this.ds, feed, 'online', source, triggeredBy, acquire);
        this.logger.log(`feed ${feed}: ${r.status}, ${r.records} record(s)${r.error ? `: ${r.error}` : ''}`);
        out.push(r);
      }
      return out;
    });
  }

  /** Import an offline bundle (directory or .zip with manifest.json). */
  async importBundleAt(path: string, label: string, triggeredBy: string): Promise<ImportOutcome[]> {
    return this.exclusive(async () => {
      const out = await importBundle(this.ds, path, label, triggeredBy);
      for (const r of out) this.logger.log(`bundle ${label} feed ${r.feed}: ${r.status}, ${r.records} record(s)${r.error ? `: ${r.error}` : ''}`);
      return out;
    });
  }

  async importBundle(name: string, triggeredBy: string): Promise<ImportOutcome[]> {
    const cfg = vulnConfig();
    let path: string;
    try {
      path = bundlePath(cfg.bundleDir, name);
    } catch (err) {
      throw new BadRequestException((err as Error).message);
    }
    if (!listBundles(cfg.bundleDir).some((b) => b.name === name)) throw new NotFoundException(`no bundle ${name} in the bundle directory`);
    return this.importBundleAt(path, name, triggeredBy);
  }

  /** Admin action: start an import in the background; progress is in GET feeds. */
  async requestImport(m: EntityManager, tenantId: string, actor: string, body: { feeds?: unknown; bundle?: unknown }) {
    const bundle = str(body?.bundle, 128);
    let feeds: Feed[] = FEEDS;
    if (Array.isArray(body?.feeds) && body.feeds.length) {
      const bad = body.feeds.filter((f) => !FEEDS.includes(f as Feed));
      if (bad.length) throw new BadRequestException(`unknown feed(s): ${bad.join(', ')}; known: ${FEEDS.join(', ')}`);
      feeds = body.feeds as Feed[];
    }
    const cfg = vulnConfig();
    if (bundle) {
      try { bundlePath(cfg.bundleDir, bundle); } catch (err) { throw new BadRequestException((err as Error).message); }
      if (!listBundles(cfg.bundleDir).some((b) => b.name === bundle)) throw new NotFoundException(`no bundle ${bundle} in the bundle directory`);
    } else if (!cfg.online) {
      throw new BadRequestException('online feed downloads are switched off on this server (VULN_FEED_ONLINE=false); import an offline bundle instead');
    }
    if (this.importing) throw new ConflictException('a vulnerability feed import is already running');
    await this.audit.append(m, {
      tenantId, actor, action: 'vulnerability.feed_import_requested', targetType: 'vulnerability_feed', targetId: bundle ? `bundle:${bundle}` : feeds.join(','),
      payload: bundle ? { bundle } : { feeds },
    });
    const by = `user:${actor}`;
    const job = bundle ? this.importBundle(bundle, by) : this.importOnline(feeds, by);
    job.catch((err) => this.logger.error(`import failed: ${(err as Error)?.message ?? err}`));
    return { started: true, mode: bundle ? 'bundle' : 'online', feeds: bundle ? undefined : feeds, bundle: bundle || undefined };
  }

  /** Scheduled: online import when due, and new bundles when auto-import is on. */
  @Cron('0 7 * * * *')
  async scheduledImport(): Promise<void> {
    const cfg = vulnConfig();
    if (this.importing || this.stopped) return;
    try {
      if (cfg.bundleDir && cfg.bundleAuto) {
        const seen = new Set<string>((await this.ds.query(`SELECT DISTINCT source FROM vuln_feed_import WHERE mode = 'bundle'`)).map((r: any) => String(r.source)));
        for (const b of listBundles(cfg.bundleDir)) {
          if ([...seen].some((s) => s === `bundle: ${b.name}` || s.startsWith(`bundle: ${b.name} (`))) continue;
          await this.importBundle(b.name, 'schedule');
        }
      }
      if (!cfg.online) return;
      const [r] = await this.ds.query(`SELECT max(started_at) AS at FROM vuln_feed_import WHERE mode = 'online' AND triggered_by = 'schedule'`);
      if (r?.at && Date.now() - new Date(r.at).getTime() < cfg.intervalHours * 3600_000) return;
      await this.importOnline(FEEDS, 'schedule');
    } catch (err) {
      this.logger.error(`scheduled import: ${(err as Error)?.message ?? err}`);
    }
  }

  /** The matcher loop: every 30 s, devices whose inventory, feeds or assessment changed. */
  @Interval(30_000)
  async scheduledMatch(): Promise<void> {
    if (this.matching || this.stopped || !vulnConfig().matchEnabled) return;
    this.matching = true;
    try {
      await this.matcher.runOnce();
    } catch (err) {
      this.logger.error(`matcher: ${(err as Error)?.message ?? err}`);
    } finally {
      this.matching = false;
    }
  }

  // ── Read APIs (tenant-bound manager from the request) ──────────────────────

  async feedStatus() {
    const cfg = vulnConfig();
    const rows: any[] = await this.ds.query(
      `SELECT DISTINCT ON (feed) feed, id, mode, source, status, started_at, finished_at, files, records, error, triggered_by
         FROM vuln_feed_import ORDER BY feed, id DESC`);
    const ok: any[] = await this.ds.query(
      `SELECT DISTINCT ON (feed) feed, id, mode, source, started_at, finished_at, records, files
         FROM vuln_feed_import WHERE status = 'succeeded' ORDER BY feed, id DESC`);
    const counts: any = (await this.ds.query(
      `SELECT (SELECT count(*) FROM vuln_cve) AS nvd, (SELECT count(*) FROM vuln_osv_affected) AS osv,
              (SELECT count(*) FROM vuln_msrc_fix) AS msrc, (SELECT count(*) FROM vuln_kev) AS kev,
              (SELECT count(*) FROM vuln_epss) AS epss`))[0];
    const now = Date.now();
    const feeds = FEEDS.map((feed) => {
      const last = rows.find((r) => r.feed === feed);
      const good = ok.find((r) => r.feed === feed);
      const ageHours = good?.finished_at ? Math.round((now - new Date(good.finished_at).getTime()) / 3600_000 * 10) / 10 : null;
      let state: 'fresh' | 'stale' | 'missing' | 'failing' | 'running';
      if (last?.status === 'running') state = 'running';
      else if (!good) state = last?.status === 'failed' ? 'failing' : 'missing';
      else if (last && last.status === 'failed' && last.id > good.id) state = ageHours! > cfg.stale[feed] ? 'stale' : 'failing';
      else state = ageHours! > cfg.stale[feed] ? 'stale' : 'fresh';
      return {
        feed, state, stale_after_hours: cfg.stale[feed], age_hours: ageHours, rows: Number(counts?.[feed] ?? 0),
        last_success: good ? { id: Number(good.id), mode: good.mode, source: good.source, finished_at: good.finished_at, records: good.records, files: good.files } : null,
        last_attempt: last ? { id: Number(last.id), mode: last.mode, source: last.source, status: last.status, started_at: last.started_at,
          finished_at: last.finished_at, error: last.error, triggered_by: last.triggered_by } : null,
      };
    });
    return {
      feeds,
      all_fresh: feeds.every((f) => f.state === 'fresh'),
      online_enabled: cfg.online,
      schedule: cfg.online ? `online import every ${cfg.intervalHours} h` : 'online import switched off',
      bundle_dir_configured: !!cfg.bundleDir,
      bundle_auto_import: cfg.bundleAuto,
      bundles: listBundles(cfg.bundleDir),
      importing: this.importing,
    };
  }

  async summary(m: EntityManager, tenantId: string) {
    const [open] = await m.query(
      `SELECT count(*) FILTER (WHERE state = 'open') AS total,
              ${SEVERITIES.map((s) => `count(*) FILTER (WHERE state = 'open' AND severity = '${s}') AS "${s}"`).join(', ')},
              count(*) FILTER (WHERE state = 'open' AND kev) AS kev_open,
              count(*) FILTER (WHERE state = 'accepted') AS accepted,
              count(*) FILTER (WHERE state = 'fixed' AND fixed_at > now() - interval '30 days') AS fixed_30d,
              count(DISTINCT device_id) FILTER (WHERE state = 'open') AS devices_affected,
              count(DISTINCT vuln_id) FILTER (WHERE state = 'open') AS distinct_vulns,
              count(*) FILTER (WHERE state = 'open' AND unmatched_since IS NOT NULL) AS open_unmatched
         FROM vuln_finding WHERE tenant_id = $1`, [tenantId]);
    const [cov] = await m.query(
      `SELECT (SELECT count(*) FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked') AS enrolled,
              count(*) AS with_inventory,
              count(*) FILTER (WHERE matched_at IS NOT NULL AND matched_snapshot_id = snapshot_id) AS matched,
              count(*) FILTER (WHERE NOT complete) AS incomplete,
              count(*) FILTER (WHERE collected_at < now() - interval '3 days') AS stale_inventory,
              count(*) FILTER (WHERE match_error IS NOT NULL) AS match_errors,
              max(collected_at) AS last_inventory_at
         FROM vuln_device_inventory WHERE tenant_id = $1`, [tenantId]);
    const n = (v: unknown) => Number(v ?? 0);
    const feeds = await this.feedStatus();
    return {
      findings: {
        open: Object.fromEntries([...SEVERITIES, 'total'].map((s) => [s, n(open?.[s])])),
        kev_open: n(open?.kev_open), accepted: n(open?.accepted), fixed_30d: n(open?.fixed_30d),
        devices_affected: n(open?.devices_affected), distinct_vulns: n(open?.distinct_vulns), open_unmatched: n(open?.open_unmatched),
      },
      coverage: {
        devices_enrolled: n(cov?.enrolled), devices_with_inventory: n(cov?.with_inventory), devices_matched: n(cov?.matched),
        devices_incomplete_inventory: n(cov?.incomplete), devices_stale_inventory: n(cov?.stale_inventory),
        devices_match_errors: n(cov?.match_errors), last_inventory_at: cov?.last_inventory_at ?? null,
      },
      feeds: feeds.feeds.map((f) => ({ feed: f.feed, state: f.state, age_hours: f.age_hours, rows: f.rows })),
      feeds_all_fresh: feeds.all_fresh,
    };
  }

  async findings(m: EntityManager, tenantId: string, q: Q) {
    const where = ['tenant_id = $1'];
    const params: unknown[] = [tenantId];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replace('?', `$${params.length}`)); };
    const state = str(q.state, 20) || 'open';
    if (state !== 'all') {
      if (!STATES.includes(state)) throw new BadRequestException(`state must be one of ${STATES.join(', ')} or all`);
      add('state = ?', state);
    }
    const sev = str(q.severity, 20);
    if (sev) {
      if (!SEVERITIES.includes(sev)) throw new BadRequestException(`severity must be one of ${SEVERITIES.join(', ')}`);
      add('severity = ?', sev);
    }
    if (q.kev === 'true') where.push('kev');
    const dev = str(q.device_id, 256);
    if (dev) add('device_id = ?', dev);
    const conf = str(q.confidence, 10);
    if (conf) add('confidence = ?', conf);
    const src = str(q.match_source, 20);
    if (src) add('match_source = ?', src);
    const comp = str(q.component, 512);
    if (comp) add('component = ?', comp);
    const text = str(q.q, 200);
    if (text) add(`(vuln_id ILIKE ? OR component ILIKE $${params.length} OR hostname ILIKE $${params.length} OR device_id ILIKE $${params.length})`,
      `%${text.replace(/[%_\\]/g, '\\$&')}%`);
    const limit = int(q.limit, 100, 1, 500);
    const offset = int(q.offset, 0, 0, 1_000_000);
    const [{ total }] = await m.query(`SELECT count(*) AS total FROM vuln_finding WHERE ${where.join(' AND ')}`, params);
    const items = await m.query(
      `SELECT * FROM vuln_finding WHERE ${where.join(' AND ')}
        ORDER BY kev DESC, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'none' THEN 5 ELSE 4 END,
                 cvss_score DESC NULLS LAST, last_seen_at DESC, id
        LIMIT ${limit} OFFSET ${offset}`, params);
    return { total: Number(total), limit, offset, items: items.map(view) };
  }

  async topSoftware(m: EntityManager, tenantId: string, q: Q) {
    const limit = int(q.limit, 10, 1, 100);
    const rows = await m.query(
      `SELECT component, component_source,
              count(DISTINCT device_id) AS devices, count(DISTINCT vuln_id) AS vulns, count(*) AS findings,
              count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high,
              count(*) FILTER (WHERE kev) AS kev, max(cvss_score) AS max_cvss,
              (array_agg(fixed_version ORDER BY fixed_version DESC NULLS LAST))[1] AS a_fixed_version,
              (array_agg(fixed_kb ORDER BY fixed_kb DESC NULLS LAST))[1] AS a_fixed_kb
         FROM vuln_finding WHERE tenant_id = $1 AND state = 'open'
        GROUP BY component, component_source
        ORDER BY count(*) FILTER (WHERE kev) DESC, count(*) FILTER (WHERE severity = 'critical') DESC,
                 count(*) FILTER (WHERE severity = 'high') DESC, count(DISTINCT device_id) DESC, component
        LIMIT ${limit}`, [tenantId]);
    return {
      items: rows.map((r: any) => ({
        component: r.component, component_source: r.component_source, devices: Number(r.devices), vulns: Number(r.vulns),
        findings: Number(r.findings), critical: Number(r.critical), high: Number(r.high), kev: Number(r.kev),
        max_cvss: r.max_cvss === null ? null : Number(r.max_cvss), example_fixed_version: r.a_fixed_version, example_fixed_kb: r.a_fixed_kb,
      })),
    };
  }

  async device(m: EntityManager, tenantId: string, deviceId: string, q: Q) {
    const id = str(deviceId, 256);
    const [inv] = await m.query(
      `SELECT device_id, hostname, agent_version, snapshot_id, collected_at, received_at, platform, os, row_count, complete, errors,
              matched_at, matched_snapshot_id, match_error FROM vuln_device_inventory WHERE tenant_id = $1 AND device_id = $2`, [tenantId, id]);
    const list = await this.findings(m, tenantId, { ...q, device_id: id, limit: q.limit ?? 500 });
    if (!inv && list.total === 0) {
      return { device_id: id, inventory: null, findings: list, note: 'This device has not sent a software inventory yet (agent inventory module, decision 14).' };
    }
    const { assessment } = await latestAssessment(m, tenantId, id);
    const packages: CatalogPackage[] = await m.query(
      `SELECT software_id, platform, product FROM agent_software_package WHERE tenant_id = $1`, [tenantId]);
    for (const f of list.items as any[]) f.remediation = remediationFor(f, assessment, packages, inv?.platform ?? null);
    return {
      device_id: id,
      inventory: inv ? { ...inv, current_match: !!inv.matched_at && inv.matched_snapshot_id === inv.snapshot_id } : null,
      patch_assessment: assessment ? { assessed_at: assessment.assessedAt, provider: assessment.provider, missing: assessment.updates.length } : null,
      findings: list,
    };
  }

  async accept(m: EntityManager, tenantId: string, actor: string, id: string, body: Q) {
    const reason = str(body?.reason, 2048);
    if (reason.length < 5) throw new BadRequestException('a reason (at least 5 characters) is required to accept a vulnerability');
    let until: Date | null = null;
    if (body?.until !== undefined && body?.until !== null && body?.until !== '') {
      until = new Date(String(body.until));
      if (Number.isNaN(until.getTime()) || until.getTime() < Date.now()) throw new BadRequestException('until must be a future date');
    }
    const [f] = await m.query(`SELECT id, state, device_id, vuln_id FROM vuln_finding WHERE tenant_id = $1 AND id::text = $2`, [tenantId, id]);
    if (!f) throw new NotFoundException('no such finding');
    if (f.state !== 'open') throw new ConflictException(`only open findings can be accepted (this one is ${f.state})`);
    await m.query(
      `UPDATE vuln_finding SET state = 'accepted', accepted_at = now(), accepted_by = $3, accepted_reason = $4, accepted_until = $5, updated_at = now()
        WHERE tenant_id = $1 AND id = $2`, [tenantId, f.id, actor, reason, until]);
    await this.audit.append(m, { tenantId, actor, action: 'vulnerability.finding_accepted', targetType: 'vuln_finding', targetId: f.id,
      payload: { device_id: f.device_id, vuln_id: f.vuln_id, reason, until } });
    return { id: f.id, state: 'accepted' };
  }

  async reopen(m: EntityManager, tenantId: string, actor: string, id: string) {
    const [f] = await m.query(`SELECT id, state, device_id, vuln_id FROM vuln_finding WHERE tenant_id = $1 AND id::text = $2`, [tenantId, id]);
    if (!f) throw new NotFoundException('no such finding');
    if (f.state !== 'accepted') throw new ConflictException(`only accepted findings can be reopened (this one is ${f.state})`);
    await m.query(`UPDATE vuln_finding SET state = 'open', updated_at = now() WHERE tenant_id = $1 AND id = $2`, [tenantId, f.id]);
    await this.audit.append(m, { tenantId, actor, action: 'vulnerability.finding_reopened', targetType: 'vuln_finding', targetId: f.id,
      payload: { device_id: f.device_id, vuln_id: f.vuln_id } });
    return { id: f.id, state: 'open' };
  }

  async rematch(m: EntityManager, tenantId: string, actor: string) {
    const r = await m.query(`UPDATE vuln_device_inventory SET matched_feed_generation = 0 WHERE tenant_id = $1`, [tenantId]);
    await this.audit.append(m, { tenantId, actor, action: 'vulnerability.rematch_requested', targetType: 'tenant', targetId: tenantId });
    return { queued: Array.isArray(r) ? Number(r[1] ?? 0) : 0 };
  }
}

const dateOnly = (d: unknown) => (d instanceof Date
  ? `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}` : (d ?? null));

/** API shape of one finding. */
export function view(f: any) {
  return {
    id: f.id, device_id: f.device_id, hostname: f.hostname, vuln_id: f.vuln_id, cve_id: f.cve_id, advisory: f.advisory_id,
    component: f.component, component_source: f.component_source, installed_version: f.installed_version,
    fixed_version: f.fixed_version, fixed_kb: f.fixed_kb, match_source: f.match_source, confidence: f.confidence,
    severity: f.severity, cvss: f.cvss_score === null || f.cvss_score === undefined ? null : { score: Number(f.cvss_score), version: f.cvss_version, vector: f.cvss_vector },
    kev: f.kev, kev_due_date: dateOnly(f.kev_due_date), summary: f.summary, state: f.state,
    first_seen_at: f.first_seen_at, last_seen_at: f.last_seen_at, fixed_at: f.fixed_at, fixed_evidence: f.fixed_evidence,
    reopened_at: f.reopened_at, unmatched_since: f.unmatched_since,
    accepted: f.state === 'accepted' || f.accepted_at ? { at: f.accepted_at, by: f.accepted_by, reason: f.accepted_reason, until: f.accepted_until } : null,
    evidence: f.evidence,
  };
}
