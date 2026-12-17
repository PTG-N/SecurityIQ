/**
 * Loads verified feed files into the global vulnerability tables.
 *
 * One `vuln_feed_import` row per feed per run records the mode (online or
 * bundle), the source, each file with its SHA-256 and how it was verified,
 * the record count and the outcome. Each file is loaded in its own
 * transaction; a file that fails rolls back alone and fails the import of
 * its feed (the rows already committed by earlier files stay: they were
 * verified and are complete per file).
 *
 * - osv: `full` files (all.zip exports) replace every row previously
 *   loaded from the same file name; `delta` files replace the records they
 *   contain. Withdrawn records are removed.
 * - nvd: CVE rows are upserted and their CPE criteria replaced; rejected
 *   CVEs are removed.
 * - msrc: each monthly document replaces its release's rows.
 * - kev: the catalogue replaces the table.
 */
import { DataSource, EntityManager } from 'typeorm';
import { gunzipSync } from 'node:zlib';
import { FeedFile, Feed, FEEDS, MAX_FILE_BYTES, readBundle } from './sources';
import { parseOsvRecord, OsvRow } from './osv';
import { nvdItems, parseNvdItem, CpeRow, CveRow } from './nvd';
import { parseMsrcDocument } from './msrc';
import { parseKev } from './kev';
import { parseEpss } from './epss';
import { readZip } from './zip';

const CHUNK = 500;

export async function insertRows(m: EntityManager, table: string, columns: string[], rows: Record<string, unknown>[], casts: Record<string, string> = {}) {
  for (let i = 0; i < rows.length; i += CHUNK) {
    const chunk = rows.slice(i, i + CHUNK);
    const params: unknown[] = [];
    const tuples = chunk.map((r) => `(${columns.map((c) => {
      const v = r[c];
      params.push(v === undefined ? null : v);
      return `$${params.length}${casts[c] ?? ''}`;
    }).join(', ')})`);
    // Table and column names are fixed in this file; only values are parameters.
    await m.query(`INSERT INTO ${table} (${columns.join(', ')}) VALUES ${tuples.join(', ')}`, params);
  }
}

const OSV_COLUMNS = ['osv_id', 'feed_file', 'ecosystem', 'package', 'introduced', 'fixed', 'last_affected', 'versions', 'cve_ids',
  'summary', 'severity_label', 'cvss_v3_vector', 'cvss_v3_score', 'cvss_v4_vector', 'modified_at', 'published_at', 'import_id'];
const CVE_COLUMNS = ['cve_id', 'published_at', 'modified_at', 'status', 'description', 'cvss_v3_score', 'cvss_v3_vector',
  'cvss_v3_severity', 'cvss_v4_score', 'cvss_v4_vector', 'cvss_v4_severity', 'import_id'];
const CPE_COLUMNS = ['cve_id', 'part', 'vendor', 'product', 'version', 'update_field', 'target_sw', 'start_including',
  'start_excluding', 'end_including', 'end_excluding', 'criteria', 'import_id'];
const MSRC_COLUMNS = ['release_id', 'cve_id', 'title', 'product_id', 'product_name', 'kb', 'fixed_build', 'supersedes',
  'severity', 'cvss_score', 'cvss_vector', 'import_id'];
const EPSS_COLUMNS = ['cve_id', 'epss', 'percentile', 'score_date', 'import_id'];
const KEV_COLUMNS = ['cve_id', 'vendor', 'product', 'name', 'date_added', 'due_date', 'ransomware', 'required_action', 'import_id'];

/** Records (OSV objects) in an OSV file: a zip of JSON files, a JSON array, {vulns: [...]}, or one record. */
export function osvRecords(file: FeedFile): any[] {
  if (file.name.endsWith('.zip') || file.data.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
    return readZip(file.data).filter((e) => e.name.endsWith('.json')).map((e) => JSON.parse(e.data().toString('utf8')));
  }
  const doc = JSON.parse(file.data.toString('utf8'));
  if (Array.isArray(doc)) return doc;
  if (Array.isArray(doc?.vulns)) return doc.vulns;
  return [doc];
}

function jsonOf(file: FeedFile): any {
  let data = file.data;
  if (data[0] === 0x1f && data[1] === 0x8b) data = gunzipSync(data, { maxOutputLength: MAX_FILE_BYTES });
  return JSON.parse(data.toString('utf8'));
}

export class FeedLoader {
  constructor(private readonly ds: DataSource) {}

  /** Load one file; returns the number of records (advisories, CVEs, documents rows, KEV entries) loaded. */
  async load(file: FeedFile, importId: number): Promise<number> {
    switch (file.feed) {
      case 'osv': return this.loadOsv(file, importId);
      case 'nvd': return this.loadNvd(file, importId);
      case 'msrc': return this.loadMsrc(file, importId);
      case 'kev': return this.loadKev(file, importId);
      case 'epss': return this.loadEpss(file, importId);
      default: throw new Error(`unknown feed ${(file as any).feed}`);
    }
  }

  private async loadOsv(file: FeedFile, importId: number): Promise<number> {
    const recs = osvRecords(file);
    const rows: OsvRow[] = [];
    const ids: string[] = [];
    let n = 0;
    for (const rec of recs) {
      const p = parseOsvRecord(rec);
      if (!p) continue;
      ids.push(p.id);
      rows.push(...p.rows);
      n++;
    }
    await this.ds.transaction(async (m) => {
      if (file.scope === 'full') await m.query('DELETE FROM vuln_osv_affected WHERE feed_file = $1', [file.name]);
      for (let i = 0; i < ids.length; i += 5000) await m.query('DELETE FROM vuln_osv_affected WHERE osv_id = ANY($1::text[])', [ids.slice(i, i + 5000)]);
      await insertRows(m, 'vuln_osv_affected', OSV_COLUMNS, rows.map((r) => ({ ...r, feed_file: file.name, import_id: importId })),
        { versions: '::text[]', cve_ids: '::text[]', modified_at: '::timestamptz', published_at: '::timestamptz' });
    });
    return n;
  }

  private async loadNvd(file: FeedFile, importId: number): Promise<number> {
    const items = nvdItems(jsonOf(file));
    const cves: CveRow[] = [];
    const cpes: CpeRow[] = [];
    const rejected: string[] = [];
    for (const it of items) {
      const p = parseNvdItem(it);
      if (!p) continue;
      if (p.rejected) { rejected.push(p.cve.cve_id); continue; }
      cves.push(p.cve);
      cpes.push(...p.cpes);
    }
    await this.ds.transaction(async (m) => {
      for (let i = 0; i < cves.length; i += CHUNK) {
        const chunk = cves.slice(i, i + CHUNK);
        await m.query('DELETE FROM vuln_cpe_match WHERE cve_id = ANY($1::text[])', [chunk.map((c) => c.cve_id)]);
        const params: unknown[] = [];
        const tuples = chunk.map((c) => `(${CVE_COLUMNS.map((col) => { params.push(col === 'import_id' ? importId : (c as any)[col] ?? null); return `$${params.length}`; }).join(', ')})`);
        await m.query(`INSERT INTO vuln_cve (${CVE_COLUMNS.join(', ')}) VALUES ${tuples.join(', ')}
          ON CONFLICT (cve_id) DO UPDATE SET ${CVE_COLUMNS.filter((c) => c !== 'cve_id').map((c) => `${c} = EXCLUDED.${c}`).join(', ')}, updated_at = now()`, params);
      }
      await insertRows(m, 'vuln_cpe_match', CPE_COLUMNS, cpes.map((c) => ({ ...c, import_id: importId })));
      if (rejected.length) {
        await m.query('DELETE FROM vuln_cpe_match WHERE cve_id = ANY($1::text[])', [rejected]);
        await m.query('DELETE FROM vuln_cve WHERE cve_id = ANY($1::text[])', [rejected]);
      }
    });
    return cves.length + rejected.length;
  }

  private async loadMsrc(file: FeedFile, importId: number): Promise<number> {
    const { releaseId, rows } = parseMsrcDocument(jsonOf(file));
    await this.ds.transaction(async (m) => {
      await m.query('DELETE FROM vuln_msrc_fix WHERE release_id = $1', [releaseId]);
      await insertRows(m, 'vuln_msrc_fix', MSRC_COLUMNS, rows.map((r) => ({ ...r, import_id: importId })));
    });
    return rows.length;
  }

  private async loadKev(file: FeedFile, importId: number): Promise<number> {
    const { rows } = parseKev(jsonOf(file));
    if (rows.length === 0) throw new Error('KEV catalogue is empty; refusing to clear the table');
    await this.ds.transaction(async (m) => {
      if (file.scope === 'full') await m.query('DELETE FROM vuln_kev');
      else await m.query('DELETE FROM vuln_kev WHERE cve_id = ANY($1::text[])', [rows.map((r) => r.cve_id)]);
      await insertRows(m, 'vuln_kev', KEV_COLUMNS, rows.map((r) => ({ ...r, import_id: importId })), { date_added: '::date', due_date: '::date' });
    });
    return rows.length;
  }

  /** EPSS (decision 15): a full file replaces the table; a delta replaces its CVEs. */
  private async loadEpss(file: FeedFile, importId: number): Promise<number> {
    const { rows } = parseEpss(file.data);
    if (rows.length === 0) throw new Error('EPSS file has no scores; refusing to clear the table');
    await this.ds.transaction(async (m) => {
      if (file.scope === 'full') await m.query('DELETE FROM vuln_epss');
      else {
        for (let i = 0; i < rows.length; i += 5000) {
          await m.query('DELETE FROM vuln_epss WHERE cve_id = ANY($1::text[])', [rows.slice(i, i + 5000).map((r) => r.cve_id)]);
        }
      }
      await insertRows(m, 'vuln_epss', EPSS_COLUMNS, rows.map((r) => ({ ...r, import_id: importId })), { score_date: '::date' });
    });
    return rows.length;
  }
}

export interface ImportOutcome {
  feed: Feed;
  importId: number;
  status: 'succeeded' | 'failed';
  records: number;
  files: { name: string; sha256: string; verified: string; bytes: number; records?: number; scope: string; source_url?: string; error?: string }[];
  error?: string;
}

/**
 * Record and run one feed's import. `acquire` produces the verified files
 * (download or bundle); its failure is recorded as the import's failure.
 */
export async function runFeedImport(
  ds: DataSource, feed: Feed, mode: 'online' | 'bundle', source: string, triggeredBy: string,
  acquire: () => Promise<FeedFile[]>,
): Promise<ImportOutcome> {
  const [{ id }] = await ds.query(
    `INSERT INTO vuln_feed_import (feed, mode, source, triggered_by) VALUES ($1, $2, $3, $4) RETURNING id`,
    [feed, mode, source.slice(0, 2048), triggeredBy.slice(0, 256)]);
  const importId = Number(id);
  const out: ImportOutcome = { feed, importId, status: 'succeeded', records: 0, files: [] };
  try {
    const files = await acquire();
    if (files.length === 0) throw new Error('no files to import');
    const loader = new FeedLoader(ds);
    for (const f of files) {
      const entry: ImportOutcome['files'][number] = { name: f.name, sha256: f.sha256, verified: f.verified, bytes: f.data.length, scope: f.scope, source_url: f.sourceUrl };
      out.files.push(entry);
      try {
        entry.records = await loader.load(f, importId);
        out.records += entry.records;
      } catch (err) {
        entry.error = String((err as Error)?.message ?? err).slice(0, 1000);
        throw new Error(`${f.name}: ${entry.error}`);
      }
    }
  } catch (err) {
    out.status = 'failed';
    out.error = String((err as Error)?.message ?? err).slice(0, 8000);
  }
  await ds.query(
    `UPDATE vuln_feed_import SET status = $2, finished_at = now(), files = $3::jsonb, records = $4, error = $5 WHERE id = $1`,
    [importId, out.status, JSON.stringify(out.files), out.records, out.error ?? null]);
  return out;
}

/**
 * Import an offline bundle: every file is checked against the manifest
 * first; a bundle that does not verify is refused as a whole and the
 * refusal is recorded against every feed.
 */
export async function importBundle(ds: DataSource, path: string, label: string, triggeredBy: string): Promise<ImportOutcome[]> {
  let files: FeedFile[];
  let sha: string | null = null;
  try {
    const b = readBundle(path);
    files = b.files;
    sha = b.bundleSha256;
  } catch (err) {
    const msg = (err as Error).message;
    const out: ImportOutcome[] = [];
    for (const feed of FEEDS) {
      out.push(await runFeedImport(ds, feed, 'bundle', `bundle: ${label}`, triggeredBy, async () => { throw new Error(`bundle refused: ${msg}`); }));
    }
    return out;
  }
  const out: ImportOutcome[] = [];
  for (const feed of FEEDS) {
    const mine = files.filter((f) => f.feed === feed);
    if (!mine.length) continue;
    out.push(await runFeedImport(ds, feed, 'bundle', `bundle: ${label}${sha ? ` (sha256 ${sha})` : ''}`, triggeredBy, async () => mine));
  }
  return out;
}
