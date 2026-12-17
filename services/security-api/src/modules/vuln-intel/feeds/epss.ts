/**
 * FIRST EPSS daily scores (CSV, optionally gzip) -> vuln_epss rows.
 *
 * Format: an optional comment line `#model_version:...,score_date:YYYY-MM-DDT...`,
 * then the header `cve,epss,percentile`, then one row per CVE. Rows that do
 * not parse are skipped; a file with no valid row is refused.
 */
import { gunzipSync } from 'node:zlib';

export interface EpssRow { cve_id: string; epss: number; percentile: number; score_date: string | null }

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const MAX_BYTES = 512 * 1024 * 1024;

export function parseEpss(data: Buffer): { modelVersion: string | null; scoreDate: string | null; rows: EpssRow[] } {
  let buf = data;
  if (buf[0] === 0x1f && buf[1] === 0x8b) buf = gunzipSync(buf, { maxOutputLength: MAX_BYTES });
  const text = buf.toString('utf8');
  let modelVersion: string | null = null;
  let scoreDate: string | null = null;
  let header: string[] | null = null;
  const rows = new Map<string, EpssRow>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      const mv = line.match(/model_version:([^,]+)/);
      const sd = line.match(/score_date:(\d{4}-\d{2}-\d{2})/);
      if (mv) modelVersion = mv[1].slice(0, 64);
      if (sd) scoreDate = sd[1];
      continue;
    }
    const cols = line.split(',');
    if (!header) {
      header = cols.map((c) => c.trim().toLowerCase());
      if (!header.includes('cve') || !header.includes('epss')) throw new Error('not an EPSS CSV (no cve,epss header)');
      continue;
    }
    const get = (name: string) => cols[header!.indexOf(name)]?.trim();
    const cve = get('cve');
    const epss = Number(get('epss'));
    const pct = Number(get('percentile') ?? 'NaN');
    if (!cve || !CVE_RE.test(cve) || !Number.isFinite(epss) || epss < 0 || epss > 1) continue;
    rows.set(cve, { cve_id: cve, epss, percentile: Number.isFinite(pct) && pct >= 0 && pct <= 1 ? pct : 0, score_date: scoreDate });
  }
  if (!header) throw new Error('not an EPSS CSV (empty)');
  return { modelVersion, scoreDate, rows: [...rows.values()] };
}
