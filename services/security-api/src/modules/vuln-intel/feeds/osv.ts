/**
 * OSV (https://ossf.github.io/osv-schema/) records -> vuln_osv_affected rows.
 *
 * One row per affected package and ECOSYSTEM/SEMVER interval:
 * `introduced` (absent or "0" = from the beginning) up to `fixed`
 * (exclusive) or `last_affected` (inclusive); an interval with neither is
 * open ("no fix yet"). GIT ranges are ignored (they name commits, not
 * package versions). An affected entry with only an explicit `versions`
 * list becomes one row with `versions`.
 *
 * CVE ids come from the id itself, `aliases`, and `upstream` (Debian and
 * Ubuntu records name the CVE there). Withdrawn records produce no rows.
 */
import { cvss3BaseScore } from './cvss';

export interface OsvRow {
  osv_id: string;
  ecosystem: string;
  package: string;
  introduced: string | null;
  fixed: string | null;
  last_affected: string | null;
  versions: string[] | null;
  cve_ids: string[];
  summary: string | null;
  severity_label: string | null;
  cvss_v3_vector: string | null;
  cvss_v3_score: number | null;
  cvss_v4_vector: string | null;
  modified_at: string | null;
  published_at: string | null;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const MAX_TEXT = 2000;

const text = (v: unknown, max = 512): string | null => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
const time = (v: unknown): string | null => (typeof v === 'string' && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);

export interface OsvParse {
  id: string;
  withdrawn: boolean;
  rows: OsvRow[];
}

export function parseOsvRecord(rec: any): OsvParse | null {
  if (!rec || typeof rec !== 'object' || typeof rec.id !== 'string' || !rec.id.trim()) return null;
  const id = rec.id.trim().slice(0, 256);
  const withdrawn = typeof rec.withdrawn === 'string' && !Number.isNaN(Date.parse(rec.withdrawn));
  if (withdrawn) return { id, withdrawn, rows: [] };
  const cves = new Set<string>();
  for (const c of [id, ...(Array.isArray(rec.aliases) ? rec.aliases : []), ...(Array.isArray(rec.upstream) ? rec.upstream : [])]) {
    if (typeof c === 'string' && CVE_RE.test(c.trim())) cves.add(c.trim());
  }
  let v3: string | null = null;
  let v4: string | null = null;
  let label: string | null = null;
  const sev = (list: any) => {
    for (const s of Array.isArray(list) ? list : []) {
      const score = text(s?.score, 256);
      if (!score) continue;
      if (s.type === 'CVSS_V3' && !v3) v3 = score;
      else if (s.type === 'CVSS_V4' && !v4) v4 = score;
      else if (!label && s.type && !String(s.type).startsWith('CVSS')) label = score; // e.g. {"type": "Ubuntu", "score": "medium"}
    }
  };
  sev(rec.severity);
  const summary = text(rec.summary, MAX_TEXT) ?? text(rec.details, MAX_TEXT);
  const rows: OsvRow[] = [];
  for (const a of Array.isArray(rec.affected) ? rec.affected : []) {
    const eco = text(a?.package?.ecosystem, 128);
    const name = text(a?.package?.name, 256);
    if (!eco || !name) continue;
    sev(a.severity);
    const dbSev = a?.ecosystem_specific?.severity ?? a?.database_specific?.severity ?? rec?.database_specific?.severity;
    if (!label && typeof dbSev === 'string') label = dbSev.slice(0, 32);
    const base = {
      osv_id: id, ecosystem: eco, package: name, cve_ids: [...cves].sort(), summary,
      modified_at: time(rec.modified), published_at: time(rec.published),
    };
    let ranged = false;
    for (const r of Array.isArray(a.ranges) ? a.ranges : []) {
      if (r?.type !== 'ECOSYSTEM' && r?.type !== 'SEMVER') continue;
      ranged = true;
      let open: string | null | undefined;
      for (const ev of Array.isArray(r.events) ? r.events : []) {
        if (typeof ev?.introduced === 'string') {
          if (open !== undefined) rows.push({ ...base, introduced: open, fixed: null, last_affected: null, versions: null } as OsvRow);
          open = ev.introduced === '0' ? null : ev.introduced.slice(0, 256);
        } else if (typeof ev?.fixed === 'string' && open !== undefined) {
          rows.push({ ...base, introduced: open, fixed: ev.fixed.slice(0, 256), last_affected: null, versions: null } as OsvRow);
          open = undefined;
        } else if (typeof ev?.last_affected === 'string' && open !== undefined) {
          rows.push({ ...base, introduced: open, fixed: null, last_affected: ev.last_affected.slice(0, 256), versions: null } as OsvRow);
          open = undefined;
        } else if (typeof ev?.limit === 'string' && open !== undefined) {
          rows.push({ ...base, introduced: open, fixed: ev.limit.slice(0, 256), last_affected: null, versions: null } as OsvRow);
          open = undefined;
        }
      }
      if (open !== undefined) rows.push({ ...base, introduced: open, fixed: null, last_affected: null, versions: null } as OsvRow);
    }
    if (!ranged && Array.isArray(a.versions) && a.versions.length) {
      const versions = a.versions.filter((v: unknown) => typeof v === 'string').slice(0, 1000).map((v: string) => v.slice(0, 256));
      if (versions.length) rows.push({ ...base, introduced: null, fixed: null, last_affected: null, versions } as OsvRow);
    }
  }
  const score = v3 ? cvss3BaseScore(v3) : null;
  for (const r of rows) {
    r.severity_label = label;
    r.cvss_v3_vector = v3;
    r.cvss_v3_score = score;
    r.cvss_v4_vector = v4;
  }
  return { id, withdrawn, rows };
}
