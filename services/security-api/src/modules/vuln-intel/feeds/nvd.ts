/**
 * NVD CVE API 2.0 / JSON 2.0 feed records -> vuln_cve and vuln_cpe_match rows.
 *
 * CVSS: the Primary metric (NVD's own) of each version, else the first one.
 * CPE criteria: only `vulnerable: true` application CPEs (part `a`); OS
 * (`o`) and hardware (`h`) criteria are not used for agent matching
 * (Windows OS matching uses the Microsoft data). The `running on` platform
 * nodes of AND configurations are therefore ignored, which can only widen a
 * match for an application that is installed; matches from NVD are recorded
 * with medium confidence.
 */
export interface CveRow {
  cve_id: string;
  published_at: string | null;
  modified_at: string | null;
  status: string | null;
  description: string | null;
  cvss_v3_score: number | null;
  cvss_v3_vector: string | null;
  cvss_v3_severity: string | null;
  cvss_v4_score: number | null;
  cvss_v4_vector: string | null;
  cvss_v4_severity: string | null;
}

export interface CpeRow {
  cve_id: string;
  part: string;
  vendor: string;
  product: string;
  version: string;
  update_field: string;
  target_sw: string;
  start_including: string | null;
  start_excluding: string | null;
  end_including: string | null;
  end_excluding: string | null;
  criteria: string;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

/** Split a CPE 2.3 formatted string on unescaped colons and unescape `\x`. */
export function parseCpe23(cpe: string): string[] | null {
  if (typeof cpe !== 'string' || !cpe.startsWith('cpe:2.3:')) return null;
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < cpe.length; i++) {
    const c = cpe[i];
    if (c === '\\' && i + 1 < cpe.length) {
      cur += cpe[++i];
    } else if (c === ':') {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  out.push(cur);
  return out.length === 13 ? out : null;
}

function metric(list: any): { score: number | null; vector: string | null; severity: string | null } {
  const arr = Array.isArray(list) ? list : [];
  const m = arr.find((x: any) => x?.type === 'Primary') ?? arr[0];
  const d = m?.cvssData;
  if (!d) return { score: null, vector: null, severity: null };
  const score = Number(d.baseScore);
  return {
    score: Number.isFinite(score) ? score : null,
    vector: typeof d.vectorString === 'string' ? d.vectorString.slice(0, 256) : null,
    severity: typeof (d.baseSeverity ?? m.baseSeverity) === 'string' ? String(d.baseSeverity ?? m.baseSeverity).toLowerCase() : null,
  };
}

const str = (v: unknown) => (typeof v === 'string' && v ? v.slice(0, 256) : null);

export function parseNvdItem(item: any): { cve: CveRow; cpes: CpeRow[]; rejected: boolean } | null {
  const c = item?.cve ?? item;
  if (!c || typeof c.id !== 'string' || !CVE_RE.test(c.id)) return null;
  const status = typeof c.vulnStatus === 'string' ? c.vulnStatus : null;
  const rejected = status === 'Rejected';
  const desc = (Array.isArray(c.descriptions) ? c.descriptions : []).find((d: any) => d?.lang === 'en')?.value;
  const v3 = metric(c.metrics?.cvssMetricV31?.length ? c.metrics.cvssMetricV31 : c.metrics?.cvssMetricV30);
  const v4 = metric(c.metrics?.cvssMetricV40);
  const cve: CveRow = {
    cve_id: c.id,
    published_at: typeof c.published === 'string' ? new Date(c.published + (/Z|[+-]\d\d:?\d\d$/.test(c.published) ? '' : 'Z')).toISOString() : null,
    modified_at: typeof c.lastModified === 'string' ? new Date(c.lastModified + (/Z|[+-]\d\d:?\d\d$/.test(c.lastModified) ? '' : 'Z')).toISOString() : null,
    status,
    description: typeof desc === 'string' ? desc.slice(0, 4000) : null,
    cvss_v3_score: v3.score, cvss_v3_vector: v3.vector, cvss_v3_severity: v3.severity,
    cvss_v4_score: v4.score, cvss_v4_vector: v4.vector, cvss_v4_severity: v4.severity,
  };
  const cpes: CpeRow[] = [];
  const seen = new Set<string>();
  const walk = (node: any) => {
    if (!node || node.negate === true) return;
    for (const m of Array.isArray(node.cpeMatch) ? node.cpeMatch : []) {
      if (m?.vulnerable !== true) continue;
      const f = parseCpe23(m.criteria);
      if (!f || f[2] !== 'a') continue;
      const row: CpeRow = {
        cve_id: c.id, part: f[2], vendor: f[3].toLowerCase(), product: f[4].toLowerCase(),
        version: f[5] || '*', update_field: f[6] || '*', target_sw: (f[10] || '*').toLowerCase(),
        start_including: str(m.versionStartIncluding), start_excluding: str(m.versionStartExcluding),
        end_including: str(m.versionEndIncluding), end_excluding: str(m.versionEndExcluding),
        criteria: String(m.criteria).slice(0, 512),
      };
      const k = JSON.stringify(row);
      if (!seen.has(k)) { seen.add(k); cpes.push(row); }
    }
    for (const child of Array.isArray(node.children) ? node.children : []) walk(child);
  };
  for (const conf of Array.isArray(c.configurations) ? c.configurations : []) {
    for (const node of Array.isArray(conf?.nodes) ? conf.nodes : []) walk(node);
  }
  return { cve, cpes: rejected ? [] : cpes, rejected };
}

/** The `vulnerabilities` array of an NVD 2.0 document (API page or yearly feed). */
export function nvdItems(doc: any): any[] {
  if (Array.isArray(doc?.vulnerabilities)) return doc.vulnerabilities;
  throw new Error('not an NVD CVE 2.0 document (no vulnerabilities array)');
}

/** NVD .meta files: `sha256:<hex>` of the uncompressed JSON. */
export function parseNvdMeta(meta: string): { sha256: string | null; size: number | null; lastModified: string | null } {
  const get = (k: string) => meta.split(/\r?\n/).find((l) => l.toLowerCase().startsWith(`${k.toLowerCase()}:`))?.slice(k.length + 1).trim() ?? null;
  const sha = get('sha256');
  const size = get('size');
  return { sha256: sha && /^[0-9a-fA-F]{64}$/.test(sha) ? sha.toLowerCase() : null, size: size ? Number(size) : null, lastModified: get('lastModifiedDate') };
}
