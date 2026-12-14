/**
 * Microsoft Security Update Guide CVRF documents (api.msrc.microsoft.com
 * /cvrf/v3.0/cvrf/{yyyy-Mmm}, JSON) -> vuln_msrc_fix rows: one per CVE x
 * product x vendor-fix remediation, with the KB, the fixed build (Windows
 * cumulative updates: "10.0.<build>.<ubr>") and the CVE's MSRC rating and
 * CVSS for that product.
 */
export interface MsrcRow {
  release_id: string;
  cve_id: string;
  title: string | null;
  product_id: string;
  product_name: string;
  kb: string | null;
  fixed_build: string | null;
  supersedes: string | null;
  severity: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

function products(doc: any): Map<string, string> {
  const out = new Map<string, string>();
  const add = (p: any) => {
    if (p && typeof p.ProductID === 'string' && typeof p.Value === 'string') out.set(p.ProductID, p.Value.slice(0, 256));
  };
  for (const p of doc?.ProductTree?.FullProductName ?? []) add(p);
  const walk = (b: any) => {
    for (const x of Array.isArray(b) ? b : []) {
      for (const item of Array.isArray(x?.Items) ? x.Items : []) {
        if (item?.ProductID) add(item);
        if (item?.Items) walk([item]);
      }
    }
  };
  walk(doc?.ProductTree?.Branch);
  return out;
}

const ids = (v: any): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

export function parseMsrcDocument(doc: any): { releaseId: string; rows: MsrcRow[] } {
  const releaseId = doc?.DocumentTracking?.Identification?.ID?.Value;
  if (typeof releaseId !== 'string' || !releaseId) throw new Error('not an MSRC CVRF document (no DocumentTracking.Identification.ID)');
  const names = products(doc);
  const rows: MsrcRow[] = [];
  for (const v of Array.isArray(doc.Vulnerability) ? doc.Vulnerability : []) {
    const cve = typeof v?.CVE === 'string' ? v.CVE.trim() : '';
    if (!CVE_RE.test(cve)) continue;
    const severity = new Map<string, string>();
    for (const t of Array.isArray(v.Threats) ? v.Threats : []) {
      if (t?.Type === 3 && typeof t?.Description?.Value === 'string') for (const p of ids(t.ProductID)) severity.set(p, t.Description.Value.slice(0, 32));
    }
    const scores = new Map<string, { s: number; v: string | null }>();
    for (const s of Array.isArray(v.CVSSScoreSets) ? v.CVSSScoreSets : []) {
      const n = Number(s?.BaseScore);
      if (!Number.isFinite(n)) continue;
      for (const p of ids(s.ProductID)) scores.set(p, { s: n, v: typeof s.Vector === 'string' ? s.Vector.slice(0, 256) : null });
    }
    for (const r of Array.isArray(v.Remediations) ? v.Remediations : []) {
      if (r?.Type !== 2) continue; // 2 = Vendor Fix
      const d = String(r?.Description?.Value ?? '').trim();
      const kb = /^\d{4,10}$/.test(d) ? `KB${d}` : null;
      const fixed = typeof r.FixedBuild === 'string' && /^\d+(\.\d+){1,3}$/.test(r.FixedBuild.trim()) ? r.FixedBuild.trim() : null;
      if (!kb && !fixed) continue;
      const sup = String(r.Supercedence ?? '').trim();
      for (const p of ids(r.ProductID)) {
        rows.push({
          release_id: releaseId.slice(0, 32), cve_id: cve,
          title: typeof v?.Title?.Value === 'string' ? v.Title.Value.slice(0, 512) : null,
          product_id: p.slice(0, 32), product_name: names.get(p) ?? `product ${p}`,
          kb, fixed_build: fixed, supersedes: /^\d{4,10}$/.test(sup) ? `KB${sup}` : null,
          severity: severity.get(p) ?? null, cvss_score: scores.get(p)?.s ?? null, cvss_vector: scores.get(p)?.v ?? null,
        });
      }
    }
  }
  return { releaseId, rows };
}

/** The `value` list of /cvrf/v3.0/updates: ids and release dates. */
export function parseMsrcUpdates(doc: any): { id: string; releasedAt: string | null; url: string | null }[] {
  const list = Array.isArray(doc?.value) ? doc.value : [];
  return list.filter((x: any) => typeof x?.ID === 'string' && /^\d{4}-[A-Za-z]{3}$/.test(x.ID)).map((x: any) => ({
    id: x.ID,
    releasedAt: typeof x.CurrentReleaseDate === 'string' ? x.CurrentReleaseDate : null,
    url: typeof x.CvrfUrl === 'string' ? x.CvrfUrl : null,
  }));
}
