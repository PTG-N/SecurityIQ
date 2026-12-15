/** CISA Known Exploited Vulnerabilities catalogue (JSON) -> vuln_kev rows. */
export interface KevRow {
  cve_id: string;
  vendor: string | null;
  product: string | null;
  name: string | null;
  date_added: string | null;
  due_date: string | null;
  ransomware: string | null;
  required_action: string | null;
}

const date = (v: unknown) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);
const s = (v: unknown, n = 512) => (typeof v === 'string' && v ? v.slice(0, n) : null);

export function parseKev(doc: any): { version: string | null; rows: KevRow[] } {
  if (!Array.isArray(doc?.vulnerabilities)) throw new Error('not a CISA KEV catalogue (no vulnerabilities array)');
  const rows = new Map<string, KevRow>();
  for (const v of doc.vulnerabilities) {
    if (typeof v?.cveID !== 'string' || !/^CVE-\d{4}-\d{4,}$/.test(v.cveID)) continue;
    rows.set(v.cveID, {
      cve_id: v.cveID, vendor: s(v.vendorProject, 256), product: s(v.product, 256), name: s(v.vulnerabilityName),
      date_added: date(v.dateAdded), due_date: date(v.dueDate), ransomware: s(v.knownRansomwareCampaignUse, 32),
      required_action: s(v.requiredAction, 1024),
    });
  }
  return { version: s(doc.catalogVersion, 64), rows: [...rows.values()] };
}
