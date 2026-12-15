/**
 * Third-party applications (Windows Uninstall entries, macOS bundles)
 * against NVD CPE criteria. Medium confidence, and conservative:
 *
 * - The installed item must map to a CPE vendor:product, through the
 *   curated alias table (name/publisher or bundle id), or when its cleaned
 *   display name IS the CPE product and its publisher contains the CPE
 *   vendor.
 * - Both the installed version and the criterion's bounds must compare as
 *   dotted numbers; anything that does not compare is NOT a match.
 * - A criterion with neither an exact version nor a range ("every
 *   version") is not used, nor one with an update qualifier, nor one whose
 *   target software is another platform.
 */
import { compareGeneric } from '../versions/generic';
import { APP_ALIASES } from './app-aliases';
import { CVE_RE, DeviceInventory, Match, matchKey, mergeMatches, Row } from './types';

export interface CpeCriterion {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  update_field: string;
  target_sw: string;
  start_including: string | null;
  start_excluding: string | null;
  end_including: string | null;
  end_excluding: string | null;
}

const ARCH_WORDS = /\b(x64|x86|x86_64|amd64|arm64|64-bit|32-bit|64 bit|32 bit|win64|win32)\b/gi;

export function cleanName(name: string): string {
  return name.toLowerCase()
    .replace(/\([^)]*\)/g, ' ')
    .replace(ARCH_WORDS, ' ')
    .replace(/\b[a-z]{2}-[a-z]{2}\b/g, ' ') // locale (en-us)
    .replace(/\bv?\d+(\.\d+)+\b/g, ' ')
    .replace(/[^a-z0-9+.\- ]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function words(s: string): string[] {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(' ').filter((w) => w && !['inc', 'corp', 'corporation', 'ltd', 'llc', 'gmbh', 'co', 'the', 'limited', 'foundation', 'software'].includes(w));
}

export interface AppCandidate {
  vendor: string;
  product: string;
  via: 'alias' | 'name';
}

/** The CPE vendor:product pairs an installed row may be. */
export function appCandidates(r: Row): AppCandidate[] {
  const out: AppCandidate[] = [];
  for (const a of APP_ALIASES) {
    const byBundle = r.bundle_id && a.bundleIds?.includes(r.bundle_id);
    const byName = a.name && r.source === 'windows_registry' && a.name.test(r.name) && (!a.publisher || a.publisher.test(r.publisher ?? ''));
    if (byBundle || byName) out.push({ vendor: a.vendor, product: a.product, via: 'alias' });
  }
  if (out.length || r.source !== 'windows_registry' || !r.publisher) return out;
  const clean = cleanName(r.name);
  const pubWords = words(r.publisher);
  if (!clean || !pubWords.length) return out;
  const candidates = new Set([clean.replace(/ /g, '_')]);
  // "Mozilla Foo" with publisher "Mozilla": product "foo".
  const first = clean.split(' ')[0];
  if (pubWords.includes(first) && clean.includes(' ')) candidates.add(clean.slice(first.length + 1).replace(/ /g, '_'));
  for (const p of candidates) if (p.length >= 3) out.push({ vendor: '', product: p, via: 'name' });
  return out;
}

/** Does the CPE vendor plausibly name this publisher? */
export function vendorFits(vendor: string, publisher: string | undefined): boolean {
  const pub = words(publisher ?? '');
  const v = words(vendor.replace(/_/g, ' '));
  return v.length > 0 && v.every((w) => pub.includes(w));
}

function targetFits(target: string, r: Row): boolean {
  if (!target || target === '*' || target === '-') return true;
  if (r.source === 'windows_registry') return target.includes('windows');
  if (r.source === 'macos_app') return target.includes('mac');
  return false;
}

/** true when affected, false when not, null when it cannot be decided (no match). */
export function cpeAffects(c: CpeCriterion, version: string): boolean | null {
  if (c.update_field && c.update_field !== '*' && c.update_field !== '-') return null;
  const hasRange = c.start_including || c.start_excluding || c.end_including || c.end_excluding;
  if (c.version && c.version !== '*' && c.version !== '-') {
    if (hasRange) return null;
    const d = compareGeneric(version, c.version);
    return d === null ? null : d === 0;
  }
  if (!hasRange) return null; // "every version": too broad for agent matching
  const checks: [string | null, (d: number) => boolean][] = [
    [c.start_including, (d) => d >= 0], [c.start_excluding, (d) => d > 0],
    [c.end_including, (d) => d <= 0], [c.end_excluding, (d) => d < 0],
  ];
  for (const [bound, ok] of checks) {
    if (!bound) continue;
    const d = compareGeneric(version, bound);
    if (d === null) return null;
    if (!ok(d)) return false;
  }
  return true;
}

export function appComponentKey(r: Row): string {
  return `app:${r.source}:${(r.bundle_id || r.name).toLowerCase()}:${r.arch || r.scope || ''}`.slice(0, 400);
}

export function appRows(inv: DeviceInventory): Row[] {
  return inv.rows.filter((r) => (r.source === 'windows_registry' || r.source === 'macos_app') && r.version);
}

export function matchApps(inv: DeviceInventory, criteria: CpeCriterion[]): Match[] {
  const byProduct = new Map<string, CpeCriterion[]>();
  for (const c of criteria) {
    const list = byProduct.get(c.product) ?? [];
    list.push(c);
    byProduct.set(c.product, list);
  }
  const out: Match[] = [];
  for (const r of appRows(inv)) {
    for (const cand of appCandidates(r)) {
      for (const c of byProduct.get(cand.product) ?? []) {
        if (cand.via === 'alias' ? c.vendor !== cand.vendor : !vendorFits(c.vendor, r.publisher)) continue;
        if (!CVE_RE.test(c.cve_id) || !targetFits(c.target_sw, r)) continue;
        if (cpeAffects(c, r.version) !== true) continue;
        const key = appComponentKey(r);
        out.push({
          matchKey: matchKey(c.cve_id, key), vulnId: c.cve_id, cveId: c.cve_id, advisoryIds: ['NVD'],
          componentKey: key, component: r.name, componentSource: r.source, installedVersion: r.version,
          fixedVersion: c.end_excluding ?? null, fixedKb: null, matchSource: 'nvd_cpe', confidence: 'medium', summary: null, hint: {},
          evidence: {
            installed: r, cpe: `${c.vendor}:${c.product}`, mapped_by: cand.via,
            criterion: { version: c.version, start_including: c.start_including, start_excluding: c.start_excluding,
              end_including: c.end_including, end_excluding: c.end_excluding, target_sw: c.target_sw },
          },
        });
      }
    }
  }
  return mergeMatches(out, (x, y) => {
    if (!x.fixedVersion) return y.fixedVersion ? y : x;
    if (!y.fixedVersion) return x;
    const d = compareGeneric(y.fixedVersion, x.fixedVersion);
    return d !== null && d > 0 ? y : x; // the newest end of an affected range is the version to install
  });
}

/** All CPE products the matcher will ask the database for. */
export function appProducts(inv: DeviceInventory): string[] {
  return [...new Set(appRows(inv).flatMap((r) => appCandidates(r).map((c) => c.product)))];
}

/** The installed version of an application component now, or null when it is gone. */
export function appComponentVersion(inv: DeviceInventory, componentKey: string): string | null {
  return appRows(inv).find((r) => appComponentKey(r) === componentKey)?.version ?? null;
}
