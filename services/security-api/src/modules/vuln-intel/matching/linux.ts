/**
 * Linux: installed dpkg / rpm packages against OSV affected ranges of the
 * device's own distribution release. Confidence is high: the data is the
 * distribution's own security tracker, matched on its own package names and
 * compared with the distribution's version rules.
 *
 * - dpkg: Debian and Ubuntu data name SOURCE packages; binaries are grouped
 *   by source package and source version, and one finding per source
 *   package lists the installed binaries as evidence.
 * - rpm: matched on the binary name, and on the source RPM name for data
 *   that uses it; one finding per binary package and architecture.
 */
import { compareDpkg } from '../versions/dpkg';
import { compareRpm } from '../versions/rpm';
import { CVE_RE, DeviceInventory, Match, matchKey, mergeMatches, Row } from './types';

export interface OsvAffected {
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
  cvss_v3_score: number | string | null;
  cvss_v4_vector: string | null;
}

export interface EcosystemSelector {
  exact: string[];
  prefixes: string[];
  format: 'dpkg' | 'rpm';
}

/** The OSV ecosystems that describe this device's distribution release, or null when unknown. */
export function ecosystemsFor(os: Row): EcosystemSelector | null {
  const id = (os.distro_id ?? '').toLowerCase();
  const ver = os.version_id ?? '';
  const major = ver.split('.')[0];
  if (!/^\d+$/.test(major)) return null;
  switch (id) {
    case 'debian':
      return { exact: [`Debian:${major}`], prefixes: [], format: 'dpkg' };
    case 'ubuntu':
      if (!/^\d+\.\d+$/.test(ver)) return null;
      return { exact: [`Ubuntu:${ver}:LTS`, `Ubuntu:${ver}`], prefixes: [], format: 'dpkg' };
    case 'rhel':
      return { exact: [], prefixes: [`Red Hat:enterprise_linux:${major}::`], format: 'rpm' };
    case 'almalinux':
      return { exact: [`AlmaLinux:${major}`], prefixes: [], format: 'rpm' };
    case 'rocky':
      return { exact: [`Rocky Linux:${major}`], prefixes: [], format: 'rpm' };
    default:
      return null;
  }
}

export function ecosystemMatches(sel: EcosystemSelector, eco: string): boolean {
  return sel.exact.includes(eco) || sel.prefixes.some((p) => eco.startsWith(p));
}

interface Component {
  key: string;
  label: string;
  names: string[];
  version: string;
  rows: Row[];
}

/** Installed components to look up, keyed the way findings are keyed. */
export function linuxComponents(inv: DeviceInventory, format: 'dpkg' | 'rpm'): Component[] {
  const out = new Map<string, Component>();
  for (const r of inv.rows) {
    if (r.source !== format) continue;
    if (format === 'dpkg') {
      const src = r.source_name || r.name;
      const ver = r.source_version || r.version;
      if (!ver) continue;
      const key = `dpkg:${src}`;
      const c = out.get(key);
      if (c) {
        if (c.rows.length < 50) c.rows.push(r);
        // Partly upgraded source package: the oldest installed version is what is exposed.
        try { if (compareDpkg(ver, c.version) < 0) c.version = ver; } catch { /* keep */ }
      } else out.set(key, { key, label: src, names: [src], version: ver, rows: [r] });
    } else {
      if (!r.version) continue;
      const evr = `${r.epoch ? `${r.epoch}:` : ''}${r.version}`;
      const key = `rpm:${r.name}${r.arch ? `.${r.arch}` : ''}`;
      out.set(key, { key, label: r.name, names: [...new Set([r.name, r.source_name].filter(Boolean))], version: evr, rows: [r] });
    }
  }
  return [...out.values()];
}

/** Is `v` inside the affected interval? null when a version cannot be compared (no match). */
export function inRange(v: string, a: OsvAffected, cmp: (x: string, y: string) => number): boolean | null {
  try {
    if (a.versions && a.versions.length) return a.versions.some((x) => cmp(v, x) === 0);
    if (a.introduced && cmp(v, a.introduced) < 0) return false;
    if (a.fixed) return cmp(v, a.fixed) < 0;
    if (a.last_affected) return cmp(v, a.last_affected) <= 0;
    return true;
  } catch {
    return null;
  }
}

export function matchLinux(inv: DeviceInventory, affected: OsvAffected[]): Match[] {
  const sel = ecosystemsFor(inv.os);
  if (!sel) return [];
  const cmp = sel.format === 'dpkg' ? compareDpkg : compareRpm;
  const byName = new Map<string, OsvAffected[]>();
  for (const a of affected) {
    if (!ecosystemMatches(sel, a.ecosystem)) continue;
    const list = byName.get(a.package) ?? [];
    list.push(a);
    byName.set(a.package, list);
  }
  const out: Match[] = [];
  for (const c of linuxComponents(inv, sel.format)) {
    const candidates = c.names.flatMap((n) => byName.get(n) ?? []);
    for (const a of candidates) {
      if (inRange(c.version, a, cmp) !== true) continue;
      const cves = (a.cve_ids ?? []).filter((x) => CVE_RE.test(x));
      for (const vuln of cves.length ? cves : [a.osv_id]) {
        out.push({
          matchKey: matchKey(vuln, c.key), vulnId: vuln, cveId: CVE_RE.test(vuln) ? vuln : null, advisoryIds: [a.osv_id],
          componentKey: c.key, component: c.label, componentSource: sel.format, installedVersion: c.version,
          fixedVersion: a.fixed ?? null, fixedKb: null, matchSource: 'osv', confidence: 'high',
          summary: a.summary,
          hint: { cvss3Vector: a.cvss_v3_vector, cvss3Score: a.cvss_v3_score == null ? null : Number(a.cvss_v3_score), cvss4Vector: a.cvss_v4_vector, label: a.severity_label },
          evidence: {
            ecosystem: a.ecosystem, package: a.package,
            range: { introduced: a.introduced, fixed: a.fixed, last_affected: a.last_affected, versions: a.versions ?? undefined },
            installed: c.rows.slice(0, 20),
          },
        });
      }
    }
  }
  // Several advisories for one CVE (DSA and DEBIAN-CVE, USN and UBUNTU-CVE):
  // keep the one whose fix is the smallest version above what is installed.
  return mergeMatches(out, (x, y) => {
    if (!x.fixedVersion) return y.fixedVersion ? y : x;
    if (!y.fixedVersion) return x;
    try { return cmp(y.fixedVersion, x.fixedVersion) < 0 ? y : x; } catch { return x; }
  });
}

/** Where the component stands in an inventory now: its version, or null when it is not installed. */
export function linuxComponentVersion(inv: DeviceInventory, componentKey: string): string | null {
  const format = componentKey.startsWith('dpkg:') ? 'dpkg' : componentKey.startsWith('rpm:') ? 'rpm' : null;
  if (!format) return null;
  return linuxComponents(inv, format).find((c) => c.key === componentKey)?.version ?? null;
}
