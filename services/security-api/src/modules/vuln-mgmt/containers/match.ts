/**
 * Matching of a container image's packages against OSV (decision 15), with
 * vuln-intel's data and comparators:
 *
 * - Debian and Ubuntu images: the host matcher itself (dpkg source packages,
 *   compareDpkg), fed with an inventory built from the image;
 * - Alpine images: OSV `Alpine:vX.Y` ranges by origin (source) package,
 *   compared with compareApk;
 * - anything else (rpm-based images, unknown OS): no match, said so.
 */
import { compareApk } from '../../vuln-intel/versions/apk';
import { inRange, OsvAffected } from '../../vuln-intel/matching/linux';
import { CVE_RE, DeviceInventory, Match, matchKey, mergeMatches } from '../../vuln-intel/matching/types';
import { ContainerPackage } from './inventory';

export interface ImageForMatching {
  imageId: string;
  os: { id?: string; version_id?: string };
  packageDb: string;
  packages: ContainerPackage[];
}

/** How an image is matched, or why it is not. */
export function matchPlan(img: ImageForMatching): { kind: 'dpkg' | 'apk' | null; ecosystem?: string; reason?: string } {
  const id = (img.os.id ?? '').toLowerCase();
  if (img.packageDb === 'dpkg' && (id === 'debian' || id === 'ubuntu')) return { kind: 'dpkg' };
  if (img.packageDb === 'apk' && id === 'alpine') {
    const m = /^(\d+)\.(\d+)/.exec(img.os.version_id ?? '');
    if (!m) return { kind: null, reason: 'Alpine image without a release version' };
    return { kind: 'apk', ecosystem: `Alpine:v${m[1]}.${m[2]}` };
  }
  if (img.packageDb === 'rpm') return { kind: null, reason: 'rpm database not read by the agent' };
  if (img.packageDb === 'none') return { kind: null, reason: 'no package database in the image' };
  return { kind: null, reason: `no OSV matching for ${id || 'unknown OS'} images with ${img.packageDb}` };
}

/** The image as a host inventory, for the host dpkg matcher. */
export function dpkgInventory(deviceId: string, scanKey: string, collectedAt: string, img: ImageForMatching): DeviceInventory {
  return {
    deviceId, hostname: null, snapshotId: scanKey, collectedAt, complete: true,
    os: { platform: 'linux', distro_id: (img.os.id ?? '').toLowerCase(), version_id: img.os.version_id ?? '' },
    rows: img.packages.map((p) => ({
      source: 'dpkg', name: p.name, version: p.version,
      ...(p.source_name ? { source_name: p.source_name } : {}), ...(p.source_version ? { source_version: p.source_version } : {}),
    })),
  };
}

/** Origin (source) packages of an Alpine image: the oldest installed version per origin. */
export function apkComponents(pkgs: ContainerPackage[]): { origin: string; version: string; binaries: string[] }[] {
  const out = new Map<string, { origin: string; version: string; binaries: string[] }>();
  for (const p of pkgs) {
    const origin = p.source_name || p.name;
    const c = out.get(origin);
    if (!c) { out.set(origin, { origin, version: p.version, binaries: [p.name] }); continue; }
    if (c.binaries.length < 50) c.binaries.push(p.name);
    try { if (compareApk(p.version, c.version) < 0) c.version = p.version; } catch { /* keep */ }
  }
  return [...out.values()];
}

export function matchApk(pkgs: ContainerPackage[], ecosystem: string, affected: OsvAffected[]): Match[] {
  const byName = new Map<string, OsvAffected[]>();
  for (const a of affected) {
    if (a.ecosystem !== ecosystem) continue;
    byName.set(a.package, [...(byName.get(a.package) ?? []), a]);
  }
  const out: Match[] = [];
  for (const c of apkComponents(pkgs)) {
    for (const a of byName.get(c.origin) ?? []) {
      if (inRange(c.version, a, compareApk) !== true) continue;
      const cves = (a.cve_ids ?? []).filter((x) => CVE_RE.test(x));
      for (const vuln of cves.length ? cves : [a.osv_id]) {
        const key = `apk:${c.origin}`;
        out.push({
          matchKey: matchKey(vuln, key), vulnId: vuln, cveId: CVE_RE.test(vuln) ? vuln : null, advisoryIds: [a.osv_id],
          componentKey: key, component: c.origin, componentSource: 'apk', installedVersion: c.version, fixedVersion: a.fixed ?? null,
          fixedKb: null, matchSource: 'osv', confidence: 'high', summary: a.summary,
          hint: { cvss3Vector: a.cvss_v3_vector, cvss3Score: a.cvss_v3_score == null ? null : Number(a.cvss_v3_score), cvss4Vector: a.cvss_v4_vector, label: a.severity_label },
          evidence: { ecosystem: a.ecosystem, package: a.package, range: { introduced: a.introduced, fixed: a.fixed, last_affected: a.last_affected }, binaries: c.binaries },
        });
      }
    }
  }
  return mergeMatches(out, (x, y) => {
    if (!x.fixedVersion) return y.fixedVersion ? y : x;
    if (!y.fixedVersion) return x;
    try { return compareApk(x.fixedVersion, y.fixedVersion) <= 0 ? x : y; } catch { return x; }
  });
}

/** vulnerability.severity from vuln-intel's severity (no 'none' / 'unknown' there). */
export function scannerSeverity(sev: string): { severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; note: string | null } {
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low') return { severity: sev, note: null };
  if (sev === 'none') return { severity: 'info', note: null };
  return { severity: 'medium', note: 'No CVSS score or vendor rating is available; shown as medium until one is.' };
}

/** vulnerability.finding_key of a container finding: one per device, image, component and vulnerability. */
export function containerFindingKey(deviceId: string, imageId: string, componentKey: string, vulnId: string): string {
  return `ctr:${deviceId}:${imageId.slice(0, 16)}:${componentKey}:${vulnId}`.slice(0, 500);
}
