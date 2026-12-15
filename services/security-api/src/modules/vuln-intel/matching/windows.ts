/**
 * Windows OS and Microsoft products, from the Security Update Guide.
 *
 * - msrc_build (high confidence): the device's build and UBR against the
 *   FixedBuild of each CVE's remediation for the matching Windows product
 *   (same build number, client or server, Server Core or not, and the
 *   device's architecture). The device is vulnerable when its UBR is below
 *   the fixed UBR; the remediation KB is the fix.
 * - msrc_kb (high confidence): a KB the device's own Windows Update
 *   assessment (patch module, `patch_status`) lists as missing and that the
 *   Security Update Guide names as the fix for a CVE (Office, .NET, Edge
 *   and other Microsoft products as well as Windows). A KB the inventory
 *   lists as installed is never reported missing.
 */
import { CVE_RE, DeviceInventory, Match, matchKey, mergeMatches } from './types';

export interface MsrcFix {
  release_id: string;
  cve_id: string;
  title: string | null;
  product_id: string;
  product_name: string;
  kb: string | null;
  fixed_build: string | null;
  severity: string | null;
  cvss_score: number | string | null;
  cvss_vector: string | null;
}

export interface MissingUpdate {
  id: string;
  name?: string;
  title?: string;
  severity?: string;
  classification?: string;
}

export interface PatchAssessment {
  assessedAt: string;
  provider: string | null;
  updates: MissingUpdate[];
  truncated: boolean;
}

export interface WindowsBuild {
  build: number;
  ubr: number;
  server: boolean;
  core: boolean;
  arch: 'x64' | 'arm64' | 'x86' | null;
}

export function windowsBuild(os: Record<string, string>): WindowsBuild | null {
  if (os.platform !== 'windows') return null;
  const build = Number(os.build);
  const ubr = Number(os.ubr);
  if (!Number.isInteger(build) || build <= 0 || !Number.isInteger(ubr) || ubr < 0) return null;
  const type = String(os.installation_type ?? '').toLowerCase();
  const a = String(os.arch ?? '').toLowerCase();
  const arch = a === 'amd64' || a === 'x64' ? 'x64' : a === 'arm64' ? 'arm64' : a === 'x86' ? 'x86' : null;
  return { build, ubr, server: type.includes('server'), core: type === 'server core', arch };
}

/** Does an MSRC product name describe this device's Windows? */
export function productFits(name: string, w: WindowsBuild): boolean {
  const n = name.toLowerCase();
  if (!n.includes('windows')) return false;
  if (n.includes('server') !== w.server) return false;
  if (n.includes('server core installation') !== w.core) return false;
  const archs = { x64: /x64|64-bit/.test(n), arm64: /arm64/.test(n), x86: /32-bit|x86/.test(n) };
  if (archs.x64 || archs.arm64 || archs.x86) return w.arch !== null && archs[w.arch];
  return true; // server products name no architecture (x64 only)
}

function fixedUbr(fixedBuild: string | null, build: number): number | null {
  const m = String(fixedBuild ?? '').match(/^10\.0\.(\d+)\.(\d+)$/);
  if (!m || Number(m[1]) !== build) return null;
  return Number(m[2]);
}

const kbOf = (u: MissingUpdate): string | null => {
  for (const v of [u.name, u.id, u.title]) {
    const m = String(v ?? '').match(/\bKB(\d{4,10})\b/i);
    if (m) return `KB${m[1]}`;
  }
  return null;
};

export function missingKbs(a: PatchAssessment | null): Map<string, MissingUpdate> {
  const out = new Map<string, MissingUpdate>();
  for (const u of a?.updates ?? []) {
    const kb = kbOf(u);
    if (kb) out.set(kb, u);
  }
  return out;
}

export function installedKbs(inv: DeviceInventory): Set<string> {
  return new Set(inv.rows.filter((r) => r.source === 'windows_kb').map((r) => r.name.toUpperCase()));
}

export function matchWindows(inv: DeviceInventory, fixes: MsrcFix[], assessment: PatchAssessment | null): Match[] {
  const w = windowsBuild(inv.os);
  if (!w) return [];
  const installed = installedKbs(inv);
  const out: Match[] = [];
  // msrc_build: group the fitting rows by CVE; the smallest fixed UBR above ours is the fix.
  const best = new Map<string, { fix: MsrcFix; ubr: number }>();
  for (const f of fixes) {
    if (!CVE_RE.test(f.cve_id) || !productFits(f.product_name, w)) continue;
    const ubr = fixedUbr(f.fixed_build, w.build);
    if (ubr === null || w.ubr >= ubr) continue;
    const prev = best.get(f.cve_id);
    if (!prev || ubr < prev.ubr) best.set(f.cve_id, { fix: f, ubr });
  }
  for (const [cve, { fix }] of best) {
    out.push({
      matchKey: matchKey(cve, 'windows_os'), vulnId: cve, cveId: cve, advisoryIds: [`MSRC ${fix.release_id}`],
      componentKey: 'windows_os', component: fix.product_name, componentSource: 'windows_os',
      installedVersion: `10.0.${w.build}.${w.ubr}`, fixedVersion: fix.fixed_build, fixedKb: fix.kb,
      matchSource: 'msrc_build', confidence: 'high', summary: fix.title,
      hint: { cvss3Vector: fix.cvss_vector, cvss3Score: fix.cvss_score == null ? null : Number(fix.cvss_score), label: fix.severity },
      evidence: { os: inv.os, product: fix.product_name, fixed_build: fix.fixed_build, kb: fix.kb },
    });
  }
  // msrc_kb: missing KBs from the device's own assessment.
  const missing = missingKbs(assessment);
  for (const f of fixes) {
    if (!f.kb || !missing.has(f.kb) || installed.has(f.kb) || !CVE_RE.test(f.cve_id)) continue;
    // A row for another Windows edition, architecture or build of the same KB says nothing about this device.
    if (/\bwindows\b/i.test(f.product_name) && !productFits(f.product_name, w)) continue;
    const isOs = fixedUbr(f.fixed_build, w.build) !== null;
    const key = isOs ? 'windows_os' : `ms_kb:${f.kb}`;
    if (isOs && best.has(f.cve_id)) continue; // already found by build, with the same fix
    const u = missing.get(f.kb)!;
    out.push({
      matchKey: matchKey(f.cve_id, key), vulnId: f.cve_id, cveId: f.cve_id, advisoryIds: [`MSRC ${f.release_id}`],
      componentKey: key, component: f.product_name, componentSource: isOs ? 'windows_os' : 'microsoft_update',
      installedVersion: isOs ? `10.0.${w.build}.${w.ubr}` : null, fixedVersion: f.fixed_build, fixedKb: f.kb,
      matchSource: 'msrc_kb', confidence: 'high', summary: f.title,
      hint: { cvss3Vector: f.cvss_vector, cvss3Score: f.cvss_score == null ? null : Number(f.cvss_score), label: f.severity },
      evidence: { missing_update: { id: u.id, name: u.name, title: u.title, severity: u.severity, classification: u.classification },
        assessed_at: assessment?.assessedAt, product: f.product_name },
    });
  }
  return mergeMatches(out);
}
