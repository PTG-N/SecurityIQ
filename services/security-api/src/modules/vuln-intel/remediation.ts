/**
 * "Remediate" for a finding: the existing GATED agent operation that would
 * fix it on this device, if one exists. Never assumed to have worked: the
 * finding is fixed only when a later inventory proves it (lifecycle.ts).
 *
 * - Linux packages and Microsoft KBs: INSTALL_PATCHES with the patch
 *   catalogue ids the device's own latest assessment lists as missing
 *   (apt-<pkg>-<ver>, dnf-<nevra>, kb<number>); the agent refuses ids it
 *   does not know, so only those are offered.
 * - Third-party applications: INSTALL_SOFTWARE with a package from the
 *   tenant's signed software catalogue whose product is the same
 *   application at or above the fixed version.
 *
 * Both are response actions: proposed, approved by a second person, the
 * eight decision gates, then executed (POST /api/v1/response/actions).
 */
import { compareGeneric } from './versions/generic';
import { cleanName } from './matching/apps';
import { MissingUpdate, PatchAssessment } from './matching/windows';

export type Remediation =
  | { available: true; actionType: 'INSTALL_PATCHES'; parameters: { patchIds: string }; detail: string }
  | { available: true; actionType: 'INSTALL_SOFTWARE'; parameters: { softwareId: string }; detail: string }
  | { available: false; reason: string };

export interface CatalogPackage {
  software_id: string;
  platform: string;
  product: { name?: string; version?: string; publisher?: string } | null;
}

export function remediationFor(f: any, assessment: PatchAssessment | null, packages: CatalogPackage[], platform: string | null): Remediation {
  if (f.state === 'fixed') return { available: false, reason: 'fixed: a later inventory no longer matches' };
  const updates: MissingUpdate[] = assessment?.updates ?? [];
  const pick = (pred: (u: MissingUpdate) => boolean) => [...new Set(updates.filter(pred).map((u) => u.id))].filter((id) => /^[a-z0-9][a-z0-9._-]{0,127}$/.test(id));
  if (f.component_source === 'dpkg' || f.component_source === 'rpm') {
    if (!assessment) return { available: false, reason: 'no patch assessment from this device yet (patch module)' };
    const installed: any[] = Array.isArray(f.evidence?.installed) ? f.evidence.installed : [];
    const names = new Set(installed.map((r) => String(r?.name ?? '')).filter(Boolean));
    const prefix = f.component_source === 'dpkg' ? 'apt-' : 'dnf-';
    const ids = pick((u) => names.has(String(u.name ?? '')) || [...names].some((n) => u.id.startsWith(`${prefix}${n.toLowerCase().replace(/[^a-z0-9._-]/g, '_')}-`)));
    if (!ids.length) return { available: false, reason: `the device's latest patch assessment (${assessment.assessedAt}) offers no update for ${[...names].join(', ') || f.component}` };
    return { available: true, actionType: 'INSTALL_PATCHES', parameters: { patchIds: ids.slice(0, 50).join(',') },
      detail: `${ids.length} update(s) from the device's patch assessment of ${assessment.assessedAt}` };
  }
  if (f.fixed_kb) {
    if (!assessment) return { available: false, reason: 'no Windows Update assessment from this device yet (patch module)' };
    const kb = String(f.fixed_kb).toUpperCase();
    const ids = pick((u) => u.id === kb.toLowerCase() || [u.name, u.title].some((t) => new RegExp(`\\b${kb}\\b`, 'i').test(String(t ?? ''))));
    if (!ids.length) {
      return { available: false, reason: `${kb} is not in the device's latest Windows Update assessment (${assessment.assessedAt}); a newer cumulative update may supersede it` };
    }
    return { available: true, actionType: 'INSTALL_PATCHES', parameters: { patchIds: ids.join(',') }, detail: `${kb} from the device's Windows Update assessment` };
  }
  if (f.component_source === 'windows_registry' || f.component_source === 'macos_app') {
    const want = cleanName(String(f.component ?? ''));
    const plat = platform === 'windows' ? 'windows' : platform === 'darwin' ? 'darwin' : null;
    const hits = packages.filter((p) => (!plat || p.platform === plat) && p.product?.name && cleanName(p.product.name) === want
      && (!f.fixed_version || (p.product.version && (compareGeneric(p.product.version, f.fixed_version) ?? -1) >= 0)));
    if (!hits.length) return { available: false, reason: `no package for ${f.component}${f.fixed_version ? ` at ${f.fixed_version} or later` : ''} in the signed software catalogue` };
    const best = hits.sort((a, b) => (compareGeneric(b.product?.version ?? '', a.product?.version ?? '') ?? 0))[0];
    return { available: true, actionType: 'INSTALL_SOFTWARE', parameters: { softwareId: best.software_id },
      detail: `catalogue package ${best.software_id} (${best.product?.name} ${best.product?.version ?? ''})`.trim() };
  }
  return { available: false, reason: 'no gated remediation applies to this finding' };
}
