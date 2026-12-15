/**
 * When may a finding be called fixed? Only with evidence from a LATER
 * inventory (or, for a KB found missing by Windows Update, a later
 * assessment): the component is gone, its version changed, the Windows
 * build moved, or the KB is installed / no longer missing. A finding that
 * stops matching while the device's inventory did not change (feed data
 * changed, an advisory was withdrawn) stays in its state, marked
 * `unmatched_since`; nobody can claim it was fixed. A row missing from an
 * INCOMPLETE snapshot is not evidence either.
 */
import { appComponentVersion } from './apps';
import { linuxComponentVersion } from './linux';
import { DeviceInventory } from './types';
import { installedKbs, missingKbs, PatchAssessment, windowsBuild } from './windows';

export interface ExistingFinding {
  match_key: string;
  component_key: string;
  match_source: string;
  installed_version: string | null;
  fixed_kb: string | null;
  last_snapshot_id: string | null;
  evidence: any;
}

export type FixDecision =
  | { fixed: true; evidence: Record<string, unknown> }
  | { fixed: false; reason: string };

export function decideFixed(f: ExistingFinding, inv: DeviceInventory, assessment: PatchAssessment | null): FixDecision {
  const base = { snapshot_id: inv.snapshotId, collected_at: inv.collectedAt, before: f.installed_version };
  const kbInstalled = f.fixed_kb ? installedKbs(inv).has(f.fixed_kb.toUpperCase()) : false;
  const newerAssessment = !!assessment && (!f.evidence?.assessed_at || Date.parse(assessment.assessedAt) > Date.parse(f.evidence.assessed_at));

  if (f.match_source === 'msrc_kb' && f.fixed_kb) {
    if (kbInstalled && f.last_snapshot_id !== inv.snapshotId) return { fixed: true, evidence: { ...base, reason: 'kb_installed', kb: f.fixed_kb } };
    if (newerAssessment && !assessment!.truncated && !missingKbs(assessment).has(f.fixed_kb)) {
      return { fixed: true, evidence: { reason: 'kb_no_longer_missing', kb: f.fixed_kb, assessed_at: assessment!.assessedAt } };
    }
    if (f.component_key !== 'windows_os') return { fixed: false, reason: 'the KB is still missing or no later assessment' };
  }
  if (f.last_snapshot_id === inv.snapshotId) return { fixed: false, reason: 'inventory unchanged since the last match' };

  if (f.component_key === 'windows_os') {
    const w = windowsBuild(inv.os);
    if (!w) return { fixed: false, reason: 'no Windows build in the inventory' };
    const now = `10.0.${w.build}.${w.ubr}`;
    if (f.installed_version && now !== f.installed_version) return { fixed: true, evidence: { ...base, reason: 'build_changed', after: now } };
    if (kbInstalled) return { fixed: true, evidence: { ...base, reason: 'kb_installed', kb: f.fixed_kb } };
    return { fixed: false, reason: 'Windows build unchanged' };
  }
  let now: string | null;
  if (f.component_key.startsWith('dpkg:') || f.component_key.startsWith('rpm:')) now = linuxComponentVersion(inv, f.component_key);
  else if (f.component_key.startsWith('app:')) now = appComponentVersion(inv, f.component_key);
  else if (f.component_key.startsWith('ms_kb:')) return { fixed: false, reason: 'the KB is still missing or no later assessment' };
  else return { fixed: false, reason: `unknown component ${f.component_key}` };
  if (now === null) {
    if (!inv.complete) return { fixed: false, reason: 'component absent from an incomplete inventory' };
    return { fixed: true, evidence: { ...base, reason: 'removed', after: null } };
  }
  if (now !== f.installed_version) return { fixed: true, evidence: { ...base, reason: 'version_changed', after: now } };
  return { fixed: false, reason: 'installed version unchanged' };
}
