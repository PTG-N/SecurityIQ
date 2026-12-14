/** Shared types of the matching engine (pure; no database). */
export type Row = Record<string, string>;

export interface DeviceInventory {
  deviceId: string;
  hostname: string | null;
  snapshotId: string;
  collectedAt: string;
  complete: boolean;
  os: Row;
  rows: Row[];
}

export type MatchSource = 'osv' | 'msrc_build' | 'msrc_kb' | 'nvd_cpe';
export type Confidence = 'high' | 'medium' | 'low';

/** Severity inputs from the advisory itself, used when NVD has no score for the CVE. */
export interface SeverityHint {
  cvss3Vector?: string | null;
  cvss3Score?: number | null;
  cvss4Vector?: string | null;
  label?: string | null;
}

export interface Match {
  matchKey: string;
  vulnId: string;
  cveId: string | null;
  advisoryIds: string[];
  componentKey: string;
  component: string;
  componentSource: string;
  installedVersion: string | null;
  fixedVersion: string | null;
  fixedKb: string | null;
  matchSource: MatchSource;
  confidence: Confidence;
  summary: string | null;
  hint: SeverityHint;
  evidence: Record<string, unknown>;
}

export const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function matchKey(vulnId: string, componentKey: string): string {
  return `${vulnId}|${componentKey}`.slice(0, 512);
}

/** One match per (vuln, component); the advisories that agree are merged. */
export function mergeMatches(list: Match[], prefer: (a: Match, b: Match) => Match = (a) => a): Match[] {
  const out = new Map<string, Match>();
  for (const m of list) {
    const prev = out.get(m.matchKey);
    if (!prev) { out.set(m.matchKey, m); continue; }
    const keep = prefer(prev, m);
    const other = keep === prev ? m : prev;
    keep.advisoryIds = [...new Set([...keep.advisoryIds, ...other.advisoryIds])].sort();
    for (const k of ['cvss3Vector', 'cvss3Score', 'cvss4Vector', 'label'] as const) {
      if (keep.hint[k] == null && other.hint[k] != null) (keep.hint as any)[k] = other.hint[k];
    }
    if (!keep.summary) keep.summary = other.summary;
    out.set(m.matchKey, keep);
  }
  return [...out.values()];
}
