/**
 * Score bands.
 *
 * There are FIVE separate 0-100 scales in SecurityIQ and they are not
 * interchangeable — the compendium is explicit about this (D2 p.15: "these
 * bands apply to Behavioral Risk only; they are not D1 confidence, nor D5
 * composite risk"). Keeping them in one file makes the difference visible
 * rather than something a reader has to remember.
 */

export interface Band<T extends string> {
  min: number;
  max: number;
  band: T;
  meaning: string;
}

/** Resolve a score to its band. Scores are rounded to the nearest integer
 *  BEFORE banding — this is what makes D3's 64.75 land in the 65-79 band,
 *  matching the worked example on p.20. */
export function bandFor<T extends string>(bands: Band<T>[], score: number): Band<T> {
  const rounded = Math.round(score);
  const hit = bands.find((b) => rounded >= b.min && rounded <= b.max);
  if (!hit) throw new Error(`score ${score} falls outside every defined band`);
  return hit;
}

// ─── D1 · Endpoint Identity Confidence (p.10) ────────────────────────────────
// This measures HOW SURE WE ARE OF THE IDENTITY. It is not cyber risk.
export type IdentityBand = 'TRUSTED' | 'HIGH' | 'PROVISIONAL' | 'WEAK' | 'UNRESOLVED';
export const IDENTITY_BANDS: Band<IdentityBand>[] = [
  { min: 90, max: 100, band: 'TRUSTED', meaning: 'Strong evidence. Safe to automate identity-based actions.' },
  { min: 75, max: 89, band: 'HIGH', meaning: 'Good evidence with minor gaps.' },
  { min: 50, max: 74, band: 'PROVISIONAL', meaning: 'Partial evidence. Proceed with caution; seek more data.' },
  { min: 25, max: 49, band: 'WEAK', meaning: 'Limited or conflicting evidence.' },
  { min: 0, max: 24, band: 'UNRESOLVED', meaning: 'Insufficient evidence to determine identity.' },
];

// ─── D2 · Behavioral Risk (p.15) ─────────────────────────────────────────────
export type BehaviorBand =
  | 'OBSERVE' | 'REVIEW' | 'INVESTIGATE' | 'CONTAIN_WITH_APPROVAL' | 'IMMEDIATE_CONTROLLED_RESPONSE';
export const BEHAVIOR_BANDS: Band<BehaviorBand>[] = [
  { min: 0, max: 29, band: 'OBSERVE', meaning: 'Within normal variation. No action now; continue monitoring.' },
  { min: 30, max: 49, band: 'REVIEW', meaning: 'Unusual but may be benign. Review activity; check benign explanations.' },
  { min: 50, max: 69, band: 'INVESTIGATE', meaning: 'Potentially concerning. Investigate with analyst; gather context.' },
  { min: 70, max: 84, band: 'CONTAIN_WITH_APPROVAL', meaning: 'High risk; act with governance. Take containment steps with approval.' },
  { min: 85, max: 100, band: 'IMMEDIATE_CONTROLLED_RESPONSE', meaning: 'Severe and likely malicious. Immediate containment and response playbook.' },
];

// ─── D3 · AI Agent Risk (p.20) ───────────────────────────────────────────────
export type AgentBand = 'NORMAL' | 'OBSERVE' | 'RESTRICT' | 'SUSPEND_PENDING_REVIEW' | 'REVOKE_CONTAIN';
export const AGENT_BANDS: Band<AgentBand>[] = [
  { min: 0, max: 24, band: 'NORMAL', meaning: 'Behavior within expected bounds.' },
  { min: 25, max: 44, band: 'OBSERVE', meaning: 'Elevated monitoring recommended.' },
  { min: 45, max: 64, band: 'RESTRICT', meaning: 'Limit capabilities; increase scrutiny.' },
  { min: 65, max: 79, band: 'SUSPEND_PENDING_REVIEW', meaning: 'Pause activity; human review required.' },
  { min: 80, max: 100, band: 'REVOKE_CONTAIN', meaning: 'Immediate containment and remediation.' },
];

// ─── D4 · Relationship Risk (p.25) ───────────────────────────────────────────
export type RelationshipBand = 'EXPECTED' | 'OBSERVE' | 'INVESTIGATE' | 'RESTRICT_PATH' | 'ISOLATE_CONTAIN';
export const RELATIONSHIP_BANDS: Band<RelationshipBand>[] = [
  { min: 0, max: 24, band: 'EXPECTED', meaning: 'Normal, low-risk relationships.' },
  { min: 25, max: 44, band: 'OBSERVE', meaning: 'Monitor for change or drift.' },
  { min: 45, max: 64, band: 'INVESTIGATE', meaning: 'Elevated risk; investigate activity.' },
  { min: 65, max: 79, band: 'RESTRICT_PATH', meaning: 'Limit access and reduce exposure.' },
  { min: 80, max: 100, band: 'ISOLATE_CONTAIN', meaning: 'High risk; isolate and contain.' },
];

// ─── D5 · Composite Risk (p.30) ──────────────────────────────────────────────
export type RiskBand = 'LOW' | 'GUARDED' | 'ELEVATED' | 'HIGH' | 'CRITICAL';
export const RISK_BANDS: Band<RiskBand>[] = [
  { min: 0, max: 24, band: 'LOW', meaning: 'Routine monitoring.' },
  { min: 25, max: 44, band: 'GUARDED', meaning: 'Manage and observe.' },
  { min: 45, max: 64, band: 'ELEVATED', meaning: 'Active mitigation.' },
  { min: 65, max: 79, band: 'HIGH', meaning: 'Urgent action.' },
  { min: 80, max: 100, band: 'CRITICAL', meaning: 'Immediate containment.' },
];

// ─── Vulnerability Risk (Part 2 §20) ─────────────────────────────────────────
// A SIXTH scale, and again not interchangeable with the five above. This one
// scores a FINDING, not a device, an agent or a relationship — "how urgently
// must this vulnerability be fixed", which is a different question from "how
// risky is this endpoint". The vocabulary differs from D5 on purpose so the two
// can never be confused in a report.
export type VulnRiskBand = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export const VULN_RISK_BANDS: Band<VulnRiskBand>[] = [
  { min: 80, max: 100, band: 'CRITICAL', meaning: 'Fix immediately. Actively exploitable or exposed.' },
  { min: 60, max: 79, band: 'HIGH', meaning: 'Fix within the current cycle.' },
  { min: 40, max: 59, band: 'MEDIUM', meaning: 'Schedule remediation.' },
  { min: 20, max: 39, band: 'LOW', meaning: 'Fix opportunistically.' },
  { min: 0, max: 19, band: 'INFORMATIONAL', meaning: 'Record only; no action required.' },
];

/** Round to one decimal — the display precision used for final scores. */
export function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

/**
 * Round to two decimals — the precision the source uses for component
 * contributions and raw sums (p.20 prints 0.25 and 71.75; p.30 prints 72.05).
 * Rounding these to one decimal silently changes the published arithmetic.
 */
export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function clamp(n: number, min = 0, max = 100): number {
  return Math.min(max, Math.max(min, n));
}

/** A component contribution, kept so the explainability card can be rendered.
 *  Storing only the total is how a scoring system becomes unexplainable. */
export interface Contribution {
  key: string;
  label: string;
  score: number;
  weight: number;
  weighted: number;
}

export interface Adjustment {
  label: string;
  delta: number;
  reason: string;
}

export function weigh(
  components: { key: string; label: string; weight: number }[],
  scores: Record<string, number>,
): Contribution[] {
  return components.map((c) => {
    const score = clamp(scores[c.key] ?? 0);
    return {
      key: c.key,
      label: c.label,
      score,
      weight: c.weight,
      weighted: round2(score * c.weight),
    };
  });
}

export function sumWeighted(contributions: Contribution[]): number {
  return contributions.reduce((total, c) => total + c.score * c.weight, 0);
}
