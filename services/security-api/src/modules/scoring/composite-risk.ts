/**
 * D5 · Risk Scoring, Trend & Decision Model  (compendium p.29, p.30)
 *
 * "A useful risk score is explainable, control-aware, time-sensitive, and tied
 * to a decision."
 *
 * Three things this model gets right and most risk engines get wrong:
 *
 *  1. Identity confidence is a GATE (a multiplier), not added risk. Being
 *     unsure who a device is does not make it more dangerous; it makes the
 *     score less trustworthy.
 *  2. Controls reduce the RESIDUAL score but never the evidence severity
 *     (p.29). A patched vulnerability was still exploitable yesterday.
 *  3. Priority is not the band. Priority considers overrides, hard constraints
 *     and urgency on top of the score.
 */
import {
  Contribution, RISK_BANDS, RiskBand, bandFor, round1, round2, sumWeighted, weigh,
} from './bands';

export const RISK_COMPONENTS = [
  { key: 'exposure', label: 'Exposure', weight: 0.20 },
  { key: 'behavior', label: 'Behavior', weight: 0.20 },
  { key: 'agentRisk', label: 'AI-Agent Risk', weight: 0.15 },
  { key: 'relationshipRisk', label: 'Relationship / Path Risk', weight: 0.15 },
  { key: 'businessImpact', label: 'Business Impact', weight: 0.20 },
  { key: 'threatChangeUrgency', label: 'Threat / Change Urgency', weight: 0.10 },
] as const;

export type Priority = 'P1' | 'P2' | 'P3' | 'P4';

/** A control only earns credit if it is VERIFIED and FRESH (p.29 hard
 *  constraint: "no credit for stale, expired, or unverified controls"). */
export interface Control {
  id: string;
  name: string;
  effect: number;           // points of residual-risk reduction
  verified: boolean;
  lastVerifiedAt: Date;
  maxAgeHours: number;      // freshness requirement
}

export interface CompositeRiskInput {
  exposure: number;
  behavior: number;
  agentRisk: number;
  relationshipRisk: number;
  businessImpact: number;
  threatChangeUrgency: number;

  /** 0-100 identity/evidence confidence from D1. Applied as a multiplier. */
  identityConfidence: number;

  controls?: Control[];
  now?: Date;

  /** Evidence flags that drive the p.29 override and priority rules. */
  evidence?: {
    businessCriticality?: 'high' | 'medium' | 'low';
    verifiedThreatEvidence?: boolean;
    corroboratingBehaviorHigh?: boolean;
    activeExploitation?: boolean;
    restrictedDataExfiltrated?: boolean;
    crownJewelReachable?: boolean;
    repeatedGuardrailBypass?: boolean;
    safetyOrRegulatoryBoundaryAtRisk?: boolean;
    /** True when the ONLY basis for a critical rating is a CVSS number. */
    cvssOnly?: boolean;
  };
}

export interface ControlStep {
  control: string;
  applied: boolean;
  impact: number;
  runningScore: number;
  reason?: string;
}

export interface CompositeRiskResult {
  contributions: Contribution[];
  inherentScore: number;
  identityConfidence: number;
  confidenceAdjustedScore: number;
  waterfall: ControlStep[];
  totalReduction: number;
  residualScore: number;
  band: RiskBand;
  priority: Priority;
  priorityRationale: string[];
  constraints: string[];
}

export function scoreCompositeRisk(input: CompositeRiskInput): CompositeRiskResult {
  const now = input.now ?? new Date();

  const contributions = weigh(RISK_COMPONENTS as any, input as any);
  const inherentScore = round2(sumWeighted(contributions));

  // ── Confidence gate ───────────────────────────────────────────────────────
  // Multiplier, not an addend. The source states this explicitly on p.30:
  // "High confidence increases trust in the score rather than adding risk."
  const confidence = Math.min(100, Math.max(0, input.identityConfidence)) / 100;
  const confidenceAdjustedScore = round1(inherentScore * confidence);

  // ── Control waterfall ─────────────────────────────────────────────────────
  const waterfall: ControlStep[] = [];
  let running = confidenceAdjustedScore;
  let totalReduction = 0;

  for (const control of input.controls ?? []) {
    const ageHours = (now.getTime() - control.lastVerifiedAt.getTime()) / 36e5;
    const stale = ageHours > control.maxAgeHours;

    if (!control.verified || stale) {
      waterfall.push({
        control: control.name,
        applied: false,
        impact: 0,
        runningScore: round1(running),
        reason: !control.verified
          ? 'No credit: control is unverified.'
          : `No credit: last verified ${Math.round(ageHours)}h ago, exceeds ${control.maxAgeHours}h freshness requirement.`,
      });
      continue;
    }
    running = round1(running - control.effect);
    totalReduction = round1(totalReduction + control.effect);
    waterfall.push({
      control: control.name,
      applied: true,
      impact: -control.effect,
      runningScore: running,
    });
  }

  const residualScore = round1(Math.max(0, running));
  const { band } = bandFor(RISK_BANDS, residualScore);
  const { priority, rationale, constraints } = derivePriority(residualScore, band, input.evidence ?? {});

  return {
    contributions,
    inherentScore,
    identityConfidence: input.identityConfidence,
    confidenceAdjustedScore,
    waterfall,
    totalReduction,
    residualScore,
    band,
    priority,
    priorityRationale: rationale,
    constraints,
  };
}

/**
 * DEC-RISK-031 v4.1 — the authoritative decision rule (p.29), plus the hard
 * constraints and force-elevation overrides printed alongside it.
 */
function derivePriority(
  residual: number,
  band: RiskBand,
  ev: NonNullable<CompositeRiskInput['evidence']>,
): { priority: Priority; rationale: string[]; constraints: string[] } {
  const rationale: string[] = [];
  const constraints: string[] = [];

  // Baseline priority follows the band.
  let priority: Priority =
    band === 'CRITICAL' ? 'P1' : band === 'HIGH' ? 'P2' : band === 'ELEVATED' ? 'P3' : 'P4';
  rationale.push(`Residual score ${residual} bands as ${band} → baseline ${priority}.`);

  // ── Hard constraint: no automatic Critical from CVSS alone ────────────────
  if (ev.cvssOnly && priority === 'P1') {
    priority = 'P2';
    constraints.push(
      'HARD CONSTRAINT: no automatic Critical solely from CVSS or any single scoring system. Priority capped at P2 pending corroborating evidence.',
    );
  }

  // ── DEC-RISK-031: high criticality + verified threat + corroborating behavior ──
  if (ev.businessCriticality === 'high' && ev.verifiedThreatEvidence && ev.corroboratingBehaviorHigh) {
    if (priority === 'P3' || priority === 'P4') {
      priority = 'P2';
    }
    rationale.push(
      'DEC-RISK-031: high criticality + verified threat evidence + corroborating behavior High or above ⇒ priority at least P2.',
    );
  }

  // ── DEC-RISK-031: active exploitation or Restricted-data exfiltration ⇒ P1 ──
  if (ev.activeExploitation || ev.restrictedDataExfiltrated) {
    priority = 'P1';
    rationale.push(
      `DEC-RISK-031: ${ev.activeExploitation ? 'active exploitation in progress' : 'observed Restricted-data exfiltration'} ⇒ P1.`,
    );
  }

  // ── Force-elevation overrides (p.29) ─────────────────────────────────────
  const overrides: [boolean, string][] = [
    [!!ev.crownJewelReachable, 'Crown-jewel asset reachability'],
    [!!ev.repeatedGuardrailBypass, 'Repeated guardrail / policy bypass'],
    [!!ev.safetyOrRegulatoryBoundaryAtRisk, 'Safety or regulatory boundary at risk'],
  ];
  for (const [active, label] of overrides) {
    if (active && (priority === 'P3' || priority === 'P4')) {
      priority = 'P2';
      rationale.push(`OVERRIDE (force elevation): ${label}.`);
    }
  }

  // ── Standing constraints, restated on every decision ─────────────────────
  constraints.push('Verified preventive controls reduce the residual score but never the evidence severity.');
  constraints.push('Audit evidence must be preserved — raw events and artifacts are never deleted or altered.');
  if (band === 'HIGH' || band === 'CRITICAL') {
    constraints.push('Human approval is required for any high-business-impact response.');
  }

  return { priority, rationale, constraints };
}

/** Scenario projection (p.30) — what the residual becomes under an assumption. */
export function projectScenario(
  base: CompositeRiskInput,
  change: Partial<CompositeRiskInput>,
): CompositeRiskResult {
  return scoreCompositeRisk({ ...base, ...change });
}
