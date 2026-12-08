/**
 * D1 · Endpoint Identity Confidence & Scoring Model  (compendium p.10)
 *
 * "Confidence is measurable, explainable, and continuously revised as evidence
 * changes." This is IDENTITY CONFIDENCE, NOT CYBER RISK — the source states
 * that distinction on the page itself, and D5 consumes this as a gate rather
 * than as an additive risk input.
 */
import {
  Adjustment, Contribution, IDENTITY_BANDS, IdentityBand,
  bandFor, round2, sumWeighted, weigh,
} from './bands';

export const IDENTITY_COMPONENTS = [
  { key: 'completeness', label: 'Completeness', weight: 0.20,
    description: 'Extent of identity attributes populated and validated.' },
  { key: 'freshness', label: 'Freshness', weight: 0.20,
    description: 'Recency of the most relevant identity evidence.' },
  { key: 'sourceAuthority', label: 'Source Authority', weight: 0.25,
    description: 'Trust level of primary sources providing identity evidence.' },
  { key: 'crossSourceConsistency', label: 'Cross-Source Consistency', weight: 0.20,
    description: 'Alignment of identity claims across independent sources.' },
  { key: 'verificationStrength', label: 'Verification Strength', weight: 0.15,
    description: 'Strength of cryptographic attestation and validation methods.' },
] as const;

export interface IdentityConfidenceInput {
  completeness: number;
  freshness: number;
  sourceAuthority: number;
  crossSourceConsistency: number;
  verificationStrength: number;
  adjustments?: Adjustment[];
}

export interface IdentityConfidenceResult {
  contributions: Contribution[];
  baseScore: number;
  adjustments: Adjustment[];
  score: number;
  band: IdentityBand;
  meaning: string;
  /** Renders the explainability card on p.10: what lifted the score, what dragged it. */
  boosters: string[];
  penalties: string[];
}

export function scoreIdentityConfidence(input: IdentityConfidenceInput): IdentityConfidenceResult {
  const contributions = weigh(IDENTITY_COMPONENTS as any, input as any);
  const baseScore = round2(sumWeighted(contributions));

  const adjustments = input.adjustments ?? [];
  const adjusted = adjustments.reduce((total, a) => total + a.delta, baseScore);
  const score = round2(Math.min(100, Math.max(0, adjusted)));
  const { band, meaning } = bandFor(IDENTITY_BANDS, score);

  return {
    contributions,
    baseScore,
    adjustments,
    score,
    band,
    meaning,
    boosters: adjustments.filter((a) => a.delta > 0).map((a) => a.reason),
    penalties: adjustments.filter((a) => a.delta < 0).map((a) => a.reason),
  };
}

/**
 * Identity confidence gates what may be automated. This is the mechanical form
 * of the D5 hard constraint "no auto-containment or disabling actions when
 * identity confidence is low" (p.29) — a rule that must live in code, not in a
 * runbook, because the whole point is that it cannot be skipped under pressure.
 */
export function automationEligibility(score: number): {
  mayAutomate: boolean;
  mayAutoContain: boolean;
  reason: string;
} {
  const { band } = bandFor(IDENTITY_BANDS, score);
  switch (band) {
    case 'TRUSTED':
      return { mayAutomate: true, mayAutoContain: true,
        reason: 'Identity is TRUSTED; automated containment is permitted.' };
    case 'HIGH':
      return { mayAutomate: true, mayAutoContain: false,
        reason: 'Identity is HIGH; automation permitted but containment requires approval.' };
    default:
      return { mayAutomate: false, mayAutoContain: false,
        reason: `Identity confidence is ${band}; no automated action against this entity.` };
  }
}
