/**
 * D2 · Behavioral Risk & Baseline Model  (compendium p.15)
 *
 * "A deviation matters when it is rare, sensitive, consequential, and
 * unsupported by legitimate context." The last clause is why approved context
 * is a subtraction rather than a lower deviation score: the behaviour really
 * did deviate, we simply know why.
 */
import {
  Adjustment, BEHAVIOR_BANDS, BehaviorBand, Contribution,
  bandFor, round2, sumWeighted, weigh,
} from './bands';

export const BEHAVIOR_COMPONENTS = [
  { key: 'behavioralDeviation', label: 'Behavioral Deviation', weight: 0.30,
    description: 'How far from baseline.' },
  { key: 'privilegeImpact', label: 'Privilege Impact', weight: 0.20,
    description: 'Risk from privileges used.' },
  { key: 'resourceSensitivity', label: 'Resource Sensitivity', weight: 0.20,
    description: 'Value of assets accessed.' },
  { key: 'sequenceDetectionStrength', label: 'Sequence / Detection Strength', weight: 0.20,
    description: 'Coherence and supporting signals.' },
  { key: 'contextualExposure', label: 'Contextual Exposure', weight: 0.10,
    description: 'Exposure given context.' },
] as const;

export interface BehavioralRiskInput {
  behavioralDeviation: number;
  privilegeImpact: number;
  resourceSensitivity: number;
  sequenceDetectionStrength: number;
  contextualExposure: number;
  adjustments?: Adjustment[];
}

export interface BehavioralRiskResult {
  contributions: Contribution[];
  rawScore: number;
  adjustments: Adjustment[];
  score: number;
  band: BehaviorBand;
  recommendedAction: string;
}

export function scoreBehavioralRisk(input: BehavioralRiskInput): BehavioralRiskResult {
  const contributions = weigh(BEHAVIOR_COMPONENTS as any, input as any);
  const rawScore = round2(sumWeighted(contributions));
  const adjustments = input.adjustments ?? [];
  const score = round2(
    Math.min(100, Math.max(0, adjustments.reduce((t, a) => t + a.delta, rawScore))),
  );
  const { band, meaning } = bandFor(BEHAVIOR_BANDS, score);
  return { contributions, rawScore, adjustments, score, band, recommendedAction: meaning };
}

/**
 * Baseline governance controls (p.15). These are not optional extras — a
 * baseline without a warm-up period produces a flood of false positives on
 * day one, which is how behavioural analytics loses analyst trust permanently.
 */
export interface BaselineGovernance {
  warmUpDays: number;
  minimumSampleSize: number;
  seasonalityAware: boolean;
  excludeApprovedChanges: boolean;
  driftThresholdPct: number;
}

export const DEFAULT_BASELINE_GOVERNANCE: BaselineGovernance = {
  warmUpDays: 14,
  minimumSampleSize: 30,
  seasonalityAware: true,
  excludeApprovedChanges: true,
  driftThresholdPct: 20,
};

/** A baseline still warming up must not score. Returning "not ready" is the
 *  honest answer; scoring against three days of data is not. */
export function baselineReady(
  observedDays: number,
  sampleSize: number,
  gov: BaselineGovernance = DEFAULT_BASELINE_GOVERNANCE,
): { ready: boolean; reason: string } {
  if (observedDays < gov.warmUpDays) {
    return { ready: false, reason: `Baseline warming up: ${observedDays}/${gov.warmUpDays} days observed.` };
  }
  if (sampleSize < gov.minimumSampleSize) {
    return { ready: false, reason: `Insufficient sample: ${sampleSize}/${gov.minimumSampleSize} observations.` };
  }
  return { ready: true, reason: 'Baseline is established and scoring.' };
}
