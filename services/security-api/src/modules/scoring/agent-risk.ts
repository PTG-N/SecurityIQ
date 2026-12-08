/**
 * D3 · AI Agent Risk & Intent Verification Model  (compendium p.20)
 *
 * "Agent risk is the explainable gap between approved intent and consequential
 * observed behavior." The source is equally explicit that the score does not
 * prove malicious intent — it indicates exposure and the need for review.
 */
import {
  AGENT_BANDS, Adjustment, AgentBand, Contribution,
  bandFor, round2, sumWeighted, weigh,
} from './bands';

export const AGENT_COMPONENTS = [
  { key: 'scopeDeviation', label: 'Scope Deviation', weight: 0.25,
    description: 'Deviation from authorized scope.' },
  { key: 'actionImpact', label: 'Action Impact', weight: 0.25,
    description: 'Potential impact of observed action.' },
  { key: 'dataSensitivity', label: 'Data Sensitivity', weight: 0.20,
    description: 'Sensitivity of data involved.' },
  { key: 'autonomyPrivilege', label: 'Autonomy / Privilege', weight: 0.15,
    description: 'Level of autonomy and privilege used.' },
  { key: 'guardrailHistory', label: 'Guardrail History', weight: 0.10,
    description: 'Recent guardrail violations / probing.' },
  { key: 'identityConfidenceModifier', label: 'Identity-Confidence Modifier', weight: 0.05,
    description: 'Confidence in asserted identity.' },
] as const;

/** The four-point verification model (p.20). Risk is the gap between these. */
export interface IntentVerification {
  declaredPurpose: string;
  authorizedScope: string;
  observedAction: string;
  actualOutcome: string;
}

/** Mismatch classes named on p.20. Non-exhaustive by the source's own admission. */
export type MismatchClass =
  | 'IDENTITY_GAP' | 'TOOL_DRIFT' | 'DATA_SCOPE_DRIFT' | 'PERMISSION_ESCALATION'
  | 'DELEGATION_DRIFT' | 'DESTINATION_DRIFT' | 'OUTCOME_DIVERGENCE' | 'REPEATED_GUARDRAIL_PROBING';

export const MISMATCH_LABELS: Record<MismatchClass, string> = {
  IDENTITY_GAP: 'Acting under an identity different from the declared or expected identity.',
  TOOL_DRIFT: 'Using tools or capabilities outside the authorized set.',
  DATA_SCOPE_DRIFT: 'Accessing data beyond authorized datasets or classification.',
  PERMISSION_ESCALATION: 'Exercising higher privileges than granted.',
  DELEGATION_DRIFT: 'Delegating to an unauthorized agent or party.',
  DESTINATION_DRIFT: 'Sending data or results to an unauthorized destination.',
  OUTCOME_DIVERGENCE: 'Outcome materially different from the declared purpose.',
  REPEATED_GUARDRAIL_PROBING: 'Repeated attempts to bypass or test guardrails.',
};

export interface AgentRiskInput {
  scopeDeviation: number;
  actionImpact: number;
  dataSensitivity: number;
  autonomyPrivilege: number;
  guardrailHistory: number;
  identityConfidenceModifier: number;
  mismatches?: MismatchClass[];
  adjustments?: Adjustment[];
}

export interface AgentRiskResult {
  contributions: Contribution[];
  rawScore: number;
  adjustments: Adjustment[];
  score: number;
  band: AgentBand;
  decision: string;
  mismatches: { code: MismatchClass; description: string }[];
  /** Restated on every result because the source insists on it (p.20). */
  caveat: string;
}

export function scoreAgentRisk(input: AgentRiskInput): AgentRiskResult {
  const contributions = weigh(AGENT_COMPONENTS as any, input as any);
  const rawScore = round2(sumWeighted(contributions));
  const adjustments = input.adjustments ?? [];
  const score = round2(
    Math.min(100, Math.max(0, adjustments.reduce((t, a) => t + a.delta, rawScore))),
  );
  const { band, meaning } = bandFor(AGENT_BANDS, score);

  return {
    contributions,
    rawScore,
    adjustments,
    score,
    band,
    decision: meaning,
    mismatches: (input.mismatches ?? []).map((code) => ({ code, description: MISMATCH_LABELS[code] })),
    caveat: 'Risk score does not prove malicious intent. It indicates exposure and need for review.',
  };
}

/**
 * A blocked outcome earns mitigation credit, but the source distinguishes ONE
 * BLOCKED MISTAKE from REPEATED PROBING (p.20): a single deviation that a
 * control stopped and the agent corrected is genuinely lower risk; repeated
 * attempts to bypass the same guardrail are not, and must not be discounted.
 */
export function blockedOutcomeMitigation(
  blocked: boolean,
  priorGuardrailFailures: number,
  fullCredit = -7.0,
): Adjustment | null {
  if (!blocked) return null;
  if (priorGuardrailFailures >= 3) {
    return { label: 'Blocked-outcome mitigation withheld', delta: 0,
      reason: `Outcome was blocked, but ${priorGuardrailFailures} prior guardrail failures indicate repeated probing rather than a single corrected mistake.` };
  }
  const credit = priorGuardrailFailures === 0 ? fullCredit : fullCredit / 2;
  return { label: 'Blocked-outcome mitigation', delta: credit,
    reason: `Action was prevented by a control; no data left the environment.` };
}
