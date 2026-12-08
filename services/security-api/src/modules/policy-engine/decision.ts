/**
 * Unified policy decision model.
 *
 * ── WHY ONE ENGINE ───────────────────────────────────────────────────────────
 * Data Security ("may this data reach that destination?") and AI Security
 * ("may this agent invoke that tool on that data?") are the same question with
 * different subjects: an actor, acting on a resource, toward a destination,
 * under a policy. Building two engines would guarantee they drift, and a
 * security control that behaves differently depending on which code path
 * reached it is worse than one that is merely strict.
 *
 * ── DETERMINISM ──────────────────────────────────────────────────────────────
 * Evaluation is a pure function. No model, no network call, no clock beyond the
 * evaluation timestamp passed in. Same request in, same decision out — which is
 * what makes a BLOCK defensible when someone challenges it.
 */

export type Decision = 'ALLOW' | 'MONITOR' | 'WARN' | 'RESTRICT' | 'BLOCK';

/**
 * Severity ordering. When several rules match, the MOST restrictive wins —
 * never the last one evaluated, and never an average.
 */
export const DECISION_RANK: Record<Decision, number> = {
  ALLOW: 0, MONITOR: 1, WARN: 2, RESTRICT: 3, BLOCK: 4,
};

export function mostRestrictive(decisions: Decision[]): Decision {
  if (decisions.length === 0) return 'ALLOW';
  return decisions.reduce((worst, d) => (DECISION_RANK[d] > DECISION_RANK[worst] ? d : worst), 'ALLOW');
}

export type Classification = 'restricted' | 'confidential' | 'internal' | 'public';

export const CLASSIFICATION_RANK: Record<Classification, number> = {
  public: 0, internal: 1, confidential: 2, restricted: 3,
};

export type TrustState = 'APPROVED' | 'KNOWN' | 'CONDITIONAL' | 'UNVERIFIED' | 'DENIED' | 'EXPIRED';

/** The subject of a policy evaluation — deliberately shared by both domains. */
export interface PolicyRequest {
  /** data_movement | agent_tool | agent_data_access | agent_destination */
  kind: 'data_movement' | 'agent_tool' | 'agent_data_access' | 'agent_destination';

  actor: {
    type: 'user' | 'process' | 'ai_agent';
    id: string;
    /** For agents: declared tools/scopes. For users: role. */
    authorizedTools?: string[];
    authorizedDataScopes?: string[];
    owner?: string | null;
    /** D1 identity confidence of the device the actor runs on. */
    identityConfidence?: number;
  };

  device?: {
    deviceId: string;
    businessCriticality?: 'high' | 'medium' | 'low';
    /** Failing critical controls make the device a poor custodian of data. */
    failingCriticalControls?: number;
  };

  resource?: {
    /** Tool name, data asset id, or dataset name. */
    id: string;
    classification?: Classification;
    /** Data scope the resource belongs to, for agent scope checks. */
    scope?: string | null;
  };

  destination?: {
    id: string;
    trustState?: TrustState;
    internal?: boolean;
    /** Bytes about to leave, when known. */
    volumeBytes?: number;
  };

  evaluatedAt: Date;
}

export interface RuleOutcome {
  ruleId: string;
  decision: Decision;
  reason: string;
  /** Evidence keys that justified this outcome. */
  factors: Record<string, unknown>;
}

export interface PolicyEvaluation {
  decision: Decision;
  /** Every rule that matched, not just the winner — an operator challenging a
   *  BLOCK needs to see everything that contributed. */
  matched: RuleOutcome[];
  /** Rules that were evaluated and did not match, for "why was this allowed?" */
  evaluatedCount: number;
  explanation: string;
  /** Actions the decision implies, for the response layer to propose. */
  recommendedActions: string[];
  request: PolicyRequest;
}

export interface PolicyRuleDef {
  ruleId: string;
  name: string;
  /** Which request kinds this rule applies to. */
  appliesTo: PolicyRequest['kind'][];
  /** Returns null when the rule does not match. */
  evaluate(req: PolicyRequest): RuleOutcome | null;
}

export function isSensitive(c?: Classification): boolean {
  return c === 'restricted' || c === 'confidential';
}

export function isUntrusted(t?: TrustState): boolean {
  return t === 'UNVERIFIED' || t === 'DENIED' || t === 'EXPIRED' || t === undefined;
}
