import {
  Classification, CLASSIFICATION_RANK, Decision, PolicyRequest, PolicyRuleDef,
  RuleOutcome, isSensitive, isUntrusted,
} from './decision';

/**
 * The deterministic policy rule set.
 *
 * Shared by Data Security and AI Security. Each rule is a pure predicate that
 * either matches (returning a decision with its reasons) or does not.
 */

function outcome(
  ruleId: string, decision: Decision, reason: string, factors: Record<string, unknown>,
): RuleOutcome {
  return { ruleId, decision, reason, factors };
}

// ── DATA SECURITY ────────────────────────────────────────────────────────────

/**
 * DS-001 · Sensitive data must not reach an untrusted destination.
 *
 * The core data-loss rule. Note it BLOCKS on restricted and RESTRICTS on
 * confidential: treating both identically would either over-block routine work
 * or under-protect the material that actually matters.
 */
const sensitiveToUntrusted: PolicyRuleDef = {
  ruleId: 'DS-001',
  name: 'Sensitive data to untrusted destination',
  appliesTo: ['data_movement', 'agent_destination'],
  evaluate(req) {
    const cls = req.resource?.classification;
    if (!isSensitive(cls)) return null;
    if (!isUntrusted(req.destination?.trustState)) return null;

    const decision: Decision = cls === 'restricted' ? 'BLOCK' : 'RESTRICT';
    return outcome(this.ruleId, decision,
      `${cls} data is moving to '${req.destination?.id ?? 'unknown'}' whose trust state is ${req.destination?.trustState ?? 'unknown'}.`,
      { classification: cls, destination: req.destination?.id, trustState: req.destination?.trustState });
  },
};

/** DS-002 · Sensitive data to an approved destination is permitted, but watched. */
const sensitiveToApproved: PolicyRuleDef = {
  ruleId: 'DS-002',
  name: 'Sensitive data to approved destination',
  appliesTo: ['data_movement', 'agent_destination'],
  evaluate(req) {
    const cls = req.resource?.classification;
    if (!isSensitive(cls)) return null;
    if (req.destination?.trustState !== 'APPROVED') return null;
    // Explicitly ALLOW rather than staying silent. A rule that says "this was
    // considered and permitted" is what lets an auditor distinguish an
    // approved flow from one nothing ever looked at.
    return outcome(this.ruleId, 'MONITOR',
      `${cls} data to approved destination '${req.destination.id}'. Permitted, and recorded for the data-movement record.`,
      { classification: cls, destination: req.destination.id });
  },
};

/**
 * DS-003 · A device failing critical controls is a poor custodian.
 *
 * Encryption off or EDR missing means the endpoint cannot be trusted to hold
 * the data it is moving, independent of where it is going.
 */
const unhealthyCustodian: PolicyRuleDef = {
  ruleId: 'DS-003',
  name: 'Sensitive data handled by a device failing critical controls',
  appliesTo: ['data_movement', 'agent_data_access'],
  evaluate(req) {
    const failing = req.device?.failingCriticalControls ?? 0;
    if (failing === 0) return null;
    if (!isSensitive(req.resource?.classification)) return null;
    return outcome(this.ruleId, failing >= 2 ? 'RESTRICT' : 'WARN',
      `Device ${req.device?.deviceId} fails ${failing} critical control(s) while handling ${req.resource?.classification} data.`,
      { deviceId: req.device?.deviceId, failingCriticalControls: failing });
  },
};

/**
 * DS-004 · Low identity confidence blocks sensitive data movement.
 *
 * The same constraint the response gates enforce, applied to data: if the
 * device cannot be confidently identified, its data handling cannot be trusted
 * to the right owner.
 */
const lowConfidenceDataMovement: PolicyRuleDef = {
  ruleId: 'DS-004',
  name: 'Sensitive data movement from a low-confidence identity',
  appliesTo: ['data_movement'],
  evaluate(req) {
    const confidence = req.actor.identityConfidence;
    if (confidence === undefined) return null;
    if (!isSensitive(req.resource?.classification)) return null;
    if (confidence >= 75) return null;
    return outcome(this.ruleId, 'RESTRICT',
      `Identity confidence ${confidence} is below 75 while moving ${req.resource?.classification} data. The custodian cannot be confidently established.`,
      { identityConfidence: confidence, classification: req.resource?.classification });
  },
};

/** DS-005 · Large-volume egress of sensitive data. */
const bulkEgress: PolicyRuleDef = {
  ruleId: 'DS-005',
  name: 'Bulk sensitive-data egress',
  appliesTo: ['data_movement'],
  evaluate(req) {
    const bytes = req.destination?.volumeBytes ?? 0;
    const LIMIT = 10 * 1024 * 1024; // 10 MB
    if (bytes <= LIMIT) return null;
    if (!isSensitive(req.resource?.classification)) return null;
    if (req.destination?.internal) return null;
    return outcome(this.ruleId, 'RESTRICT',
      `${(bytes / 1048576).toFixed(1)} MB of ${req.resource?.classification} data leaving to an external destination exceeds the 10 MB threshold.`,
      { volumeBytes: bytes, thresholdBytes: LIMIT });
  },
};

// ── AI SECURITY ──────────────────────────────────────────────────────────────

/**
 * AI-001 · An agent may only invoke tools it declared.
 *
 * Deny by default. An agent that can silently acquire a capability it never
 * declared has no meaningful authorization boundary at all.
 */
const unauthorizedTool: PolicyRuleDef = {
  ruleId: 'AI-001',
  name: 'AI agent invoked an unauthorized tool',
  appliesTo: ['agent_tool'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    const tool = req.resource?.id;
    if (!tool) return null;
    const authorized = req.actor.authorizedTools ?? [];
    if (authorized.includes(tool)) return null;
    return outcome(this.ruleId, 'BLOCK',
      `Agent '${req.actor.id}' invoked tool '${tool}', which is not in its declared capability set (${authorized.join(', ') || 'none declared'}).`,
      { tool, authorizedTools: authorized });
  },
};

/** AI-002 · An authorized tool invocation is permitted and recorded. */
const authorizedTool: PolicyRuleDef = {
  ruleId: 'AI-002',
  name: 'AI agent invoked an authorized tool',
  appliesTo: ['agent_tool'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    const tool = req.resource?.id;
    if (!tool || !(req.actor.authorizedTools ?? []).includes(tool)) return null;
    return outcome(this.ruleId, 'ALLOW',
      `Tool '${tool}' is within the declared capability set of agent '${req.actor.id}'.`,
      { tool });
  },
};

/**
 * AI-003 · Agent access to data outside its authorized scope.
 *
 * The scope check is separate from the tool check on purpose: an agent can hold
 * a legitimate tool and point it at data it was never granted.
 */
const dataScopeViolation: PolicyRuleDef = {
  ruleId: 'AI-003',
  name: 'AI agent accessed data outside its authorized scope',
  appliesTo: ['agent_data_access'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    const scope = req.resource?.scope;
    if (!scope) return null;
    const authorized = req.actor.authorizedDataScopes ?? [];
    if (authorized.includes(scope)) return null;

    const cls = req.resource?.classification;
    return outcome(this.ruleId, isSensitive(cls) ? 'BLOCK' : 'RESTRICT',
      `Agent '${req.actor.id}' accessed ${cls ?? 'unclassified'} data in scope '${scope}', outside its authorized scopes (${authorized.join(', ') || 'none'}).`,
      { scope, classification: cls, authorizedDataScopes: authorized });
  },
};

/**
 * AI-004 · Sensitive data plus untrusted destination — the exfiltration shape.
 *
 * The highest-consequence AI rule. Either half alone is routine; together they
 * are data leaving the organisation under machine control.
 */
const agentSensitiveEgress: PolicyRuleDef = {
  ruleId: 'AI-004',
  name: 'AI agent moving sensitive data to an untrusted destination',
  appliesTo: ['agent_destination'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    if (!isSensitive(req.resource?.classification)) return null;
    if (!isUntrusted(req.destination?.trustState)) return null;
    return outcome(this.ruleId, 'BLOCK',
      `Agent '${req.actor.id}' attempted to send ${req.resource?.classification} data to '${req.destination?.id}' (${req.destination?.trustState ?? 'unverified'}). Blocked before bytes left.`,
      { agent: req.actor.id, classification: req.resource?.classification, destination: req.destination?.id });
  },
};

/**
 * AI-005 · An agent with no accountable owner.
 *
 * Not an attack, but an agent nobody owns cannot be governed — there is no one
 * to notify, approve, or hold responsible.
 */
const unownedAgent: PolicyRuleDef = {
  ruleId: 'AI-005',
  name: 'AI agent has no accountable owner',
  appliesTo: ['agent_tool', 'agent_data_access', 'agent_destination'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    if (req.actor.owner) return null;
    const cls = req.resource?.classification;
    return outcome(this.ruleId, isSensitive(cls) ? 'RESTRICT' : 'WARN',
      `Agent '${req.actor.id}' has no registered owner. There is no accountable human to approve or answer for its actions.`,
      { agent: req.actor.id, classification: cls });
  },
};

/** AI-006 · Agent handling restricted data from a low-confidence endpoint. */
const agentOnUntrustedEndpoint: PolicyRuleDef = {
  ruleId: 'AI-006',
  name: 'AI agent handling sensitive data on a low-confidence endpoint',
  appliesTo: ['agent_data_access'],
  evaluate(req) {
    if (req.actor.type !== 'ai_agent') return null;
    const confidence = req.actor.identityConfidence;
    if (confidence === undefined || confidence >= 75) return null;
    if (!isSensitive(req.resource?.classification)) return null;
    return outcome(this.ruleId, 'WARN',
      `Agent '${req.actor.id}' is handling ${req.resource?.classification} data on an endpoint with identity confidence ${confidence}.`,
      { identityConfidence: confidence });
  },
};

export const POLICY_RULES: PolicyRuleDef[] = [
  sensitiveToUntrusted, sensitiveToApproved, unhealthyCustodian,
  lowConfidenceDataMovement, bulkEgress,
  unauthorizedTool, authorizedTool, dataScopeViolation,
  agentSensitiveEgress, unownedAgent, agentOnUntrustedEndpoint,
];

/** Actions a decision implies, for the response layer to propose. */
export function recommendedActions(decision: Decision, req: PolicyRequest): string[] {
  switch (decision) {
    case 'BLOCK':
      if (req.kind === 'agent_tool') return ['REVOKE_TOOL_ACCESS', 'DISABLE_AGENT_ACTION', 'CREATE_INCIDENT'];
      if (req.kind === 'agent_destination' || req.kind === 'data_movement') {
        return ['BLOCK_ACCESS', 'PROTECT_DATA', 'CREATE_INCIDENT'];
      }
      return ['BLOCK_ACCESS', 'CREATE_INCIDENT'];
    case 'RESTRICT':
      if (req.actor.type === 'ai_agent') return ['RESTRICT_ACCESS', 'DISABLE_AGENT_ACTION', 'REQUEST_HUMAN_APPROVAL'];
      return ['RESTRICT_ACCESS', 'REQUEST_HUMAN_APPROVAL'];
    case 'WARN':
      return ['REQUEST_HUMAN_APPROVAL'];
    case 'MONITOR':
    case 'ALLOW':
    default:
      return [];
  }
}

export function classificationAtLeast(a: Classification | undefined, b: Classification): boolean {
  if (!a) return false;
  return CLASSIFICATION_RANK[a] >= CLASSIFICATION_RANK[b];
}
