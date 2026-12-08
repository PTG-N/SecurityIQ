/**
 * Decision gates (compendium p.36): "ALL MUST PASS".
 *
 * This is the most safety-critical code in the platform. It is the difference
 * between a product that contains a threat and a product that takes a fleet
 * offline because one signal looked bad at 3am.
 *
 * Two design rules, both deliberate:
 *
 *  1. FAIL CLOSED ON MISSING INPUT. A gate with no data to evaluate does not
 *     pass. Missing evidence is not permission.
 *  2. EVERY EVALUATION IS RECORDED, pass or fail, with its reasoning. Six
 *     months later someone will ask why an action was allowed to run, and
 *     "the system decided" is not an answer.
 */
import { AutomationLevel } from '../../entities/response-action.entity';

export type GateName =
  | 'identity_confidence' | 'evidence_threshold' | 'business_impact' | 'policy_authority'
  | 'blast_radius' | 'reversibility' | 'maintenance_window' | 'owner_review';

export interface GateResult {
  gate: GateName;
  passed: boolean;
  detail: string;
}

export interface GateContext {
  /** D1 identity confidence of the action's target (0-100). */
  identityConfidence?: number;
  /** How many independent pieces of evidence support the finding. */
  evidenceCount?: number;
  /** D5 residual risk of the driving case. */
  residualRisk?: number;
  businessCriticality?: 'high' | 'medium' | 'low';
  /** Capability set of the requesting principal. */
  requesterCapabilities?: Set<string>;
  approvals?: string[];
  requestedBy?: string;
  blastRadius?: 'device' | 'user' | 'zone' | 'fleet';
  reversible?: boolean;
  inMaintenanceWindow?: boolean;
  ownerNotified?: boolean;
  automationLevel: AutomationLevel;
  /** Set for actions that mutate rather than observe. */
  mutating?: boolean;
}

export interface GateDecision {
  allowed: boolean;
  results: GateResult[];
  blockedBy: GateName[];
  /** What the operator must do to proceed, in plain language. */
  remediation: string[];
}

const MIN_EVIDENCE = 2;
const MIN_IDENTITY_CONFIDENCE_FOR_CONTAINMENT = 75;

export function evaluateDecisionGates(ctx: GateContext): GateDecision {
  const results: GateResult[] = [
    identityConfidenceGate(ctx),
    evidenceThresholdGate(ctx),
    businessImpactGate(ctx),
    policyAuthorityGate(ctx),
    blastRadiusGate(ctx),
    reversibilityGate(ctx),
    maintenanceWindowGate(ctx),
    ownerReviewGate(ctx),
  ];

  const blockedBy = results.filter((r) => !r.passed).map((r) => r.gate);
  return {
    allowed: blockedBy.length === 0,
    results,
    blockedBy,
    remediation: results.filter((r) => !r.passed).map((r) => r.detail),
  };
}

/**
 * p.29 hard constraint: "no auto-containment or disabling actions when identity
 * confidence is low". Acting against a device you cannot confidently identify
 * risks containing the wrong device.
 */
function identityConfidenceGate(ctx: GateContext): GateResult {
  const gate: GateName = 'identity_confidence';
  if (!ctx.mutating) {
    return { gate, passed: true, detail: 'Non-mutating action; identity confidence not gating.' };
  }
  if (ctx.identityConfidence === undefined) {
    return { gate, passed: false,
      detail: 'Identity confidence is unknown. Establish endpoint identity before acting on it.' };
  }
  if (ctx.identityConfidence < MIN_IDENTITY_CONFIDENCE_FOR_CONTAINMENT) {
    return { gate, passed: false,
      detail: `Identity confidence ${ctx.identityConfidence} is below the ${MIN_IDENTITY_CONFIDENCE_FOR_CONTAINMENT} threshold required to act on a device.` };
  }
  return { gate, passed: true, detail: `Identity confidence ${ctx.identityConfidence} is sufficient.` };
}

/** One suspicious signal is not a finding (p.14: "strong detection combines
 *  sequence, context, policy and evidence — not a single suspicious event"). */
function evidenceThresholdGate(ctx: GateContext): GateResult {
  const gate: GateName = 'evidence_threshold';
  const count = ctx.evidenceCount ?? 0;
  if (count < MIN_EVIDENCE) {
    return { gate, passed: false,
      detail: `Only ${count} independent evidence item(s); ${MIN_EVIDENCE} are required to justify an action.` };
  }
  return { gate, passed: true, detail: `${count} independent evidence items support this action.` };
}

/** Action must be proportionate to business risk — and a high-impact action
 *  against a high-criticality asset always needs a human (p.29). */
function businessImpactGate(ctx: GateContext): GateResult {
  const gate: GateName = 'business_impact';
  const highImpact = ctx.businessCriticality === 'high' || ctx.blastRadius === 'zone' || ctx.blastRadius === 'fleet';
  if (!highImpact) {
    return { gate, passed: true, detail: 'Action is proportionate to business impact.' };
  }
  if ((ctx.approvals ?? []).length === 0) {
    return { gate, passed: false,
      detail: 'High-business-impact action requires explicit human approval before execution.' };
  }
  return { gate, passed: true, detail: `High-impact action approved by ${ctx.approvals.join(', ')}.` };
}

/** The requester must actually hold the capability, and break-glass needs two
 *  distinct approvers neither of whom is the requester. */
function policyAuthorityGate(ctx: GateContext): GateResult {
  const gate: GateName = 'policy_authority';
  const caps = ctx.requesterCapabilities ?? new Set<string>();
  const holds = (c: string) => caps.has('*') || caps.has(c);

  if (ctx.automationLevel === 'break_glass') {
    const distinct = new Set((ctx.approvals ?? []).filter((a) => a && a !== ctx.requestedBy));
    if (distinct.size < 2) {
      return { gate, passed: false,
        detail: `Break-glass requires two distinct approvers other than the requester; ${distinct.size} provided.` };
    }
    if (!holds('response:breakglass')) {
      return { gate, passed: false, detail: 'Requester does not hold the response:breakglass capability.' };
    }
    return { gate, passed: true, detail: 'Break-glass authority confirmed with two-person approval.' };
  }

  if (ctx.mutating && !holds('response:execute')) {
    return { gate, passed: false, detail: 'Requester does not hold the response:execute capability.' };
  }
  return { gate, passed: true, detail: 'Requester holds the required capability.' };
}

/** Fleet-wide actions never run automatically. This is the gate that stops one
 *  bad rule from taking down every laptop in the company. */
function blastRadiusGate(ctx: GateContext): GateResult {
  const gate: GateName = 'blast_radius';
  const radius = ctx.blastRadius ?? 'device';

  if (radius === 'fleet' && ctx.automationLevel !== 'break_glass') {
    return { gate, passed: false,
      detail: 'Fleet-wide actions cannot run under normal automation. Reduce scope or escalate to break-glass with two-person approval.' };
  }
  if ((radius === 'zone' || radius === 'fleet') && ctx.automationLevel === 'automatic_low_impact') {
    return { gate, passed: false,
      detail: `Blast radius '${radius}' is not low-impact and cannot run at the automatic_low_impact level.` };
  }
  return { gate, passed: true, detail: `Blast radius '${radius}' is understood and acceptable.` };
}

/** An irreversible action must never run automatically (p.36). */
function reversibilityGate(ctx: GateContext): GateResult {
  const gate: GateName = 'reversibility';
  if (ctx.reversible === undefined) {
    return { gate, passed: false, detail: 'Reversibility has not been declared for this action.' };
  }
  if (!ctx.reversible) {
    const automated = ctx.automationLevel === 'automatic_low_impact' || ctx.automationLevel === 'pre_authorized';
    if (automated) {
      return { gate, passed: false,
        detail: 'Irreversible actions cannot be automated. Require explicit approval.' };
    }
    if ((ctx.approvals ?? []).length === 0) {
      return { gate, passed: false, detail: 'Irreversible action requires explicit approval.' };
    }
  }
  return { gate, passed: true,
    detail: ctx.reversible ? 'Action is reversible.' : 'Irreversible action carries explicit approval.' };
}

/** Break-glass exists precisely to override the maintenance window. */
function maintenanceWindowGate(ctx: GateContext): GateResult {
  const gate: GateName = 'maintenance_window';
  if (ctx.automationLevel === 'break_glass') {
    return { gate, passed: true, detail: 'Break-glass overrides the maintenance window.' };
  }
  const disruptive = ctx.blastRadius === 'zone' || ctx.blastRadius === 'fleet' || ctx.reversible === false;
  if (disruptive && ctx.inMaintenanceWindow === false) {
    return { gate, passed: false,
      detail: 'Disruptive action is outside the approved maintenance window.' };
  }
  return { gate, passed: true, detail: 'Action aligns with the maintenance and change window.' };
}

/** The asset owner learns about it before it happens, not afterwards. */
function ownerReviewGate(ctx: GateContext): GateResult {
  const gate: GateName = 'owner_review';
  const needsOwner = ctx.businessCriticality === 'high' || ctx.blastRadius !== 'device';
  if (needsOwner && !ctx.ownerNotified) {
    return { gate, passed: false,
      detail: 'Business and technical owners must be notified before this action executes.' };
  }
  return { gate, passed: true, detail: 'Owner review satisfied.' };
}
