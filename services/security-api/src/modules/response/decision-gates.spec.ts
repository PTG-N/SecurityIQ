import { GateContext, evaluateDecisionGates } from './decision-gates';

/** A well-formed, low-impact, reversible device action that should pass. */
const baseline = (overrides: Partial<GateContext> = {}): GateContext => ({
  identityConfidence: 93.8,
  evidenceCount: 4,
  residualRisk: 59.8,
  businessCriticality: 'medium',
  requesterCapabilities: new Set(['response:execute']),
  approvals: [],
  requestedBy: 'user-a',
  blastRadius: 'device',
  reversible: true,
  inMaintenanceWindow: true,
  ownerNotified: true,
  automationLevel: 'one_click_approve',
  mutating: true,
  ...overrides,
});

describe('decision gates — the happy path', () => {
  it('allows a reversible, evidenced, device-scoped action', () => {
    const decision = evaluateDecisionGates(baseline());
    expect(decision.allowed).toBe(true);
    expect(decision.blockedBy).toHaveLength(0);
  });

  it('records an evaluation for all eight gates regardless of outcome', () => {
    expect(evaluateDecisionGates(baseline()).results).toHaveLength(8);
    expect(evaluateDecisionGates(baseline({ evidenceCount: 0 })).results).toHaveLength(8);
  });
});

describe('gates fail closed on missing input', () => {
  it('blocks when identity confidence is unknown', () => {
    const decision = evaluateDecisionGates(baseline({ identityConfidence: undefined }));
    expect(decision.allowed).toBe(false);
    expect(decision.blockedBy).toContain('identity_confidence');
  });

  it('blocks when reversibility was never declared', () => {
    const decision = evaluateDecisionGates(baseline({ reversible: undefined }));
    expect(decision.blockedBy).toContain('reversibility');
  });

  it('blocks on insufficient evidence', () => {
    const decision = evaluateDecisionGates(baseline({ evidenceCount: 1 }));
    expect(decision.blockedBy).toContain('evidence_threshold');
  });
});

describe('identity confidence gate — the p.29 hard constraint', () => {
  it('blocks a mutating action against a low-confidence device', () => {
    const decision = evaluateDecisionGates(baseline({ identityConfidence: 60 }));
    expect(decision.blockedBy).toContain('identity_confidence');
  });

  it('does not gate a non-mutating action on identity confidence', () => {
    const decision = evaluateDecisionGates(
      baseline({ identityConfidence: 20, mutating: false, requesterCapabilities: new Set() }),
    );
    expect(decision.blockedBy).not.toContain('identity_confidence');
  });
});

describe('blast radius gate', () => {
  it('refuses a fleet-wide action under normal automation', () => {
    const decision = evaluateDecisionGates(baseline({
      blastRadius: 'fleet', automationLevel: 'pre_authorized',
      approvals: ['user-b'], businessCriticality: 'low',
    }));
    expect(decision.blockedBy).toContain('blast_radius');
    expect(decision.remediation.join(' ')).toMatch(/Reduce scope or escalate to break-glass/);
  });

  it('refuses a zone-wide action at the automatic_low_impact level', () => {
    const decision = evaluateDecisionGates(baseline({
      blastRadius: 'zone', automationLevel: 'automatic_low_impact', approvals: ['user-b'],
    }));
    expect(decision.blockedBy).toContain('blast_radius');
  });
});

describe('reversibility gate', () => {
  it('refuses to automate an irreversible action', () => {
    const decision = evaluateDecisionGates(baseline({
      reversible: false, automationLevel: 'automatic_low_impact',
    }));
    expect(decision.blockedBy).toContain('reversibility');
  });

  it('allows an irreversible action that carries explicit approval', () => {
    const decision = evaluateDecisionGates(baseline({
      reversible: false, automationLevel: 'one_click_approve',
      approvals: ['user-b'], inMaintenanceWindow: true,
    }));
    expect(decision.blockedBy).not.toContain('reversibility');
  });
});

describe('business impact gate', () => {
  it('requires human approval on a high-criticality asset', () => {
    const decision = evaluateDecisionGates(baseline({ businessCriticality: 'high', approvals: [] }));
    expect(decision.blockedBy).toContain('business_impact');
  });

  it('accepts an approved high-impact action', () => {
    const decision = evaluateDecisionGates(baseline({
      businessCriticality: 'high', approvals: ['ciso'], ownerNotified: true,
    }));
    expect(decision.blockedBy).not.toContain('business_impact');
  });
});

describe('policy authority gate', () => {
  it('blocks a requester without response:execute', () => {
    const decision = evaluateDecisionGates(baseline({ requesterCapabilities: new Set(['case:read']) }));
    expect(decision.blockedBy).toContain('policy_authority');
  });

  it('requires two distinct approvers for break-glass', () => {
    const decision = evaluateDecisionGates(baseline({
      automationLevel: 'break_glass',
      requesterCapabilities: new Set(['response:breakglass']),
      approvals: ['user-a', 'user-b'], requestedBy: 'user-a', // one is the requester
    }));
    expect(decision.blockedBy).toContain('policy_authority');
  });

  it('accepts break-glass with two approvers who are not the requester', () => {
    const decision = evaluateDecisionGates(baseline({
      automationLevel: 'break_glass', blastRadius: 'fleet',
      requesterCapabilities: new Set(['response:breakglass', 'response:execute']),
      approvals: ['user-b', 'user-c'], requestedBy: 'user-a',
      businessCriticality: 'low', ownerNotified: true,
    }));
    expect(decision.allowed).toBe(true);
  });
});

describe('maintenance window and owner review', () => {
  it('blocks a disruptive action outside the change window', () => {
    const decision = evaluateDecisionGates(baseline({
      blastRadius: 'zone', approvals: ['user-b'], inMaintenanceWindow: false, ownerNotified: true,
    }));
    expect(decision.blockedBy).toContain('maintenance_window');
  });

  it('blocks when the owner has not been notified of a non-device action', () => {
    const decision = evaluateDecisionGates(baseline({
      blastRadius: 'user', approvals: ['user-b'], ownerNotified: false,
    }));
    expect(decision.blockedBy).toContain('owner_review');
  });
});
