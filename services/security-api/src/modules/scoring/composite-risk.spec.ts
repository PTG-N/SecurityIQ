/**
 * GOLDEN TEST — worked example printed on compendium p.30.
 * RISK-284 must produce residual 59.8 · ELEVATED · P2.
 */
import { Control, projectScenario, scoreCompositeRisk } from './composite-risk';

const NOW = new Date('2026-05-12T10:30:00Z');

const freshControl = (id: string, name: string, effect: number): Control => ({
  id, name, effect, verified: true,
  lastVerifiedAt: new Date('2026-05-12T10:00:00Z'),
  maxAgeHours: 24,
});

const RISK_284 = {
  exposure: 72,
  behavior: 71,
  agentRisk: 65,
  relationshipRisk: 58,
  businessImpact: 90,
  threatChangeUrgency: 70,
  identityConfidence: 94,
  now: NOW,
  controls: [
    freshControl('CTRL-EDR-02', 'Verified EDR Controls (Fresh)', 4.5),
    freshControl('CTRL-EGR-05', 'Verified Egress Controls (Block)', 3.4),
    freshControl('CTRL-OTH-01', 'Other Compensating Controls', 0.0),
  ],
  evidence: {
    businessCriticality: 'high' as const,
    verifiedThreatEvidence: true,
    corroboratingBehaviorHigh: true,
  },
};

describe('D5 composite risk — golden example RISK-284 (p.30)', () => {
  const result = scoreCompositeRisk(RISK_284);

  it('reproduces the printed weighted contributions', () => {
    const byKey = Object.fromEntries(result.contributions.map((c) => [c.key, c.weighted]));
    expect(byKey.exposure).toBe(14.4);
    expect(byKey.behavior).toBe(14.2);
    expect(byKey.agentRisk).toBe(9.75);
    expect(byKey.relationshipRisk).toBe(8.7);
    expect(byKey.businessImpact).toBe(18.0);
    expect(byKey.threatChangeUrgency).toBe(7.0);
  });

  it('produces inherent risk score 72.05', () => {
    expect(result.inherentScore).toBe(72.05);
  });

  it('applies identity confidence as a multiplier, giving 67.7', () => {
    expect(result.confidenceAdjustedScore).toBe(67.7);
  });

  it('walks the control waterfall to 63.2 then 59.8', () => {
    const applied = result.waterfall.filter((s) => s.applied);
    expect(applied[0].runningScore).toBe(63.2);
    expect(applied[1].runningScore).toBe(59.8);
    expect(result.totalReduction).toBe(7.9);
  });

  it('produces residual risk score 59.8', () => {
    expect(result.residualScore).toBe(59.8);
  });

  it('bands as ELEVATED with priority P2', () => {
    expect(result.band).toBe('ELEVATED');
    expect(result.priority).toBe('P2');
  });

  it('explains why P2 was reached via DEC-RISK-031', () => {
    expect(result.priorityRationale.join(' ')).toMatch(/DEC-RISK-031/);
  });
});

describe('D5 confidence gate', () => {
  it('reduces trust in the score rather than adding risk', () => {
    const high = scoreCompositeRisk({ ...RISK_284, identityConfidence: 100 });
    const low = scoreCompositeRisk({ ...RISK_284, identityConfidence: 50 });
    // Same inherent risk; low confidence yields a LOWER, less-trusted score.
    expect(low.inherentScore).toBe(high.inherentScore);
    expect(low.confidenceAdjustedScore).toBeLessThan(high.confidenceAdjustedScore);
  });
});

describe('D5 hard constraints (p.29)', () => {
  it('gives no credit for an unverified control', () => {
    const result = scoreCompositeRisk({
      ...RISK_284,
      controls: [{ id: 'C1', name: 'Unverified EDR', effect: 20, verified: false,
        lastVerifiedAt: NOW, maxAgeHours: 24 }],
    });
    expect(result.totalReduction).toBe(0);
    expect(result.waterfall[0].reason).toMatch(/unverified/i);
  });

  it('gives no credit for a stale control', () => {
    const result = scoreCompositeRisk({
      ...RISK_284,
      controls: [{ id: 'C1', name: 'Stale EDR', effect: 20, verified: true,
        lastVerifiedAt: new Date('2026-05-01T10:00:00Z'), maxAgeHours: 24 }],
    });
    expect(result.totalReduction).toBe(0);
    expect(result.waterfall[0].reason).toMatch(/freshness/i);
  });

  it('refuses to make something Critical on CVSS alone', () => {
    const result = scoreCompositeRisk({
      exposure: 100, behavior: 100, agentRisk: 100, relationshipRisk: 100,
      businessImpact: 100, threatChangeUrgency: 100,
      identityConfidence: 100, now: NOW,
      evidence: { cvssOnly: true },
    });
    expect(result.band).toBe('CRITICAL');
    expect(result.priority).toBe('P2'); // capped, not P1
    expect(result.constraints.join(' ')).toMatch(/HARD CONSTRAINT/);
  });

  it('always restates that controls do not erase evidence severity', () => {
    const result = scoreCompositeRisk(RISK_284);
    expect(result.constraints.join(' ')).toMatch(/never the evidence severity/);
  });

  it('requires human approval for high-impact response', () => {
    const result = scoreCompositeRisk({
      ...RISK_284, identityConfidence: 100, controls: [],
    });
    expect(result.band).toBe('HIGH');
    expect(result.constraints.join(' ')).toMatch(/Human approval is required/);
  });
});

describe('D5 priority overrides (p.29)', () => {
  it('escalates to P1 on active exploitation', () => {
    const result = scoreCompositeRisk({
      ...RISK_284, evidence: { ...RISK_284.evidence, activeExploitation: true },
    });
    expect(result.priority).toBe('P1');
  });

  it('escalates to P1 on observed Restricted-data exfiltration', () => {
    const result = scoreCompositeRisk({
      ...RISK_284, evidence: { ...RISK_284.evidence, restrictedDataExfiltrated: true },
    });
    expect(result.priority).toBe('P1');
  });

  it('force-elevates a low-band case when a crown jewel is reachable', () => {
    const result = scoreCompositeRisk({
      exposure: 20, behavior: 20, agentRisk: 20, relationshipRisk: 20,
      businessImpact: 20, threatChangeUrgency: 20,
      identityConfidence: 100, now: NOW,
      evidence: { crownJewelReachable: true },
    });
    expect(result.band).toBe('LOW');
    expect(result.priority).toBe('P2');
    expect(result.priorityRationale.join(' ')).toMatch(/force elevation/i);
  });
});

describe('D5 scenario projection (p.30)', () => {
  it('projects the residual after the patch is applied', () => {
    const patched = projectScenario(RISK_284, { exposure: 10, threatChangeUrgency: 20 });
    expect(patched.residualScore).toBeLessThan(scoreCompositeRisk(RISK_284).residualScore);
    expect(patched.band).toBe('GUARDED');
  });

  it('projects the residual rising if EDR control coverage degrades', () => {
    const degraded = projectScenario(RISK_284, { controls: [] });
    expect(degraded.residualScore).toBe(67.7);
    expect(degraded.band).toBe('HIGH');
  });
});
