/**
 * GOLDEN TEST — worked example printed on compendium p.15.
 * Session S-8831 must produce 71 · HIGH · CONTAIN WITH APPROVAL.
 */
import { baselineReady, scoreBehavioralRisk } from './behavioral-risk';

describe('D2 behavioral risk — golden example S-8831 (p.15)', () => {
  const result = scoreBehavioralRisk({
    behavioralDeviation: 86,
    privilegeImpact: 55,
    resourceSensitivity: 90,
    sequenceDetectionStrength: 91,
    contextualExposure: 60,
    adjustments: [
      { label: 'Approved context', delta: -8.0, reason: 'known finance close activity' },
    ],
  });

  it('reproduces the printed weighted contributions', () => {
    const byKey = Object.fromEntries(result.contributions.map((c) => [c.key, c.weighted]));
    expect(byKey.behavioralDeviation).toBe(25.8);
    expect(byKey.privilegeImpact).toBe(11.0);
    expect(byKey.resourceSensitivity).toBe(18.0);
    expect(byKey.sequenceDetectionStrength).toBe(18.2);
    expect(byKey.contextualExposure).toBe(6.0);
  });

  it('produces raw score 79.0 before approved-context adjustment', () => {
    expect(result.rawScore).toBe(79.0);
  });

  it('produces final behavioral risk 71.0', () => {
    expect(result.score).toBe(71.0);
  });

  it('bands as CONTAIN_WITH_APPROVAL', () => {
    expect(result.band).toBe('CONTAIN_WITH_APPROVAL');
    expect(result.recommendedAction).toMatch(/approval/i);
  });
});

describe('D2 approved context', () => {
  it('subtracts from the score rather than suppressing the deviation', () => {
    const base = { behavioralDeviation: 86, privilegeImpact: 55, resourceSensitivity: 90,
      sequenceDetectionStrength: 91, contextualExposure: 60 };
    const without = scoreBehavioralRisk(base);
    const withCtx = scoreBehavioralRisk({
      ...base, adjustments: [{ label: 'Approved context', delta: -8, reason: 'change window' }],
    });
    // The deviation component is unchanged — we still know it deviated.
    expect(withCtx.contributions[0].score).toBe(without.contributions[0].score);
    expect(withCtx.score).toBeLessThan(without.score);
  });
});

describe('D2 baseline governance', () => {
  it('refuses to score during the warm-up period', () => {
    expect(baselineReady(3, 100).ready).toBe(false);
    expect(baselineReady(3, 100).reason).toMatch(/warming up/);
  });

  it('refuses to score on an insufficient sample', () => {
    expect(baselineReady(30, 5).ready).toBe(false);
    expect(baselineReady(30, 5).reason).toMatch(/Insufficient sample/);
  });

  it('scores once warm-up and sample thresholds are both met', () => {
    expect(baselineReady(30, 100).ready).toBe(true);
  });
});
