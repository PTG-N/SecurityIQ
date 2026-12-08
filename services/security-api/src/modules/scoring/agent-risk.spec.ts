/**
 * GOLDEN TEST — worked example printed on compendium p.20.
 * Agent FIN-RECON-01 must produce 65 · SUSPEND PENDING REVIEW.
 *
 * Note the arithmetic subtlety this test pins down: the raw sum is 71.75 and
 * the mitigation is -7.00, giving 64.75. The printed final score is 65 and the
 * printed decision is SUSPEND (the 65-79 band), which means BANDING APPLIES TO
 * THE ROUNDED SCORE. Get that wrong and the agent is merely RESTRICTED.
 */
import { blockedOutcomeMitigation, scoreAgentRisk } from './agent-risk';

describe('D3 agent risk — golden example FIN-RECON-01 (p.20)', () => {
  const result = scoreAgentRisk({
    scopeDeviation: 88,
    actionImpact: 70,
    dataSensitivity: 95,
    autonomyPrivilege: 60,
    guardrailHistory: 40,
    identityConfidenceModifier: 5,
    mismatches: ['DATA_SCOPE_DRIFT', 'DESTINATION_DRIFT'],
    adjustments: [
      { label: 'Mitigating adjustment', delta: -7.0,
        reason: 'Blocked-outcome mitigation (upload prevented)' },
    ],
  });

  it('reproduces the printed weighted contributions', () => {
    const byKey = Object.fromEntries(result.contributions.map((c) => [c.key, c.weighted]));
    expect(byKey.scopeDeviation).toBe(22.0);
    expect(byKey.actionImpact).toBe(17.5);
    expect(byKey.dataSensitivity).toBe(19.0);
    expect(byKey.autonomyPrivilege).toBe(9.0);
    expect(byKey.guardrailHistory).toBe(4.0);
    expect(byKey.identityConfidenceModifier).toBe(0.25);
  });

  it('produces raw risk score 71.75 exactly as printed', () => {
    expect(result.rawScore).toBe(71.75);
  });

  it('produces final score 64.75 before banding', () => {
    expect(result.score).toBe(64.75);
  });

  it('bands as SUSPEND_PENDING_REVIEW after the mitigating adjustment', () => {
    expect(result.band).toBe('SUSPEND_PENDING_REVIEW');
    expect(Math.round(result.score)).toBe(65);
  });

  it('carries the mismatch classes that explain the score', () => {
    expect(result.mismatches.map((m) => m.code)).toEqual(['DATA_SCOPE_DRIFT', 'DESTINATION_DRIFT']);
  });

  it('always restates that the score does not prove intent', () => {
    expect(result.caveat).toMatch(/does not prove malicious intent/);
  });
});

describe('D3 blocked-outcome mitigation', () => {
  it('gives full credit for a single blocked mistake', () => {
    expect(blockedOutcomeMitigation(true, 0)?.delta).toBe(-7.0);
  });

  it('halves credit when the agent has prior guardrail failures', () => {
    expect(blockedOutcomeMitigation(true, 1)?.delta).toBe(-3.5);
  });

  it('withholds credit entirely for repeated guardrail probing', () => {
    const adj = blockedOutcomeMitigation(true, 4);
    expect(adj?.delta).toBe(0);
    expect(adj?.reason).toMatch(/repeated probing/);
  });

  it('gives no credit when nothing was blocked', () => {
    expect(blockedOutcomeMitigation(false, 0)).toBeNull();
  });
});

describe('D3 band boundaries', () => {
  const at = (score: number) =>
    scoreAgentRisk({
      scopeDeviation: score, actionImpact: score, dataSensitivity: score,
      autonomyPrivilege: score, guardrailHistory: score, identityConfidenceModifier: score,
    }).band;

  it.each([
    [10, 'NORMAL'], [30, 'OBSERVE'], [50, 'RESTRICT'],
    [70, 'SUSPEND_PENDING_REVIEW'], [90, 'REVOKE_CONTAIN'],
  ])('scores %i as %s', (score, band) => expect(at(score)).toBe(band));
});
