/**
 * GOLDEN TEST — worked example printed on compendium p.10.
 *
 * Endpoint E-10427 / FIN-WKS-027 must produce 93.8 TRUSTED. This is one of the
 * only unambiguous acceptance criteria the source document provides, so it is
 * encoded before the engine is allowed to change.
 */
import { automationEligibility, scoreIdentityConfidence } from './identity-confidence';

describe('D1 identity confidence — golden example E-10427 (p.10)', () => {
  const result = scoreIdentityConfidence({
    completeness: 96,
    freshness: 92,
    sourceAuthority: 98,
    crossSourceConsistency: 90,
    verificationStrength: 88,
    adjustments: [
      { label: 'Stale secondary source penalty', delta: -1.0,
        reason: 'Stale CMDB ownership record (last updated 142 days ago)' },
      { label: 'Signed attestation bonus', delta: +1.5,
        reason: 'Signed device certificate (valid and trusted)' },
    ],
  });

  it('reproduces every weighted contribution from the printed calculation', () => {
    const byKey = Object.fromEntries(result.contributions.map((c) => [c.key, c.weighted]));
    expect(byKey.completeness).toBe(19.2);
    expect(byKey.freshness).toBe(18.4);
    expect(byKey.sourceAuthority).toBe(24.5);
    expect(byKey.crossSourceConsistency).toBe(18.0);
    expect(byKey.verificationStrength).toBe(13.2);
  });

  it('produces base score 93.3 before adjustments', () => {
    expect(result.baseScore).toBe(93.3);
  });

  it('produces final operating confidence 93.8', () => {
    expect(result.score).toBe(93.8);
  });

  it('bands the device as TRUSTED', () => {
    expect(result.band).toBe('TRUSTED');
  });

  it('separates boosters from penalties for the explainability card', () => {
    expect(result.boosters).toHaveLength(1);
    expect(result.penalties).toHaveLength(1);
    expect(result.penalties[0]).toMatch(/CMDB/);
  });
});

describe('D1 confidence bands', () => {
  const at = (score: number) =>
    scoreIdentityConfidence({
      completeness: score, freshness: score, sourceAuthority: score,
      crossSourceConsistency: score, verificationStrength: score,
    }).band;

  it.each([
    [95, 'TRUSTED'], [90, 'TRUSTED'], [89, 'HIGH'], [75, 'HIGH'],
    [74, 'PROVISIONAL'], [50, 'PROVISIONAL'], [49, 'WEAK'], [25, 'WEAK'],
    [24, 'UNRESOLVED'], [0, 'UNRESOLVED'],
  ])('scores %i as %s', (score, band) => expect(at(score)).toBe(band));
});

describe('automation eligibility gate', () => {
  it('permits automated containment only on TRUSTED identities', () => {
    expect(automationEligibility(93.8).mayAutoContain).toBe(true);
    expect(automationEligibility(80).mayAutoContain).toBe(false);
    expect(automationEligibility(80).mayAutomate).toBe(true);
  });

  it('blocks all automation below HIGH — the p.29 hard constraint', () => {
    const low = automationEligibility(60);
    expect(low.mayAutomate).toBe(false);
    expect(low.mayAutoContain).toBe(false);
    expect(low.reason).toMatch(/PROVISIONAL/);
  });
});
