/**
 * GOLDEN TEST — worked example printed on compendium p.25.
 * Connection C-4412 must produce residual 58.00 · INVESTIGATE.
 */
import { compareBlastRadius, scoreRelationshipRisk, TRUST_OUTCOMES } from './relationship-risk';

describe('D4 relationship risk — golden example C-4412 (p.25)', () => {
  const result = scoreRelationshipRisk({
    destinationTrust: 90,
    noveltyRarity: 100,
    actorRisk: 65,
    zoneCrossing: 80,
    privilegeAuthentication: 40,
    dataSensitivityVolume: 95,
    pathBlastRadius: 30,
    adjustments: [
      { label: 'Zero-byte block mitigation credit', delta: -18.0,
        reason: 'Connection blocked at egress; 0 bytes sent' },
    ],
  });

  it('reproduces the printed weighted contributions', () => {
    const byKey = Object.fromEntries(result.contributions.map((c) => [c.key, c.weighted]));
    expect(byKey.destinationTrust).toBe(18.0);
    expect(byKey.noveltyRarity).toBe(15.0);
    expect(byKey.actorRisk).toBe(9.75);
    expect(byKey.zoneCrossing).toBe(12.0);
    expect(byKey.privilegeAuthentication).toBe(4.0);
    expect(byKey.dataSensitivityVolume).toBe(14.25);
    expect(byKey.pathBlastRadius).toBe(3.0);
  });

  it('produces raw relationship risk 76.00', () => {
    expect(result.rawScore).toBe(76.0);
  });

  it('produces residual relationship risk 58.00 after the zero-byte credit', () => {
    expect(result.score).toBe(58.0);
  });

  it('bands as INVESTIGATE', () => {
    expect(result.band).toBe('INVESTIGATE');
  });
});

describe('D4 trust states', () => {
  it('maps every trust state to a proportionate outcome', () => {
    expect(TRUST_OUTCOMES.APPROVED).toBe('ALLOW');
    expect(TRUST_OUTCOMES.UNVERIFIED).toBe('RATE_LIMIT');
    expect(TRUST_OUTCOMES.DENIED).toBe('BLOCK');
    expect(TRUST_OUTCOMES.EXPIRED).toBe('ISOLATE');
  });
});

describe('D4 blast radius — the p.25 before/after comparison', () => {
  it('quantifies what breaking the path at the choke point achieves', () => {
    const result = compareBlastRadius(
      { systemsReached: 28, criticalAssets: 6, dataStores: 3, zonesCrossed: 2, potentialImpact: 'High' },
      { systemsReached: 1, criticalAssets: 0, dataStores: 0, zonesCrossed: 0, potentialImpact: 'Low' },
    );
    expect(result.reductionPct).toBe(96);
    expect(result.criticalAssetsProtected).toBe(6);
    expect(result.worthwhile).toBe(true);
  });

  it('does not recommend a control that barely shrinks reach', () => {
    const result = compareBlastRadius(
      { systemsReached: 28, criticalAssets: 0, dataStores: 3, zonesCrossed: 2, potentialImpact: 'High' },
      { systemsReached: 26, criticalAssets: 0, dataStores: 3, zonesCrossed: 2, potentialImpact: 'High' },
    );
    expect(result.worthwhile).toBe(false);
  });
});
