/**
 * D4 · Relationship Risk & Lateral Movement Model  (compendium p.25)
 *
 * "Relationship risk reveals not only whether a connection is suspicious, but
 * what it could reach and where to break the path."
 */
import {
  Adjustment, Contribution, RELATIONSHIP_BANDS, RelationshipBand,
  bandFor, round2, sumWeighted, weigh,
} from './bands';

export const RELATIONSHIP_COMPONENTS = [
  { key: 'destinationTrust', label: 'Destination trust', weight: 0.20 },
  { key: 'noveltyRarity', label: 'Novelty / rarity', weight: 0.15 },
  { key: 'actorRisk', label: 'Actor risk', weight: 0.15 },
  { key: 'zoneCrossing', label: 'Zone crossing', weight: 0.15 },
  { key: 'privilegeAuthentication', label: 'Privilege / authentication', weight: 0.10 },
  { key: 'dataSensitivityVolume', label: 'Data sensitivity / volume', weight: 0.15 },
  { key: 'pathBlastRadius', label: 'Path / blast-radius potential', weight: 0.10 },
] as const;

export interface RelationshipRiskInput {
  destinationTrust: number;
  noveltyRarity: number;
  actorRisk: number;
  zoneCrossing: number;
  privilegeAuthentication: number;
  dataSensitivityVolume: number;
  pathBlastRadius: number;
  adjustments?: Adjustment[];
}

export interface RelationshipRiskResult {
  contributions: Contribution[];
  rawScore: number;
  adjustments: Adjustment[];
  score: number;
  band: RelationshipBand;
  recommendedAction: string;
}

export function scoreRelationshipRisk(input: RelationshipRiskInput): RelationshipRiskResult {
  const contributions = weigh(RELATIONSHIP_COMPONENTS as any, input as any);
  const rawScore = round2(sumWeighted(contributions));
  const adjustments = input.adjustments ?? [];
  const score = round2(
    Math.min(100, Math.max(0, adjustments.reduce((t, a) => t + a.delta, rawScore))),
  );
  const { band, meaning } = bandFor(RELATIONSHIP_BANDS, score);
  return { contributions, rawScore, adjustments, score, band, recommendedAction: meaning };
}

/** Trust states from p.24. Trust is contextual permission, not a permanent
 *  label on a domain or IP — which is why this is a state on a relationship
 *  rather than an attribute of the destination. */
export type TrustState = 'APPROVED' | 'KNOWN' | 'CONDITIONAL' | 'UNVERIFIED' | 'DENIED' | 'EXPIRED';

export const TRUST_OUTCOMES: Record<TrustState, string> = {
  APPROVED: 'ALLOW',
  KNOWN: 'ALLOW_MONITOR',
  CONDITIONAL: 'REQUIRE_STRONGER_AUTHENTICATION',
  UNVERIFIED: 'RATE_LIMIT',
  DENIED: 'BLOCK',
  EXPIRED: 'ISOLATE',
};

/**
 * Blast radius (p.25). The point of computing it is not the number — it is
 * finding the choke point where breaking one edge collapses the reachable set.
 */
export interface BlastRadius {
  systemsReached: number;
  criticalAssets: number;
  dataStores: number;
  zonesCrossed: number;
  potentialImpact: 'Low' | 'Medium' | 'High';
}

export function compareBlastRadius(
  before: BlastRadius,
  after: BlastRadius,
): { reductionPct: number; criticalAssetsProtected: number; worthwhile: boolean } {
  const reductionPct =
    before.systemsReached === 0
      ? 0
      : Math.round(((before.systemsReached - after.systemsReached) / before.systemsReached) * 100);
  const criticalAssetsProtected = before.criticalAssets - after.criticalAssets;
  return {
    reductionPct,
    criticalAssetsProtected,
    // A choke point is only worth enforcing if it materially shrinks reach.
    worthwhile: reductionPct >= 50 || criticalAssetsProtected > 0,
  };
}
