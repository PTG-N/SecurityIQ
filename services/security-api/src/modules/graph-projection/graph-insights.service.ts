import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { compareBlastRadius } from '../scoring/relationship-risk';
import { Neo4jService } from './neo4j.service';

/**
 * Named, parameterised graph queries.
 *
 * Free-form Cypher is never accepted from the UI. A query language reachable
 * from a browser is an injection surface and a denial-of-service surface, and
 * neither belongs in a security product.
 */
@Injectable()
export class GraphInsightsService {
  constructor(private readonly neo4j: Neo4jService) {}

  available() {
    return { available: this.neo4j.isAvailable() };
  }

  /** Which endpoints violate a given control? */
  async endpointsViolating(principal: Principal, ruleId: string) {
    return this.neo4j.run(
      `MATCH (e:Endpoint {tenantId: $tenantId})-[v:VIOLATES]->(c:Control {ruleId: $ruleId})
       RETURN e.deviceId AS deviceId, e.hostname AS hostname,
              e.confidenceBand AS confidenceBand, v.reason AS reason
       ORDER BY e.identityConfidence ASC LIMIT 200`,
      { tenantId: principal.tenantId, ruleId },
    );
  }

  /** Which controls does an endpoint currently fail? */
  async controlsFailedBy(principal: Principal, deviceId: string) {
    return this.neo4j.run(
      `MATCH (e:Endpoint {tenantId: $tenantId, deviceId: $deviceId})-[v:VIOLATES]->(c:Control)
       RETURN c.ruleId AS ruleId, c.severity AS severity, v.reason AS reason, v.observedAt AS observedAt
       ORDER BY c.severity`,
      { tenantId: principal.tenantId, deviceId },
    );
  }

  /**
   * Common-cause analysis: the controls failed by the most endpoints.
   *
   * This is the query that turns a list of 400 findings into three things worth
   * fixing, which is the difference between a report and a decision.
   */
  async commonFailures(principal: Principal) {
    return this.neo4j.run(
      `MATCH (e:Endpoint {tenantId: $tenantId})-[:VIOLATES]->(c:Control)
       RETURN c.ruleId AS ruleId, c.severity AS severity, count(e) AS affectedEndpoints
       ORDER BY affectedEndpoints DESC LIMIT 20`,
      { tenantId: principal.tenantId },
    );
  }

  /**
   * Blast radius (p.25) — what a compromised endpoint could reach, and what
   * breaking one edge would prevent.
   *
   * Hypothetical reach is labelled as such. The compendium is careful about
   * this and so is this query: potential reach has NOT been observed as
   * movement, and presenting it as though it had would be misleading.
   */
  async blastRadius(principal: Principal, deviceId: string, maxHops = 3) {
    const reachable = await this.neo4j.run(
      `MATCH path = (e:Endpoint {tenantId: $tenantId, deviceId: $deviceId})
                    -[:CONNECTS_TO|DEPENDS_ON*1..${Math.min(maxHops, 5)}]->(target)
       RETURN DISTINCT labels(target)[0] AS type,
              coalesce(target.name, target.deviceId, target.agentKey) AS name,
              length(path) AS hops
       ORDER BY hops LIMIT 500`,
      { tenantId: principal.tenantId, deviceId },
    );

    const before = {
      systemsReached: reachable.length,
      criticalAssets: reachable.filter((r: any) => r.type === 'CriticalAsset').length,
      dataStores: reachable.filter((r: any) => r.type === 'DataStore').length,
      zonesCrossed: new Set(reachable.map((r: any) => r.zone).filter(Boolean)).size,
      potentialImpact: (reachable.length > 10 ? 'High' : 'Low') as 'High' | 'Low',
    };
    const after = { ...before, systemsReached: 1, criticalAssets: 0, dataStores: 0, zonesCrossed: 0 };

    return {
      deviceId,
      observed: false,
      note: 'Hypothetical reach. These paths have not been observed as movement.',
      reachable,
      comparison: compareBlastRadius(before, after),
    };
  }
}
