import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { OutboxService } from '../../common/outbox/outbox.service';
import { GraphCheckpoint, OutboxEvent } from '../../entities';
import { Neo4jService } from './neo4j.service';

const CONSUMER = 'graph-projection';

/**
 * Projects relational state into the property graph.
 *
 * The graph is DERIVED, never authoritative: reset the checkpoint to 0 and the
 * whole store rebuilds from the outbox. That property is what lets the graph
 * schema evolve without a migration dance, and what makes losing Neo4j an
 * inconvenience rather than an incident.
 *
 * Every write is an idempotent MERGE because outbox delivery is at-least-once.
 */
@Injectable()
export class GraphProjectionService implements OnModuleInit {
  private readonly logger = new Logger('graph-projection');

  constructor(
    private readonly neo4j: Neo4jService,
    private readonly outbox: OutboxService,
    @InjectRepository(GraphCheckpoint) private readonly checkpoints: Repository<GraphCheckpoint>,
  ) {}

  onModuleInit() {
    this.outbox.subscribe('endpoint.posture_reported', (e) => this.projectEndpoint(e));
    this.outbox.subscribe('agent.risk_changed', (e) => this.projectAgent(e));
    this.outbox.subscribe('risk.assessed', (e) => this.projectRiskCase(e));
    this.outbox.subscribe('response.executed', (e) => this.projectResponse(e));
  }

  private async projectEndpoint(event: OutboxEvent): Promise<void> {
    if (!this.neo4j.isAvailable()) return;
    const p = event.payload as any;

    await this.neo4j.run(
      `MERGE (e:Endpoint {tenantId: $tenantId, deviceId: $deviceId})
         SET e.hostname = $hostname,
             e.platform = $platform,
             e.identityConfidence = $identityConfidence,
             e.confidenceBand = $confidenceBand,
             e.lastSeenAt = datetime($collectedAt)`,
      {
        tenantId: event.tenantId,
        deviceId: p.deviceId,
        hostname: p.hostname,
        platform: p.platform,
        identityConfidence: p.identityConfidence,
        confidenceBand: p.confidenceBand,
        collectedAt: p.collectedAt,
      },
    );

    // Failing controls become edges, not properties: "which endpoints are
    // missing encryption AND reachable from the finance zone" is a traversal,
    // and traversals are the reason the graph exists at all.
    for (const failure of p.failingRules ?? []) {
      await this.neo4j.run(
        `MERGE (c:Control {tenantId: $tenantId, ruleId: $ruleId})
           SET c.severity = $severity
         WITH c
         MATCH (e:Endpoint {tenantId: $tenantId, deviceId: $deviceId})
         MERGE (e)-[v:VIOLATES]->(c)
           SET v.reason = $reason,
               v.observedAt = datetime($collectedAt),
               v.state = 'fail'`,
        {
          tenantId: event.tenantId, deviceId: p.deviceId,
          ruleId: failure.ruleId, severity: failure.severity,
          reason: failure.reason ?? '', collectedAt: p.collectedAt,
        },
      );
    }

    await this.advance(event);
  }

  private async projectAgent(event: OutboxEvent): Promise<void> {
    if (!this.neo4j.isAvailable()) return;
    const p = event.payload as any;
    await this.neo4j.run(
      `MERGE (a:AIAgent {tenantId: $tenantId, agentKey: $agentKey})
         SET a.riskScore = $score, a.riskBand = $band, a.owner = $owner`,
      { tenantId: event.tenantId, agentKey: p.agentKey, score: p.score, band: p.band, owner: p.owner ?? null },
    );
    await this.advance(event);
  }

  private async projectRiskCase(event: OutboxEvent): Promise<void> {
    if (!this.neo4j.isAvailable()) return;
    const p = event.payload as any;
    await this.neo4j.run(
      `MERGE (r:RiskCase {tenantId: $tenantId, caseKey: $caseKey})
         SET r.residual = $residual, r.priority = $priority
       WITH r
       MATCH (e:Endpoint {tenantId: $tenantId, deviceId: $deviceId})
       MERGE (r)-[:ABOUT]->(e)`,
      {
        tenantId: event.tenantId, caseKey: p.caseKey, deviceId: p.deviceId,
        residual: p.residual, priority: p.priority,
      },
    );
    await this.advance(event);
  }

  private async projectResponse(event: OutboxEvent): Promise<void> {
    if (!this.neo4j.isAvailable()) return;
    const p = event.payload as any;
    await this.neo4j.run(
      `MATCH (e:Endpoint {tenantId: $tenantId, deviceId: $targetId})
       MERGE (a:ResponseAction {tenantId: $tenantId, actionKey: $actionKey})
         SET a.actionType = $actionType, a.executedAt = datetime()
       MERGE (a)-[:APPLIED_TO]->(e)`,
      {
        tenantId: event.tenantId, actionKey: p.actionKey,
        actionType: p.actionType, targetId: p.targetId,
      },
    );
    await this.advance(event);
  }

  private async advance(event: OutboxEvent): Promise<void> {
    await this.checkpoints.save(
      this.checkpoints.create({ consumer: CONSUMER, lastEventId: String(event.id) }),
    );
  }

  /** Reset and rebuild. Safe because the graph holds no authoritative state. */
  async rebuild(): Promise<{ reset: boolean }> {
    await this.checkpoints.save(this.checkpoints.create({ consumer: CONSUMER, lastEventId: '0' }));
    this.logger.warn('graph checkpoint reset — the projection will rebuild from the outbox');
    return { reset: true };
  }
}
