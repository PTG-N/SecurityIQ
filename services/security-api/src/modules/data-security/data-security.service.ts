import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { EntityManager } from 'typeorm';
import { OutboxService } from '../../common/outbox/outbox.service';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ConnectionEvent, DataAsset, Endpoint, PolicyDecision, RuleResult } from '../../entities';
import { Classification, PolicyEvaluation, PolicyRequest, TrustState } from '../policy-engine/decision';
import { PolicyEngine } from '../policy-engine/policy.engine';
import { DLP_ASSETS_SQL, DLP_TOTALS_SQL } from '../perimeter/perimeter-sql';

/**
 * Data Security, built on existing telemetry.
 *
 * Reuses D1 (endpoint identity, posture), D2 (process/session) and D4
 * (connections) rather than introducing a parallel collection path. The agent
 * already reports network connections; this turns them into attributed data
 * movement and evaluates policy over it.
 *
 * Deep content inspection is deliberately NOT implemented. `inspectionRef` on
 * DataAsset is the extension point for an external DLP engine — building a
 * second-rate content scanner would add risk without adding capability.
 */
@Injectable()
export class DataSecurityService {
  private readonly logger = new Logger('data-security');

  /**
   * Destination trust, derived from what is already known.
   *
   * Internal RFC1918 space and known-internal suffixes are KNOWN; everything
   * else starts UNVERIFIED. Trust is contextual permission, never a permanent
   * label — an operator can approve a destination, and that approval is what
   * moves it, not the address itself.
   */
  private static readonly INTERNAL_SUFFIXES = ['.internal', '.corp', '.local', '.lan'];

  constructor(
    private readonly engine: PolicyEngine,
    private readonly ctx: TenantContext,
    private readonly outbox: OutboxService,
  ) {}

  /**
   * Evaluate data movement observed in a sweep.
   *
   * Called from the ingest transaction, alongside detection.
   */
  async evaluateMovement(
    manager: EntityManager,
    tenantId: string,
    deviceId: string,
    tables: Record<string, { rows: any[] }>,
    observedAt: Date,
  ): Promise<{ evaluations: PolicyEvaluation[]; dataRisk: { score: number; drivers: string[] } }> {
    const endpoint = await manager.findOne(Endpoint, { where: { tenantId, deviceId } });
    if (!endpoint) return { evaluations: [], dataRisk: { score: 0, drivers: [] } };

    const failingCritical = await manager.query(
      `SELECT COUNT(*)::int AS c FROM (
         SELECT DISTINCT ON (rule_id) state, severity, actionable
           FROM rule_result WHERE tenant_id = $1 AND device_id = $2
          ORDER BY rule_id, evaluated_at DESC) r
        WHERE r.state = 'fail' AND r.severity = 'critical' AND r.actionable`,
      [tenantId, deviceId],
    );

    const connections = tables.network_connections?.rows ?? [];
    const evaluations: PolicyEvaluation[] = [];

    // The endpoint's own data classification is the working assumption about
    // what it handles until asset-level discovery says otherwise. It is an
    // inherited classification, and recorded as such.
    const classification = endpoint.dataClassification as Classification;

    for (const c of connections) {
      const destination = String(c.remote_address ?? '');
      if (!destination) continue;

      const trustState = await this.destinationTrust(manager, tenantId, destination);

      const request: PolicyRequest = {
        kind: 'data_movement',
        actor: {
          type: 'process', id: String(c.process ?? 'unknown'),
          identityConfidence: Number(endpoint.identityConfidence),
        },
        device: {
          deviceId,
          businessCriticality: endpoint.businessCriticality,
          failingCriticalControls: failingCritical[0]?.c ?? 0,
        },
        resource: { id: `${deviceId}:inherited`, classification },
        destination: {
          id: destination,
          trustState,
          internal: this.isInternal(destination),
          volumeBytes: Number(c.bytes_sent ?? 0),
        },
        evaluatedAt: observedAt,
      };

      const evaluation = this.engine.evaluate(request);

      // Only persist decisions that mean something. Writing an ALLOW for every
      // connection on every sweep would bury the ones that matter, and the
      // connection itself is already recorded as evidence.
      if (evaluation.decision !== 'ALLOW') {
        await this.recordDecision(manager, tenantId, evaluation, deviceId, observedAt);
        evaluations.push(evaluation);
      }

      await this.recordConnection(manager, tenantId, deviceId, c, trustState, evaluation, observedAt);
    }

    const dataRisk = this.engine.dataRiskScore(evaluations);
    if (evaluations.length) {
      this.logger.log(`${deviceId}: ${evaluations.length} data-movement decision(s), data risk ${dataRisk.score}`);
    }
    return { evaluations, dataRisk };
  }

  private isInternal(destination: string): boolean {
    if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|fe80:)/i.test(destination)) return true;
    return DataSecurityService.INTERNAL_SUFFIXES.some((s) => destination.toLowerCase().endsWith(s));
  }

  /**
   * Resolve destination trust.
   *
   * An operator-set trust state on a previously-seen destination wins; a
   * first-seen external destination is UNVERIFIED, not DENIED — unverified
   * means "we have no basis to judge this", which is a different and more
   * honest claim than "this is bad".
   */
  private async destinationTrust(
    manager: EntityManager, tenantId: string, destination: string,
  ): Promise<TrustState> {
    const prior = await manager.findOne(ConnectionEvent, {
      where: { tenantId, destination },
      order: { occurredAt: 'DESC' },
    });
    if (prior?.trustState && prior.trustState !== 'UNVERIFIED') {
      return prior.trustState as TrustState;
    }
    return this.isInternal(destination) ? 'KNOWN' : 'UNVERIFIED';
  }

  /** Populate D4 — the connection_event table that previously had no writers. */
  private async recordConnection(
    manager: EntityManager, tenantId: string, deviceId: string,
    c: any, trustState: TrustState, evaluation: PolicyEvaluation, observedAt: Date,
  ): Promise<void> {
    const destination = String(c.remote_address ?? '');
    const connectionKey = crypto
      .createHash('sha256')
      .update(`${deviceId}|${c.process}|${destination}|${c.remote_port}`)
      .digest('hex')
      .slice(0, 24);

    const existing = await manager.findOne(ConnectionEvent, {
      where: { tenantId, connectionKey },
    });
    if (existing) {
      existing.occurredAt = observedAt;
      existing.trustState = trustState;
      await manager.save(ConnectionEvent, existing);
      return;
    }

    await manager.save(ConnectionEvent, manager.create(ConnectionEvent, {
      tenantId, connectionKey, occurredAt: observedAt,
      deviceId, processName: c.process ?? null,
      direction: (c.direction ?? 'outbound') as any,
      destination,
      destinationIp: destination,
      port: c.remote_port ? Math.trunc(Number(c.remote_port)) : null,
      protocol: c.protocol ?? null,
      bytesSent: String(c.bytes_sent ?? 0),
      bytesReceived: String(c.bytes_received ?? 0),
      trustState,
      firstSeen: true,
      outcome: evaluation.decision === 'BLOCK' ? 'block'
        : evaluation.decision === 'RESTRICT' ? 'rate_limit'
        : evaluation.decision === 'MONITOR' ? 'allow_monitor' : 'allow',
    }));
  }

  async recordDecision(
    manager: EntityManager, tenantId: string,
    evaluation: PolicyEvaluation, deviceId: string | null, decidedAt: Date,
  ): Promise<PolicyDecision> {
    const r = evaluation.request;
    const decisionKey = `PD-${crypto
      .createHash('sha256')
      .update(`${tenantId}|${r.kind}|${r.actor.id}|${r.resource?.id}|${r.destination?.id}`)
      .digest('hex').slice(0, 16).toUpperCase()}`;

    const existing = await manager.findOne(PolicyDecision, { where: { tenantId, decisionKey } });
    if (existing) {
      existing.decision = evaluation.decision;
      existing.decidedAt = decidedAt;
      existing.matchedRules = evaluation.matched as any;
      existing.explanation = evaluation.explanation;
      return manager.save(PolicyDecision, existing);
    }

    const saved = await manager.save(PolicyDecision, manager.create(PolicyDecision, {
      tenantId, decisionKey,
      kind: r.kind, decision: evaluation.decision,
      actorType: r.actor.type, actorId: r.actor.id,
      deviceId: deviceId ?? r.device?.deviceId ?? null,
      resourceId: r.resource?.id ?? null,
      classification: r.resource?.classification ?? null,
      destinationId: r.destination?.id ?? null,
      trustState: r.destination?.trustState ?? null,
      matchedRules: evaluation.matched as any,
      explanation: evaluation.explanation,
      recommendedActions: evaluation.recommendedActions,
      decidedAt,
    }));

    if (evaluation.decision === 'BLOCK' || evaluation.decision === 'RESTRICT') {
      await this.outbox.emit(manager, {
        tenantId, aggregate: 'policy_decision', aggregateId: decisionKey,
        eventType: 'policy.enforced',
        payload: {
          decisionKey, decision: evaluation.decision, kind: r.kind,
          actorId: r.actor.id, resourceId: r.resource?.id,
          destinationId: r.destination?.id, classification: r.resource?.classification,
          recommendedActions: evaluation.recommendedActions,
          explanation: evaluation.explanation,
        },
      });
    }
    return saved;
  }

  // ── Query surface ──────────────────────────────────────────────────────────

  async decisions(principal: Principal, query: { decision?: string; kind?: string } = {}) {
    const qb = this.ctx.manager.createQueryBuilder(PolicyDecision, 'p')
      .where('p.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('p.decidedAt', 'DESC').limit(200);
    if (query.decision) qb.andWhere('p.decision = :decision', { decision: query.decision });
    if (query.kind) qb.andWhere('p.kind = :kind', { kind: query.kind });
    return { items: await qb.getMany() };
  }

  /**
   * Discovered data assets. Decision 15: the locations where the agent's
   * DLP module found sensitive data (watched folders and removable media,
   * from dlp_match events: detector ids and counts, never content), plus
   * any data_asset rows (nothing in SecurityIQ writes those today).
   */
  async assets(principal: Principal) {
    const dlp = (await this.ctx.manager.query(DLP_ASSETS_SQL, [principal.tenantId])) ?? [];
    const recorded = await this.ctx.manager.find(DataAsset, {
      where: { tenantId: principal.tenantId },
      order: { classification: 'ASC', lastSeenAt: 'DESC' },
      take: 200,
    });
    return {
      items: recorded,
      discovered: dlp.map((r: any) => ({
        source: 'securityiq-agent/dlp', deviceId: r.device_id, hostname: r.hostname, channel: r.channel, location: r.location,
        files: r.files, eventsReported: r.matches_reported, detectors: r.detectors, critical: !!r.has_critical, lastSeenAt: r.last_seen,
      })),
      note: dlp.length ? undefined : 'No sensitive data reported by the agent DLP module yet (it needs detectors and watched folders or removable media in the dlp policy).',
    };
  }

  /** Data movement summary for the Data Security panel. */
  async movement(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT destination, trust_state, outcome,
              COUNT(*)::int AS connections,
              COUNT(DISTINCT device_id)::int AS devices,
              SUM(bytes_sent)::bigint AS bytes_sent,
              MAX(occurred_at) AS last_seen
         FROM connection_event
        WHERE tenant_id = $1
        GROUP BY destination, trust_state, outcome
        ORDER BY (trust_state = 'UNVERIFIED') DESC, connections DESC
        LIMIT 100`,
      [principal.tenantId],
    );
    // Decision 15: copies of sensitive files to removable media (agent DLP).
    const [dlp] = (await this.ctx.manager.query(
      `SELECT count(*)::int AS copies, count(DISTINCT device_id)::int AS devices,
              count(*) FILTER (WHERE raw_event ->> 'action' = 'blocked')::int AS blocked, max(occurred_at) AS last_seen
         FROM security_event
        WHERE tenant_id = $1 AND source = 'AGENT' AND event_type = 'dlp_match' AND raw_event ->> 'channel' = 'removable'`,
      [principal.tenantId],
    )) ?? [];
    if (dlp && dlp.copies > 0) {
      rows.push({ destination: 'removable media', trust_state: 'UNVERIFIED', outcome: dlp.blocked > 0 ? 'block' : 'allow_monitor',
        connections: dlp.copies, devices: dlp.devices, bytes_sent: null, last_seen: dlp.last_seen, source: 'securityiq-agent/dlp',
        sensitive_copies_blocked: dlp.blocked });
    }
    return rows;
  }

  async summary(principal: Principal) {
    const [decisions] = await this.ctx.manager.query(
      `SELECT COUNT(*) FILTER (WHERE decision = 'BLOCK')::int    AS blocked,
              COUNT(*) FILTER (WHERE decision = 'RESTRICT')::int AS restricted,
              COUNT(*) FILTER (WHERE decision = 'WARN')::int     AS warned,
              COUNT(*) FILTER (WHERE decision = 'MONITOR')::int  AS monitored
         FROM policy_decision WHERE tenant_id = $1`,
      [principal.tenantId],
    );
    const [destinations] = await this.ctx.manager.query(
      `SELECT COUNT(DISTINCT destination)::int AS total,
              COUNT(DISTINCT destination) FILTER (WHERE trust_state = 'UNVERIFIED')::int AS unverified
         FROM connection_event WHERE tenant_id = $1`,
      [principal.tenantId],
    );
    // Decision 15: endpoint DLP (dlp_match events from the agent).
    const [dlp] = (await this.ctx.manager.query(DLP_TOTALS_SQL, [principal.tenantId])) ?? [{}];
    return { decisions, destinations, dlp: dlp ?? {} };
  }
}
