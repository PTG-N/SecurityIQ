import { Injectable, NotFoundException } from '@nestjs/common';
import { AuditService } from '../../common/audit/audit.service';
import { OutboxService } from '../../common/outbox/outbox.service';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Control, Detection, Endpoint, RiskCase, RuleResult } from '../../entities';
import { CompositeRiskInput, scoreCompositeRisk } from '../scoring/composite-risk';

/** SLA targets from p.36, in minutes. */
export const SLA_MINUTES = {
  acknowledge: 15,
  initialInvestigation: 60,
  reassess: 240,
  remediate: 1440,
};

@Injectable()
export class RiskService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly outbox: OutboxService,
  ) {}

  async list(principal: Principal, query: { priority?: string; status?: string } = {}) {
    const qb = this.ctx.manager.createQueryBuilder(RiskCase, 'c')
      .where('c.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('c.priority', 'ASC')
      .addOrderBy('c.residualScore', 'DESC');
    if (query.priority) qb.andWhere('c.priority = :priority', { priority: query.priority });
    if (query.status) qb.andWhere('c.status = :status', { status: query.status });

    const items = await qb.getMany();
    return { items: items.map((c) => ({ ...c, sla: this.slaState(c) })) };
  }

  async get(principal: Principal, caseKey: string) {
    const riskCase = await this.ctx.manager.findOne(RiskCase, {
      where: { tenantId: principal.tenantId, caseKey },
    });
    if (!riskCase) throw new NotFoundException(`Case ${caseKey} not found`);
    return { case: riskCase, sla: this.slaState(riskCase) };
  }

  /** SLA clocks (p.36). Measured from alert time unless otherwise noted. */
  private slaState(riskCase: RiskCase) {
    const minutesSince = (from: Date) => Math.floor((Date.now() - new Date(from).getTime()) / 60000);
    const age = minutesSince(riskCase.openedAt);
    return {
      ageMinutes: age,
      acknowledged: !!riskCase.acknowledgedAt,
      acknowledgeBreached: !riskCase.acknowledgedAt && age > SLA_MINUTES.acknowledge,
      remediateBreached: riskCase.status !== 'closed' && age > SLA_MINUTES.remediate,
      targets: SLA_MINUTES,
    };
  }

  /**
   * Build a risk case for an endpoint from its current evidence.
   *
   * Note what feeds `exposure`: only ACTIONABLE failing rules. A shadow rule's
   * failure is measured but must never move a risk score, or the shadow
   * lifecycle would be pointless.
   */
  async assessEndpoint(principal: Principal, deviceId: string): Promise<RiskCase> {
    const endpoint = await this.ctx.manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId },
    });
    if (!endpoint) throw new NotFoundException(`Endpoint ${deviceId} not found`);

    const latest: any[] = await this.ctx.manager.query(
      `SELECT DISTINCT ON (rule_id) *
         FROM rule_result WHERE tenant_id = $1 AND device_id = $2
        ORDER BY rule_id, evaluated_at DESC`,
      [principal.tenantId, deviceId],
    );

    const actionableFailures = latest.filter((r) => r.state === 'fail' && r.actionable);
    const criticalFailures = actionableFailures.filter((r) => r.severity === 'critical');

    // Vulnerability exposure, discounted by scan age — a 30-day-old finding is
    // weaker evidence of CURRENT state than a fresh one.
    // Agent CVE findings (decision 15). `scan_age_hours` is the age of the
    // inventory match that last confirmed the finding.
    const vulnRows: any[] = await this.ctx.manager.query(
      `SELECT coalesce(cve_id, vuln_id) AS cve, coalesce(summary, vuln_id) AS name, coalesce(cvss_score, 0) AS cvss, severity,
              'agent' AS source_system, kev,
              FLOOR(GREATEST(0, EXTRACT(EPOCH FROM (NOW() - last_seen_at)) / 3600))::int AS scan_age_hours
         FROM vuln_finding
        WHERE tenant_id = $1 AND device_id = $2 AND state = 'open'
        ORDER BY kev DESC, cvss_score DESC NULLS LAST LIMIT 50`,
      [principal.tenantId, deviceId],
    );
    let vulnExposure = 0;
    if (vulnRows.length) {
      const peak = Math.max(...vulnRows.map((r) => Number(r.cvss) || 0)) * 10;
      const corroboration = Math.min(15, (vulnRows.length - 1) * 2);
      const freshest = Math.min(...vulnRows.map((r) => Number(r.scan_age_hours) || 0));
      const freshness = freshest <= 168 ? 1 : Math.max(0.6, 1 - (freshest - 168) / 1440);
      vulnExposure = Math.min(100, Math.round((peak + corroboration) * freshness));
    }

    const controls = await this.ctx.manager.find(Control, {
      where: { tenantId: principal.tenantId, appliesToId: deviceId },
    });

    // D2 behaviour now has a real source: actionable detections from the
    // deterministic EDR engine. Shadow detections are excluded — they are
    // being measured, and a rule under measurement must not move risk.
    const detections: any[] = await this.ctx.manager.query(
      `SELECT rule_id, name, severity, confidence, technique, mitre_technique
         FROM detection
        WHERE tenant_id = $1 AND device_id = $2
          AND actionable = true
          AND status NOT IN ('resolved','false_positive','suppressed')`,
      [principal.tenantId, deviceId],
    );

    // Data-security and AI-agent risk now have real sources too. Both were
    // previously hardcoded to 0 in the composite.
    const dataDecisions: any[] = await this.ctx.manager.query(
      `SELECT decision, kind, explanation FROM policy_decision
        WHERE tenant_id = $1 AND device_id = $2 AND decision <> 'ALLOW'`,
      [principal.tenantId, deviceId],
    );

    const agentRows: any[] = await this.ctx.manager.query(
      `SELECT agent_key, agent_risk, risk_band FROM ai_agent
        WHERE tenant_id = $1 AND endpoint_device_id = $2`,
      [principal.tenantId, deviceId],
    );
    // Peak, not sum: two agents at moderate risk on one laptop is not worse
    // than one agent actively exfiltrating.
    const agentRiskScore = agentRows.length
      ? Math.max(...agentRows.map((a) => Number(a.agent_risk) || 0))
      : 0;

    const decisionWeight: Record<string, number> = {
      BLOCK: 90, RESTRICT: 65, WARN: 40, MONITOR: 15,
    };
    const dataRiskScore = dataDecisions.length
      ? Math.min(100, Math.max(...dataDecisions.map((d) => decisionWeight[d.decision] ?? 0)))
      : 0;

    const severityWeight: Record<string, number> = { critical: 85, high: 70, medium: 45, low: 25 };
    const behaviorScore = detections.length
      ? Math.min(100, Math.round(
          (Math.max(...detections.map((d) => severityWeight[d.severity] ?? 25))
            + Math.min(15, (detections.length - 1) * 3))
          * Math.max(...detections.map((d) => Number(d.confidence))),
        ))
      : 0;

    // Verified threat evidence is a specific claim: an actionable detection at
    // high or critical severity. Vulnerability presence alone is not it.
    const verifiedThreatEvidence = detections.some(
      (d) => d.severity === 'critical' || d.severity === 'high',
    );

    const input: CompositeRiskInput = {
      // Exposure is the WORSE of failing controls and vulnerability findings,
      // not their sum — an unpatched CVE and a disabled firewall are two views
      // of the same exposed endpoint, and adding them double-counts.
      exposure: Math.max(
        Math.min(100, criticalFailures.length * 35 + actionableFailures.length * 12),
        vulnExposure,
      ),
      // Data risk raises EXPOSURE: a blocked exfiltration attempt is evidence
      // that sensitive data is reachable from this endpoint by a path policy
      // had to stop.
      behavior: behaviorScore,
      agentRisk: agentRiskScore,
      relationshipRisk: dataRiskScore,
      businessImpact: { high: 90, medium: 55, low: 25 }[endpoint.businessCriticality] ?? 55,
      threatChangeUrgency: verifiedThreatEvidence ? 80 : criticalFailures.length ? 70 : 30,
      identityConfidence: Number(endpoint.identityConfidence),
      controls: controls.map((c) => ({
        id: c.controlKey, name: c.name, effect: Number(c.riskReduction),
        verified: c.verified,
        lastVerifiedAt: c.lastVerifiedAt ?? new Date(0),
        maxAgeHours: c.maxAgeHours,
      })),
      evidence: {
        businessCriticality: endpoint.businessCriticality,
        verifiedThreatEvidence: verifiedThreatEvidence
        || vulnRows.some((v) => Number(v.cvss) >= 9),
        corroboratingBehaviorHigh: behaviorScore >= 70,
      },
    };

    const scored = scoreCompositeRisk(input);
    const caseKey = `RISK-${deviceId.slice(-8)}`;

    return this.ctx.manager.transaction(async (manager) => {
      let riskCase = await manager.findOne(RiskCase, {
        where: { tenantId: principal.tenantId, caseKey },
      });
      // Captured before any reassignment below — this is what NotificationsService
      // uses to tell "just opened" and "escalated" apart from "reassessed, unchanged".
      const previousPriority = riskCase?.priority ?? null;
      if (!riskCase) {
        riskCase = manager.create(RiskCase, {
          tenantId: principal.tenantId, caseKey,
          subjectType: 'endpoint', subjectId: deviceId,
          title: `Endpoint risk — ${endpoint.hostname}`,
          openedAt: new Date(),
        });
      }
      riskCase.inherentScore = scored.inherentScore;
      riskCase.identityConfidence = Number(endpoint.identityConfidence);
      riskCase.residualScore = scored.residualScore;
      riskCase.band = scored.band;
      riskCase.priority = scored.priority;
      riskCase.scoreBreakdown = {
        ...scored,
        detectionDrivers: detections.map((d) => ({
          ruleId: d.rule_id, name: d.name, severity: d.severity,
          confidence: Number(d.confidence), mitre: d.mitre_technique,
        })),
        dataSecurityDrivers: dataDecisions.slice(0, 5).map((d) => ({
          decision: d.decision, kind: d.kind, explanation: d.explanation,
        })),
        aiAgentDrivers: agentRows.map((a) => ({
          agentKey: a.agent_key, risk: Number(a.agent_risk), band: a.risk_band,
        })),
        vulnerabilityDrivers: vulnRows.slice(0, 5).map((v) => ({
          cve: v.cve, name: v.name, cvss: Number(v.cvss), severity: v.severity,
          source: v.source_system, scanAgeHours: Number(v.scan_age_hours),
        })),
      } as any;
      await manager.save(RiskCase, riskCase);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'risk.assessed', targetType: 'risk_case', targetId: caseKey,
        payload: { residual: scored.residualScore, band: scored.band, priority: scored.priority },
      });

      await this.outbox.emit(manager, {
        tenantId: principal.tenantId, aggregate: 'risk_case', aggregateId: caseKey,
        eventType: 'risk.assessed',
        payload: {
          caseKey, deviceId, residual: scored.residualScore, priority: scored.priority,
          previousPriority, opened: previousPriority === null,
        },
      });

      return riskCase;
    });
  }

  async acknowledge(principal: Principal, caseKey: string) {
    return this.ctx.manager.transaction(async (manager) => {
      const riskCase = await manager.findOne(RiskCase, {
        where: { tenantId: principal.tenantId, caseKey },
      });
      if (!riskCase) throw new NotFoundException(`Case ${caseKey} not found`);
      riskCase.acknowledgedAt = riskCase.acknowledgedAt ?? new Date();
      riskCase.status = riskCase.status === 'open' ? 'investigating' : riskCase.status;
      riskCase.assignedTo = riskCase.assignedTo ?? principal.userId;
      await manager.save(RiskCase, riskCase);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'risk.acknowledged', targetType: 'risk_case', targetId: caseKey, payload: {},
      });
      return riskCase;
    });
  }
}
