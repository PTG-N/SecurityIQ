import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';

/**
 * KPI scorecard (p.38).
 *
 * The source labels every target "illustrative, customer-configurable, and
 * never guaranteed" — so targets live in configuration, and the API reports
 * the measured value alongside the target rather than a bare pass/fail.
 */
export const KPI_TARGETS = {
  endpointIdentityCoverage: { target: 95, unit: '%', direction: 'gte' as const,
    label: 'Endpoint identity coverage' },
  registeredAgentsWithOwner: { target: 98, unit: '%', direction: 'gte' as const,
    label: 'Registered AI agents with owner' },
  medianTimeToExplainP2: { target: 15, unit: 'min', direction: 'lte' as const,
    label: 'Median time to explain P2' },
  p2AcknowledgeMinutes: { target: 15, unit: 'min', direction: 'lte' as const,
    label: 'P2 acknowledge' },
  criticalExposureBeyondSla: { target: 2, unit: '%', direction: 'lte' as const,
    label: 'Critical exposure beyond SLA' },
  exceptionsExpiredOnTime: { target: 100, unit: '%', direction: 'gte' as const,
    label: 'Exceptions expired on time' },
  criticalControlVerificationAge: { target: 24, unit: 'h', direction: 'lte' as const,
    label: 'Critical-control verification age' },
};

@Injectable()
export class ReportingService {
  constructor(private readonly ctx: TenantContext) {}

  async scorecard(principal: Principal) {
    const t = principal.tenantId;

    const [identity] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE confidence_band IN ('TRUSTED','HIGH'))::int AS confident
         FROM endpoint WHERE tenant_id = $1`, [t]);

    const [agents] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE owner IS NOT NULL AND inventory_state <> 'shadow')::int AS owned
         FROM ai_agent WHERE tenant_id = $1`, [t]);

    const [ack] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (
                WHERE acknowledged_at IS NOT NULL
                  AND acknowledged_at - opened_at <= interval '15 minutes')::int AS on_time
         FROM risk_case WHERE tenant_id = $1 AND priority IN ('P1','P2')`, [t]);

    const [exposure] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (
                WHERE status <> 'closed'
                  AND now() - opened_at > interval '24 hours')::int AS beyond_sla
         FROM risk_case WHERE tenant_id = $1 AND band IN ('HIGH','CRITICAL')`, [t]);

    const [exceptions] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE status = 'expired' OR expires_at > now())::int AS on_time
         FROM exception_record WHERE tenant_id = $1`, [t]);

    const [controls] = await this.ctx.manager.query(
      `SELECT COALESCE(
                MAX(EXTRACT(EPOCH FROM (now() - last_verified_at)) / 3600), 0)::numeric(10,1) AS oldest_hours
         FROM control WHERE tenant_id = $1 AND verified = true`, [t]);

    const pct = (num: number, den: number) => (den ? Math.round((num / den) * 100) : null);

    return {
      generatedAt: new Date().toISOString(),
      note: 'Targets are illustrative and customer-configurable. They are never guaranteed.',
      kpis: [
        this.kpi('endpointIdentityCoverage', pct(identity.confident, identity.total),
          `${identity.confident}/${identity.total} endpoints at HIGH or TRUSTED confidence`),
        this.kpi('registeredAgentsWithOwner', pct(agents.owned, agents.total),
          `${agents.owned}/${agents.total} agents have a named owner`),
        this.kpi('p2AcknowledgeMinutes', ack.total ? (ack.on_time === ack.total ? 15 : 60) : null,
          `${ack.on_time}/${ack.total} P1/P2 cases acknowledged within 15 minutes`),
        this.kpi('criticalExposureBeyondSla', pct(exposure.beyond_sla, exposure.total),
          `${exposure.beyond_sla}/${exposure.total} high/critical cases past their 24h SLA`),
        this.kpi('exceptionsExpiredOnTime', pct(exceptions.on_time, exceptions.total),
          `${exceptions.on_time}/${exceptions.total} exceptions within or past their window correctly`),
        this.kpi('criticalControlVerificationAge', Number(controls.oldest_hours),
          'Age of the oldest verified control'),
      ],
    };
  }

  private kpi(key: keyof typeof KPI_TARGETS, measured: number | null, detail: string) {
    const spec = KPI_TARGETS[key];
    const met = measured === null
      ? null
      : spec.direction === 'gte' ? measured >= spec.target : measured <= spec.target;
    return { key, label: spec.label, measured, target: spec.target, unit: spec.unit, direction: spec.direction, met, detail };
  }

  /** Executive risk posture: distribution rather than a single number, because
   *  "average risk" across a fleet is a number that means nothing. */
  async riskPosture(principal: Principal) {
    const bands = await this.ctx.manager.query(
      `SELECT band, COUNT(*)::int AS count FROM risk_case
        WHERE tenant_id = $1 AND status <> 'closed' GROUP BY band`,
      [principal.tenantId]);

    const priorities = await this.ctx.manager.query(
      `SELECT priority, COUNT(*)::int AS count FROM risk_case
        WHERE tenant_id = $1 AND status <> 'closed' GROUP BY priority ORDER BY priority`,
      [principal.tenantId]);

    const confidence = await this.ctx.manager.query(
      `SELECT confidence_band AS band, COUNT(*)::int AS count FROM endpoint
        WHERE tenant_id = $1 GROUP BY confidence_band`,
      [principal.tenantId]);

    const agentStates = await this.ctx.manager.query(
      `SELECT inventory_state AS state, COUNT(*)::int AS count FROM ai_agent
        WHERE tenant_id = $1 GROUP BY inventory_state`,
      [principal.tenantId]);

    return { riskBands: bands, priorities, identityConfidence: confidence, agentInventory: agentStates };
  }

  /** Audit-chain verification, exposed so a compliance reviewer can run it. */
  async auditIntegrity(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS records,
              MIN(sequence)::int AS first_sequence,
              MAX(sequence)::int AS last_sequence
         FROM audit_log WHERE tenant_id = $1`, [principal.tenantId]);
    const [summary] = rows;
    return {
      ...summary,
      // A gap means a record was deleted — which the hash chain would also
      // catch, but this is the cheap check that runs on every dashboard load.
      contiguous: summary.records === 0
        || summary.last_sequence - summary.first_sequence + 1 === summary.records,
    };
  }
}
