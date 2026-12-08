import { Injectable, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DeviceAgent, Endpoint, PostureSnapshot, RuleResult } from '../../entities';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { automationEligibility } from '../scoring/identity-confidence';

@Injectable()
export class IdentityService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly config: ConfigService,
  ) {}

  async list(principal: Principal, query: { band?: string; state?: string; limit?: number }) {
    const qb = this.ctx.manager.createQueryBuilder(Endpoint, 'e')
      .where('e.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('e.identityConfidence', 'ASC') // lowest confidence first: those need attention
      .limit(Math.min(query.limit ?? 100, 500));

    if (query.band) qb.andWhere('e.confidenceBand = :band', { band: query.band });
    if (query.state) qb.andWhere('e.identityState = :state', { state: query.state });

    const items = await qb.getMany();
    return { items, total: items.length };
  }

  async get(principal: Principal, deviceId: string) {
    const endpoint = await this.ctx.manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId },
    });
    if (!endpoint) throw new NotFoundException(`Endpoint ${deviceId} not found`);

    const [agent, latestSnapshot, ruleResults] = await Promise.all([
      this.ctx.manager.findOne(DeviceAgent, { where: { tenantId: principal.tenantId, deviceId } }),
      this.ctx.manager.findOne(PostureSnapshot, {
        where: { tenantId: principal.tenantId, deviceId },
        order: { collectedAt: 'DESC' },
      }),
      this.latestRuleResults(principal.tenantId, deviceId),
    ]);

    return {
      endpoint,
      agent: agent ? { ...agent, silent: this.isSilent(agent) } : null,
      automation: automationEligibility(Number(endpoint.identityConfidence)),
      posture: latestSnapshot
        ? { collectedAt: latestSnapshot.collectedAt, quality: latestSnapshot.quality, tables: latestSnapshot.tables }
        : null,
      compliance: this.summarise(ruleResults),
      ruleResults,
    };
  }

  /** Only the newest evaluation of each rule — a device reports the full set
   *  every sweep, so without this the UI shows the same finding many times. */
  private async latestRuleResults(tenantId: string, deviceId: string): Promise<RuleResult[]> {
    return this.ctx.manager.query(
      `SELECT DISTINCT ON (rule_id) *
         FROM rule_result
        WHERE tenant_id = $1 AND device_id = $2
        ORDER BY rule_id, evaluated_at DESC`,
      [tenantId, deviceId],
    );
  }

  private summarise(results: any[]) {
    const count = (state: string) => results.filter((r) => r.state === state).length;
    return {
      total: results.length,
      pass: count('pass'),
      fail: count('fail'),
      error: count('error'),
      notApplicable: count('not_applicable'),
      failingActive: results.filter((r) => r.state === 'fail' && r.actionable).length,
    };
  }

  /**
   * A silent agent is the loudest tamper signal available without OS-enforced
   * anti-tamper. Assume a local admin can stop the process; make the silence
   * visible rather than pretending it cannot happen.
   */
  private isSilent(agent: DeviceAgent): boolean {
    const timeoutMin = this.config.get<number>('app.agent.heartbeatTimeoutMinutes', 180);
    if (!agent.lastHeartbeatAt) return true;
    return Date.now() - agent.lastHeartbeatAt.getTime() > timeoutMin * 60_000;
  }

  /** Fleet-wide compliance rollup for the IT Operations portal. */
  async fleetCompliance(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT r.rule_id, r.name, r.severity, r.domain,
              COUNT(*) FILTER (WHERE r.state = 'pass')            AS pass,
              COUNT(*) FILTER (WHERE r.state = 'fail')            AS fail,
              COUNT(*) FILTER (WHERE r.state = 'error')           AS error,
              COUNT(*) FILTER (WHERE r.state = 'not_applicable')  AS not_applicable,
              bool_or(r.actionable)                               AS actionable
         FROM (SELECT DISTINCT ON (device_id, rule_id) *
                 FROM rule_result
                WHERE tenant_id = $1
                ORDER BY device_id, rule_id, evaluated_at DESC) r
        GROUP BY r.rule_id, r.name, r.severity, r.domain
        ORDER BY fail DESC, r.severity`,
      [principal.tenantId],
    );

    return rows.map((r: any) => {
      const pass = Number(r.pass);
      const fail = Number(r.fail);
      const evaluated = pass + fail; // error and n/a are excluded from the rate
      return {
        ruleId: r.rule_id,
        name: r.name,
        severity: r.severity,
        domain: r.domain,
        actionable: r.actionable,
        pass, fail,
        error: Number(r.error),
        notApplicable: Number(r.not_applicable),
        // Compliance rate deliberately excludes error and not_applicable.
        // Counting an unreadable control as compliant would be a lie; counting
        // it as non-compliant would be a different lie.
        complianceRate: evaluated ? Math.round((pass / evaluated) * 100) : null,
      };
    });
  }
}
