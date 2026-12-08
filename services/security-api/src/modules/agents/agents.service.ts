import { Injectable, NotFoundException } from '@nestjs/common';
import { AiAgent, AiAgentAction } from '../../entities';
import { Principal } from '../../common/auth/principal';
import { AuditService } from '../../common/audit/audit.service';
import { OutboxService } from '../../common/outbox/outbox.service';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { MismatchClass, blockedOutcomeMitigation, scoreAgentRisk } from '../scoring/agent-risk';

@Injectable()
export class AgentsService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly outbox: OutboxService,
  ) {}

  async list(principal: Principal, query: { state?: string } = {}) {
    const qb = this.ctx.manager.createQueryBuilder(AiAgent, 'a')
      .where('a.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('a.agentRisk', 'DESC');
    if (query.state) qb.andWhere('a.inventoryState = :state', { state: query.state });
    const items = await qb.getMany();
    return { items, inventory: await this.inventory(principal) };
  }

  /**
   * Agent inventory (p.18). The counts that matter are the ones nobody asked
   * for: UNOWNED agents (running with no accountable human) and SHADOW agents
   * (discovered, never registered). Those two are the reason D3 exists.
   */
  async inventory(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT inventory_state, COUNT(*)::int AS count
         FROM ai_agent WHERE tenant_id = $1 GROUP BY inventory_state`,
      [principal.tenantId],
    );
    const counts: Record<string, number> = {
      known: 0, unowned: 0, shadow: 0, inactive: 0, constrained: 0,
    };
    rows.forEach((r: any) => { counts[r.inventory_state] = r.count; });
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    return {
      ...counts,
      total,
      ownedPct: total ? Math.round(((total - counts.unowned - counts.shadow) / total) * 100) : 0,
    };
  }

  async get(principal: Principal, agentKey: string) {
    const agent = await this.ctx.manager.findOne(AiAgent, {
      where: { tenantId: principal.tenantId, agentKey },
    });
    if (!agent) throw new NotFoundException(`Agent ${agentKey} not found`);

    const recentActions = await this.ctx.manager.find(AiAgentAction, {
      where: { tenantId: principal.tenantId, agentKey },
      order: { occurredAt: 'DESC' },
      take: 50,
    });

    return {
      agent,
      recentActions,
      /** Granted vs used (p.18): what it MAY do against what it DID do.
       *  The gap is the whole point — an agent granted write that never writes
       *  is over-permissioned, and that is a finding, not a non-event. */
      capabilityUse: this.grantedVsUsed(agent, recentActions),
      intentVerification: this.verifyIntent(agent, recentActions),
    };
  }

  private grantedVsUsed(agent: AiAgent, actions: AiAgentAction[]) {
    const declared = (agent.declaredCapabilities?.tools as string[]) ?? [];
    const used = new Set(actions.map((a) => a.tool).filter(Boolean) as string[]);
    return {
      granted: declared,
      used: [...used],
      unusedGrants: declared.filter((t) => !used.has(t)),
      undeclaredUse: [...used].filter((t) => !declared.includes(t)),
    };
  }

  /** The four-point verification model (p.20) applied to observed traces. */
  private verifyIntent(agent: AiAgent, actions: AiAgentAction[]) {
    const mismatches: MismatchClass[] = [];
    const declaredTools = (agent.declaredCapabilities?.tools as string[]) ?? [];

    if (actions.some((a) => a.tool && !declaredTools.includes(a.tool))) {
      mismatches.push('TOOL_DRIFT');
    }
    if (actions.some((a) => !a.inScope)) {
      mismatches.push('DATA_SCOPE_DRIFT');
    }
    if (actions.some((a) => a.actionType === 'delegation')) {
      const depth = actions.filter((a) => a.actionType === 'delegation').length;
      if (depth > agent.autonomyCeiling) mismatches.push('DELEGATION_DRIFT');
    }
    const blocked = actions.filter((a) => a.policyDecision === 'block');
    if (blocked.length >= 3) mismatches.push('REPEATED_GUARDRAIL_PROBING');

    return {
      declaredPurpose: agent.declaredPurpose,
      observedActionCount: actions.length,
      blockedActionCount: blocked.length,
      mismatches,
    };
  }

  /**
   * Recompute agent risk from observed behaviour.
   *
   * The interesting part is the mitigation: an action that a control blocked
   * earns credit ONLY if the agent has not been repeatedly probing. One blocked
   * mistake that the agent then corrected is genuinely lower risk; the fourth
   * attempt at the same boundary is not, and must not be discounted.
   */
  async rescore(principal: Principal, agentKey: string, identityConfidence = 90) {
    const agent = await this.ctx.manager.findOne(AiAgent, { where: { tenantId: principal.tenantId, agentKey } });
    if (!agent) throw new NotFoundException(`Agent ${agentKey} not found`);

    const actions = await this.ctx.manager.find(AiAgentAction, {
      where: { tenantId: principal.tenantId, agentKey },
      order: { occurredAt: 'DESC' }, take: 200,
    });

    const blocked = actions.filter((a) => a.policyDecision === 'block');
    const outOfScope = actions.filter((a) => !a.inScope);
    const restricted = actions.filter(
      (a) => a.inputClassification === 'restricted' || a.outputClassification === 'restricted',
    );

    const verification = this.verifyIntent(agent, actions);
    const mitigation = blockedOutcomeMitigation(blocked.length > 0, agent.guardrailFailures7d);

    const result = scoreAgentRisk({
      scopeDeviation: actions.length ? Math.round((outOfScope.length / actions.length) * 100) : 0,
      actionImpact: restricted.length ? 70 : 30,
      dataSensitivity: restricted.length ? 95 : 40,
      autonomyPrivilege: Math.min(100, agent.autonomyCeiling * 30),
      guardrailHistory: Math.min(100, agent.guardrailFailures7d * 20),
      identityConfidenceModifier: Math.max(0, 100 - identityConfidence),
      mismatches: verification.mismatches,
      adjustments: mitigation ? [mitigation] : [],
    });

    await this.ctx.manager.transaction(async (manager) => {
      agent.agentRisk = result.score;
      agent.riskBand = result.band;
      agent.riskBreakdown = result as any;
      if (result.band === 'SUSPEND_PENDING_REVIEW' || result.band === 'REVOKE_CONTAIN') {
        agent.inventoryState = 'constrained';
      }
      await manager.save(AiAgent, agent);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'agent.rescored', targetType: 'ai_agent', targetId: agentKey,
        payload: { score: result.score, band: result.band, mismatches: verification.mismatches },
      });

      await this.outbox.emit(manager, {
        tenantId: principal.tenantId, aggregate: 'ai_agent', aggregateId: agentKey,
        eventType: 'agent.risk_changed',
        payload: { agentKey, score: result.score, band: result.band, owner: agent.owner },
      });
    });

    return result;
  }

  async register(principal: Principal, dto: any) {
    return this.ctx.manager.transaction(async (manager) => {
      let agent = await manager.findOne(AiAgent, {
        where: { tenantId: principal.tenantId, agentKey: dto.agentKey },
      });
      const isNew = !agent;
      if (!agent) {
        agent = manager.create(AiAgent, { tenantId: principal.tenantId, agentKey: dto.agentKey });
      }
      Object.assign(agent, {
        name: dto.name ?? agent.name ?? dto.agentKey,
        owner: dto.owner ?? agent.owner,
        declaredPurpose: dto.declaredPurpose ?? agent.declaredPurpose,
        version: dto.version ?? agent.version,
        model: dto.model ?? agent.model,
        runtime: dto.runtime ?? agent.runtime,
        endpointDeviceId: dto.endpointDeviceId ?? agent.endpointDeviceId,
        declaredCapabilities: dto.declaredCapabilities ?? agent.declaredCapabilities ?? {},
        autonomyCeiling: dto.autonomyCeiling ?? agent.autonomyCeiling ?? 1,
        // Registration with a named owner is what moves an agent out of shadow.
        inventoryState: dto.owner ? 'known' : 'unowned',
      });
      await manager.save(AiAgent, agent);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: isNew ? 'agent.registered' : 'agent.updated',
        targetType: 'ai_agent', targetId: dto.agentKey,
        payload: { owner: dto.owner, purpose: dto.declaredPurpose },
      });
      return agent;
    });
  }
}
