import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { Principal } from '../../common/auth/principal';
import { AuditService } from '../../common/audit/audit.service';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AiAgent, AiAgentAction, Endpoint, PolicyDecision } from '../../entities';
import { Classification, PolicyEvaluation, PolicyRequest, TrustState } from '../policy-engine/decision';
import { PolicyEngine } from '../policy-engine/policy.engine';
import { DataSecurityService } from '../data-security/data-security.service';

/**
 * AI Security — governance of AI agents, extending existing D3.
 *
 * The existing D3 model already records what an agent DID (`ai_agent_action`
 * carries tool, classifications and a policyDecision field). What it never had
 * was something that DECIDES. This service evaluates each agent action against
 * the deterministic policy engine and writes the resulting decision back into
 * the field D3 already reserved for it.
 *
 * The LLM is not in this path. It may later explain a decision; it never makes
 * one.
 */
@Injectable()
export class AiSecurityService {
  private readonly logger = new Logger('ai-security');

  constructor(
    private readonly engine: PolicyEngine,
    private readonly dataSecurity: DataSecurityService,
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
  ) {}

  /**
   * Evaluate one agent action before it is recorded as permitted.
   *
   * Returns the decision so the caller can enforce it. The three request kinds
   * are evaluated separately and combined by severity: an action can be a
   * legitimate tool pointed at illegitimate data, and collapsing those into one
   * check would hide which half was wrong.
   */
  async evaluateAction(
    manager: EntityManager,
    tenantId: string,
    input: {
      agentKey: string;
      actionType: string;
      tool?: string | null;
      dataScope?: string | null;
      dataAssetId?: string | null;
      classification?: Classification | null;
      destination?: string | null;
      destinationTrust?: TrustState | null;
      occurredAt: Date;
    },
  ): Promise<{ decision: string; evaluations: PolicyEvaluation[]; reason: string }> {
    const agent = await manager.findOne(AiAgent, { where: { tenantId, agentKey: input.agentKey } });
    if (!agent) throw new NotFoundException(`Agent ${input.agentKey} not found`);

    const capabilities = (agent.declaredCapabilities ?? {}) as any;
    let identityConfidence: number | undefined;
    if (agent.endpointDeviceId) {
      const endpoint = await manager.findOne(Endpoint, {
        where: { tenantId, deviceId: agent.endpointDeviceId },
      });
      identityConfidence = endpoint ? Number(endpoint.identityConfidence) : undefined;
    }

    const actor: PolicyRequest['actor'] = {
      type: 'ai_agent',
      id: input.agentKey,
      owner: agent.owner,
      authorizedTools: (capabilities.tools as string[]) ?? [],
      authorizedDataScopes: (capabilities.dataScopes as string[]) ?? [],
      identityConfidence,
    };

    const device = agent.endpointDeviceId ? { deviceId: agent.endpointDeviceId } : undefined;
    const evaluations: PolicyEvaluation[] = [];

    if (input.tool) {
      evaluations.push(this.engine.evaluate({
        kind: 'agent_tool', actor, device,
        resource: { id: input.tool },
        evaluatedAt: input.occurredAt,
      }));
    }

    if (input.dataScope || input.dataAssetId) {
      evaluations.push(this.engine.evaluate({
        kind: 'agent_data_access', actor, device,
        resource: {
          id: input.dataAssetId ?? input.dataScope ?? 'unknown',
          classification: input.classification ?? undefined,
          scope: input.dataScope ?? null,
        },
        evaluatedAt: input.occurredAt,
      }));
    }

    if (input.destination) {
      evaluations.push(this.engine.evaluate({
        kind: 'agent_destination', actor, device,
        resource: {
          id: input.dataAssetId ?? 'agent-output',
          classification: input.classification ?? undefined,
        },
        destination: { id: input.destination, trustState: input.destinationTrust ?? 'UNVERIFIED' },
        evaluatedAt: input.occurredAt,
      }));
    }

    const rank: Record<string, number> = { ALLOW: 0, MONITOR: 1, WARN: 2, RESTRICT: 3, BLOCK: 4 };
    const decision = evaluations.reduce(
      (worst, e) => (rank[e.decision] > rank[worst] ? e.decision : worst),
      'ALLOW' as string,
    );

    for (const evaluation of evaluations) {
      if (evaluation.decision !== 'ALLOW') {
        await this.dataSecurity.recordDecision(
          manager, tenantId, evaluation, agent.endpointDeviceId, input.occurredAt,
        );
      }
    }

    const reason = evaluations
      .filter((e) => e.decision === decision && e.matched.length)
      .map((e) => e.explanation)
      .join(' ') || 'No policy rule matched.';

    return { decision, evaluations, reason };
  }

  /**
   * Re-evaluate an agent's recorded actions against current policy.
   *
   * Backfills the `policyDecision` field on existing D3 actions. Policy changes;
   * being able to ask "what would we decide today about what happened last
   * week" is the difference between a policy engine and a log.
   */
  async reevaluateAgent(principal: Principal, agentKey: string) {
    return this.ctx.manager.transaction(async (manager) => {
      const actions = await manager.find(AiAgentAction, {
        where: { tenantId: principal.tenantId, agentKey },
        order: { occurredAt: 'DESC' }, take: 200,
      });

      const results: { actionId: string; from: string; to: string; reason: string }[] = [];

      for (const action of actions) {
        const { decision, reason } = await this.evaluateAction(manager, principal.tenantId, {
          agentKey,
          actionType: action.actionType,
          tool: action.tool,
          classification: (action.inputClassification ?? action.outputClassification) as Classification,
          dataScope: action.inScope ? null : 'OUT_OF_SCOPE',
          occurredAt: action.occurredAt,
        });

        const mapped = this.toActionDecision(decision);
        if (mapped !== action.policyDecision) {
          results.push({ actionId: action.id, from: action.policyDecision, to: mapped, reason });
          action.policyDecision = mapped;
          action.decisionReason = reason.slice(0, 500);
          await manager.save(AiAgentAction, action);
        }
      }

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'ai_security.reevaluated',
        targetType: 'ai_agent', targetId: agentKey,
        payload: { actionsExamined: actions.length, changed: results.length },
      });

      return { agentKey, examined: actions.length, changed: results.length, changes: results.slice(0, 20) };
    });
  }

  /** Map an engine decision onto the D3 action-decision vocabulary (p.19). */
  private toActionDecision(decision: string): string {
    switch (decision) {
      case 'BLOCK': return 'block';
      case 'RESTRICT': return 'require_approval';
      case 'WARN': return 'allow_with_logging';
      case 'MONITOR': return 'allow_with_logging';
      default: return 'allow';
    }
  }

  // ── Query surface ──────────────────────────────────────────────────────────

  /** AI Security posture across the agent estate. */
  async posture(principal: Principal) {
    const [agents] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE owner IS NULL)::int AS unowned,
              COUNT(*) FILTER (WHERE inventory_state = 'shadow')::int AS shadow,
              COUNT(*) FILTER (WHERE inventory_state = 'constrained')::int AS constrained
         FROM ai_agent WHERE tenant_id = $1`, [principal.tenantId]);

    const [actions] = await this.ctx.manager.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE policy_decision = 'block')::int AS blocked,
              COUNT(*) FILTER (WHERE in_scope = false)::int AS out_of_scope,
              COUNT(*) FILTER (WHERE input_classification = 'restricted'
                             OR output_classification = 'restricted')::int AS restricted_data
         FROM ai_agent_action WHERE tenant_id = $1`, [principal.tenantId]);

    const toolUse = await this.ctx.manager.query(
      `SELECT tool, COUNT(*)::int AS invocations,
              COUNT(*) FILTER (WHERE policy_decision = 'block')::int AS blocked
         FROM ai_agent_action
        WHERE tenant_id = $1 AND tool IS NOT NULL
        GROUP BY tool ORDER BY blocked DESC, invocations DESC LIMIT 20`,
      [principal.tenantId]);

    const decisions = await this.ctx.manager.query(
      `SELECT decision, COUNT(*)::int AS count FROM policy_decision
        WHERE tenant_id = $1 AND kind LIKE 'agent_%' GROUP BY decision`,
      [principal.tenantId]);

    return { agents, actions, toolUse, decisions };
  }

  /** Which agents touched sensitive data, and where it went. */
  async dataAccess(principal: Principal) {
    return this.ctx.manager.query(
      `SELECT a.agent_key, ag.owner, ag.inventory_state,
              COUNT(*)::int AS accesses,
              COUNT(*) FILTER (WHERE a.input_classification = 'restricted'
                             OR a.output_classification = 'restricted')::int AS restricted,
              COUNT(*) FILTER (WHERE a.in_scope = false)::int AS out_of_scope,
              COUNT(*) FILTER (WHERE a.policy_decision = 'block')::int AS blocked,
              MAX(a.occurred_at) AS last_activity
         FROM ai_agent_action a
         JOIN ai_agent ag ON ag.agent_key = a.agent_key AND ag.tenant_id = a.tenant_id
        WHERE a.tenant_id = $1 AND a.action_type IN ('data_access','tool_call')
        GROUP BY a.agent_key, ag.owner, ag.inventory_state
        ORDER BY restricted DESC, blocked DESC`,
      [principal.tenantId],
    );
  }
}
