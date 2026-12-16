import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { AuditService } from '../../common/audit/audit.service';
import { OutboxService } from '../../common/outbox/outbox.service';
import { Principal } from '../../common/auth/principal';
import { assertSeparationOfDuties } from '../../common/auth/separation-of-duties';
import {
  DecisionGateEvaluation, Endpoint, ResponseAction, RiskCase,
} from '../../entities';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ACTION_CATALOGUE, validateAction } from './action-catalogue';
import { DispatcherService } from './dispatcher.service';
import { GateContext, evaluateDecisionGates } from './decision-gates';

@Injectable()
export class ResponseService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly outbox: OutboxService,
    private readonly dispatcher: DispatcherService,
  ) {}

  async list(principal: Principal, caseKey?: string) {
    const qb = this.ctx.manager.createQueryBuilder(ResponseAction, 'a')
      .where('a.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('a.createdAt', 'DESC');
    if (caseKey) {
      const riskCase = await this.ctx.manager.findOne(RiskCase, { where: { tenantId: principal.tenantId, caseKey } });
      qb.andWhere('a.caseId = :caseId', { caseId: riskCase?.id ?? null });
    }
    return { items: await qb.getMany() };
  }

  /** Propose an action. Proposing is always allowed; executing is not. */
  async propose(principal: Principal, dto: any): Promise<ResponseAction> {
    // Validate against the closed catalogue BEFORE anything is written. An
    // unknown action must never reach the database, because a stored action is
    // a thing someone can later approve.
    const validation = validateAction(dto.actionType, dto.parameters ?? {}, dto.automationLevel);
    if (!validation.valid) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/invalid-action',
        title: 'Invalid response action', status: 400,
        detail: validation.errors.join(' '),
        allowedActions: Object.keys(ACTION_CATALOGUE),
      });
    }
    const spec = validation.spec;

    return this.ctx.manager.transaction(async (manager) => {
      const riskCase = dto.caseKey
        ? await manager.findOne(RiskCase, { where: { tenantId: principal.tenantId, caseKey: dto.caseKey } })
        : null;

      const action = manager.create(ResponseAction, {
        tenantId: principal.tenantId,
        caseId: riskCase?.id ?? null,
        actionKey: `RESP-${Date.now().toString(36).toUpperCase()}`,
        actionType: dto.actionType,
        targetType: dto.targetType ?? 'endpoint',
        targetId: dto.targetId,
        // mdm_delegate is the default for a reason: SecurityIQ asks the
        // customer's MDM to make the change rather than mutating the endpoint
        // itself. The MDM already owns the rights, the approval and the
        // rollback, and a third-party agent that writes security config to
        // every laptop is a fleet-wide RCE capability nobody asked to buy.
        // Mode, reversibility and blast radius come from the CATALOGUE, not
        // from the caller. A caller that could declare its own action
        // reversible could walk it straight past the reversibility gate.
        mode: spec.mode as any,
        automationLevel: dto.automationLevel ?? 'recommend_only',
        reversible: spec.reversible,
        blastRadius: spec.blastRadius,
        status: 'proposed',
        requestedBy: principal.userId,
        parameters: dto.parameters ?? {},
      });
      await manager.save(ResponseAction, action);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'response.proposed', targetType: 'response_action', targetId: action.actionKey,
        payload: { actionType: action.actionType, target: action.targetId, mode: action.mode },
      });
      return action;
    });
  }

  /** Approve. The approver may not be the requester — enforced here and by a
   *  CHECK constraint, because separation of duties that only exists in process
   *  is not separation of duties. */
  async approve(principal: Principal, actionKey: string): Promise<ResponseAction> {
    return this.ctx.manager.transaction(async (manager) => {
      const action = await this.mustFind(manager, principal, actionKey);
      // A withdrawn action (e.g. its staged patch rollout was halted) stays
      // withdrawn: approving it again would undo the halt.
      ResponseService.refuseRejected(action);

      assertSeparationOfDuties(
        { id: action.actionKey, kind: 'response_action', createdBy: action.requestedBy },
        principal.userId,
      );
      if (action.approvedBy.includes(principal.userId)) {
        throw new BadRequestException('You have already approved this action.');
      }

      action.approvedBy = [...action.approvedBy, principal.userId];
      action.status = 'approved';
      await manager.save(ResponseAction, action);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'response.approved', targetType: 'response_action', targetId: actionKey,
        payload: { approvers: action.approvedBy },
      });
      return action;
    });
  }

  /**
   * Evaluate the eight gates without executing. This is what the UI calls to
   * show an operator exactly what is blocking an action before they commit.
   */
  async preflight(principal: Principal, actionKey: string) {
    const action = await this.ctx.manager.findOne(ResponseAction, {
      where: { tenantId: principal.tenantId, actionKey },
    });
    if (!action) throw new NotFoundException(`Action ${actionKey} not found`);
    const ctx = await this.buildGateContext(principal, action);
    return { action, decision: evaluateDecisionGates(ctx), context: this.describeContext(ctx) };
  }

  /**
   * Execute — but only after all eight gates pass, and every evaluation is
   * persisted whether it passed or not.
   */
  async execute(principal: Principal, actionKey: string) {
    return this.ctx.manager.transaction(async (manager) => {
      const action = await this.mustFind(manager, principal, actionKey);
      ResponseService.refuseRejected(action);
      const ctx = await this.buildGateContext(principal, action);
      const decision = evaluateDecisionGates(ctx);

      const evaluations: DecisionGateEvaluation[] = [];
      for (const result of decision.results) {
        evaluations.push(await manager.save(DecisionGateEvaluation, manager.create(DecisionGateEvaluation, {
          tenantId: principal.tenantId,
          responseActionId: action.id,
          gate: result.gate,
          passed: result.passed,
          detail: result.detail,
        })));
      }

      if (!decision.allowed) {
        action.status = 'awaiting_approval';
        await manager.save(ResponseAction, action);
        await this.audit.append(manager, {
          tenantId: principal.tenantId, actor: principal.userId,
          action: 'response.blocked', targetType: 'response_action', targetId: actionKey,
          payload: { blockedBy: decision.blockedBy, remediation: decision.remediation },
        });
        throw new BadRequestException({
          type: 'https://securityiq/errors/gates-not-passed',
          title: 'Decision gates did not pass', status: 400,
          detail: 'All eight decision gates must pass before a response action executes.',
          blockedBy: decision.blockedBy,
          remediation: decision.remediation,
        });
      }

      // Gates passed — now actually dispatch it.
      // The approval travels explicitly: the final gate's evaluation id, and
      // this transaction, in which it was just written.
      const dispatch = await this.dispatcher.dispatch(action, {
        approvalRef: evaluations[evaluations.length - 1]?.id,
        manager,
      });

      // Dispatch acceptance is NOT completion.
      //
      // A signed command delivered to the agent is not a command executed: the
      // device may refuse it, fail, or never come back. Marking 'completed'
      // here would report remediations that never happened, so a dispatched
      // action becomes 'executing', and only the agent's result moves it on.
      //
      // Internal actions are the exception: nothing external runs, so
      // acceptance genuinely is completion.
      const terminal = dispatch.dispatched && dispatch.target === 'securityiq';
      action.status = terminal ? 'completed' : dispatch.dispatched ? 'executing' : 'approved';
      action.executedAt = dispatch.dispatched ? new Date() : null;
      action.outcome = {
        mode: action.mode,
        dispatched: dispatch.dispatched,
        target: dispatch.target,
        reference: dispatch.reference,
        detail: dispatch.detail,
        gatesPassed: decision.results.map((r) => r.gate),
      };
      await manager.save(ResponseAction, action);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: dispatch.dispatched ? 'response.executed' : 'response.dispatch_unavailable',
        targetType: 'response_action', targetId: actionKey,
        payload: {
          mode: action.mode, target: action.targetId, approvers: action.approvedBy,
          dispatched: dispatch.dispatched, dispatchTarget: dispatch.target,
          reference: dispatch.reference, detail: dispatch.detail,
        },
      });

      await this.outbox.emit(manager, {
        tenantId: principal.tenantId, aggregate: 'response_action', aggregateId: actionKey,
        eventType: 'response.executed',
        payload: { actionKey, actionType: action.actionType, targetId: action.targetId },
      });

      return { action, decision, dispatch };
    });
  }

  private async buildGateContext(principal: Principal, action: ResponseAction): Promise<GateContext> {
    const endpoint = action.targetType === 'endpoint'
      ? await this.ctx.manager.findOne(Endpoint, { where: { tenantId: principal.tenantId, deviceId: action.targetId } })
      : null;

    const riskCase = action.caseId
      ? await this.ctx.manager.findOne(RiskCase, { where: { id: action.caseId } })
      : null;

    return {
      identityConfidence: endpoint ? Number(endpoint.identityConfidence) : undefined,
      evidenceCount: riskCase?.evidenceIds?.length ?? (endpoint ? 2 : 0),
      residualRisk: riskCase ? Number(riskCase.residualScore) : undefined,
      businessCriticality: endpoint?.businessCriticality,
      requesterCapabilities: principal.capabilities,
      approvals: action.approvedBy,
      requestedBy: action.requestedBy,
      blastRadius: action.blastRadius,
      reversible: action.reversible,
      // No change-calendar integration yet, so this is unknown rather than
      // assumed true. The gate treats a disruptive action with an unknown
      // window as passing only when it is not disruptive.
      inMaintenanceWindow: undefined,
      ownerNotified: action.approvedBy.length > 0,
      automationLevel: action.automationLevel,
      mutating: action.mode !== 'recommend',
    };
  }

  private describeContext(ctx: GateContext) {
    return { ...ctx, requesterCapabilities: [...(ctx.requesterCapabilities ?? [])] };
  }

  /** A rejected (withdrawn) action can be neither approved nor executed; propose a new one instead. */
  private static refuseRejected(action: ResponseAction): void {
    if (action.status === 'rejected') {
      throw new BadRequestException({
        type: 'https://securityiq/errors/action-withdrawn', title: 'Action withdrawn', status: 400,
        detail: `Action ${action.actionKey} was withdrawn${action.failureReason ? ` (${action.failureReason})` : ''}; propose a new action instead.`,
      });
    }
  }

  private async mustFind(manager: any, principal: Principal, actionKey: string): Promise<ResponseAction> {
    const action = await manager.findOne(ResponseAction, {
      where: { tenantId: principal.tenantId, actionKey },
    });
    if (!action) throw new NotFoundException(`Action ${actionKey} not found`);
    return action;
  }
}
