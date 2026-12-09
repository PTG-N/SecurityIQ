import { Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { Evidence, ResponseAction, Tenant } from '../../entities';
import { ConnectorsService } from '../connectors/connectors.service';
import { AwxConnector } from '../connectors/adapters/awx.connector';
import { ACTION_CATALOGUE, ActionType } from './action-catalogue';
import { EdrResponseService } from '../endpoint-security/edr-response.service';
import { AgentCommandService } from '../agent-control/agent-command.service';

/**
 * What the caller that AUTHORISED the action knows and the dispatcher must not
 * guess (docs/agent/proposals/control-plane-approval-ref.md).
 */
export interface DispatchContext {
  /** id of the decision_gate_evaluation that approved this execution. */
  approvalRef?: string;
  /** The caller's transaction (tenant bound), where that evaluation was written. */
  manager?: EntityManager;
}

export interface DispatchResult {
  dispatched: boolean;
  target: string;
  reference: string | null;
  detail: string;
}

/**
 * Dispatches an approved response action to the system that will actually
 * perform it.
 *
 * ── WHAT CHANGED ─────────────────────────────────────────────────────────────
 * Response actions were previously recorded and gated but NEVER dispatched:
 * `AwxConnector.launchJob()` existed and had no caller. An action that passes
 * eight gates and then does nothing is worse than no action at all, because the
 * console says it happened.
 *
 * ── THE HARD BOUNDARY ────────────────────────────────────────────────────────
 * AWX job templates are ALLOW-LISTED by id, and every job is scoped with
 * `limit` to a single host. There is no path from an action type to an
 * arbitrary playbook, and none from the AI layer to this class at all.
 */
@Injectable()
export class DispatcherService {
  private readonly logger = new Logger('dispatcher');

  /**
   * Action → AWX job template mapping.
   *
   * An action with no mapping is NOT dispatched. It stays a recommendation,
   * which is the honest outcome when no execution path is configured.
   */
  private readonly awxTemplates: Partial<Record<ActionType, string>> = {
    ENABLE_FIREWALL: 'AWX_TEMPLATE_ENABLE_FIREWALL',
    ENABLE_ENCRYPTION: 'AWX_TEMPLATE_ENABLE_ENCRYPTION',
    RESTORE_CONFIGURATION: 'AWX_TEMPLATE_RESTORE_CONFIG',
    BLOCK_PROCESS: 'AWX_TEMPLATE_BLOCK_PROCESS',
    QUARANTINE_FILE: 'AWX_TEMPLATE_QUARANTINE_FILE',
  };

  constructor(
    private readonly connectors: ConnectorsService,
    private readonly config: ConfigService,
    @InjectDataSource() private readonly dataSource?: DataSource,
    /**
     * The EDR execution path.
     *
     * OPTIONAL on purpose. When it is absent — an older wiring, or a unit test
     * constructing this class directly — `edr_delegate` falls back to exactly
     * the honest "approved but NOT enforced" outcome it returned before this
     * path existed. Adding an execution path must not be able to change what
     * happens when there is no execution path.
     */
    @Optional() private readonly edr?: EdrResponseService,
    /**
     * The in-house SecurityIQ agent (agent-control). Also OPTIONAL, for the
     * same reason: without it, edr_delegate behaves exactly as before.
     */
    @Optional() private readonly agentCommands?: AgentCommandService,
  ) {}

  /**
   * Resolve every in-flight action against its real job outcome.
   *
   * This is the AWX counterpart to GVM's rescan validation: without it, an
   * action reports success on the strength of a launch acknowledgement.
   */
  @Cron('0 */2 * * * *')
  async reconcileExecutingActions(): Promise<void> {
    if (!this.dataSource) return;

    // Row-level security is FORCED on response_action, so a tenant-less select
    // correctly returns nothing. Scheduled work has no request principal, so it
    // must walk tenants explicitly and bind each one — the isolation guarantee
    // holds rather than being exempted for background jobs.
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    const executing: ResponseAction[] = [];

    for (const tenant of tenants) {
      const rows = await this.dataSource.transaction(async (manager) => {
        await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenant.id]);
        return manager.find(ResponseAction, { where: { status: 'executing' as any }, take: 50 });
      });
      executing.push(...rows);
    }
    if (executing.length === 0) return;

    for (const action of executing) {
      const reference = (action.outcome as any)?.reference;
      if (!reference) continue;

      try {
        const connector = this.connectors.get('awx') as AwxConnector | undefined;
        if (!connector) continue;

        const job = await connector.jobStatus(reference);
        // Still running — leave it alone. An action in flight is not a failure.
        if (!job.finished && !job.failed) continue;

        await this.dataSource.transaction(async (manager) => {
          await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', action.tenantId]);
          await this.applyJobOutcome(manager, action, reference, job);
        });

        this.logger.log(
          `action ${action.actionKey}: AWX job ${reference} → ${job.status} (${action.status})`,
        );
      } catch (err) {
        this.logger.error(`reconcile ${action.actionKey} failed: ${err}`);
      }
    }
  }

  /**
   * Dispatch an action. Callers MUST have passed the decision gates first —
   * this class executes, it does not authorise.
   */
  async dispatch(action: ResponseAction, ctx?: DispatchContext): Promise<DispatchResult> {
    const spec = ACTION_CATALOGUE[action.actionType as ActionType];
    if (!spec) {
      return { dispatched: false, target: 'none', reference: null,
        detail: `Unknown action type '${action.actionType}'; refusing to dispatch.` };
    }

    switch (spec.mode) {
      case 'internal':
        // Handled inside SecurityIQ (incident, approval request). Nothing
        // external to call, and that is a success rather than a no-op.
        return { dispatched: true, target: 'securityiq', reference: action.actionKey,
          detail: `${spec.label} handled internally.` };

      case 'mdm_delegate':
        return this.dispatchToAwx(action, spec.label);

      case 'edr_delegate': {
        // 1. The SecurityIQ agent, when the device has one enrolled whose last
        //    heartbeat reports the `respond` module healthy. It returns null
        //    when no agent can take the action, so the paths below — and the
        //    honest "not enforced" default — are unchanged in that case. The
        //    command is signed, bound to the device and to the decision-gate
        //    evaluation that approved it, and expires within 15 minutes.
        if (this.agentCommands) {
          const viaAgent = await this.agentCommands.dispatchResponseAction(action, ctx);
          if (viaAgent) return viaAgent;
        }
        // 2. Wazuh Active Response, when this deployment has enabled it. The
        //    service itself returns the same not-enforced outcome as below when
        //    it has not, so the honest failure mode survives.
        if (this.edr) return this.edr.dispatch(action);
        return { dispatched: false, target: spec.mode, reference: null,
          detail: `${spec.label} requires a '${spec.mode}' connector, which is not configured. The action is approved and recorded but has NOT been enforced.` };
      }

      case 'agent_operation':
        // Software, patches and artefact collection: only the SecurityIQ
        // agent performs these, through a signed command bound to the device
        // and to the gate evaluation that approved THIS action. Without the
        // agent path wired there is no execution path at all, and saying so
        // beats reporting a success that did not happen.
        if (this.agentCommands) return this.agentCommands.dispatchGatedOperation(action, ctx);
        return { dispatched: false, target: spec.mode, reference: null,
          detail: `${spec.label} requires the SecurityIQ agent (agent-control), which is not configured. The action is approved and recorded but has NOT been enforced.` };

      case 'network_delegate':
      case 'policy_enforce':
        // These still require a network or policy-plane connector that is not
        // configured. Saying so plainly beats reporting a success that did not
        // happen — the action stays approved and awaiting an execution path.
        return { dispatched: false, target: spec.mode, reference: null,
          detail: `${spec.label} requires a '${spec.mode}' connector, which is not configured. The action is approved and recorded but has NOT been enforced.` };

      case 'recommend':
      default:
        return { dispatched: false, target: 'none', reference: null,
          detail: `${spec.label} is advisory; no system was asked to act.` };
    }
  }

  /**
   * Reconcile ONE action inside a caller-supplied transaction.
   *
   * ── WHY THIS SIGNATURE ───────────────────────────────────────────────────
   * The tenancy interceptor wraps each request in a single transaction, so an
   * action written earlier in the same request is NOT yet visible to any other
   * connection. A reconciler that opens its own transaction therefore cannot
   * see it, and silently reports the action as still running. Accepting the
   * caller's manager keeps the read and the write on one connection.
   */
  async reconcileAction(
    manager: EntityManager, action: ResponseAction,
  ): Promise<'completed' | 'failed' | 'executing'> {
    const reference = (action.outcome as any)?.reference;
    if (!reference) return action.status as any;

    const connector = this.connectors.get('awx') as AwxConnector | undefined;
    if (!connector) return action.status as any;

    try {
      const job = await connector.jobStatus(reference);
      if (!job.finished && !job.failed) return 'executing';
      await this.applyJobOutcome(manager, action, reference, job);
      return action.status as any;
    } catch (err) {
      this.logger.error(`reconcile ${action.actionKey} failed: ${err}`);
      return action.status as any;
    }
  }

  /** Write the job outcome onto the action, and record it as evidence. */
  private async applyJobOutcome(
    manager: EntityManager, action: ResponseAction, reference: string, job: any,
  ): Promise<void> {
    const succeeded = job.status === 'successful' && !job.failed;
    action.status = succeeded ? 'completed' : 'failed';
    action.outcome = {
      ...(action.outcome as any),
      jobStatus: job.status,
      hostSummary: job.hostSummary,
      elapsedSeconds: job.elapsed,
      finishedAt: job.finished,
      detail: succeeded
        ? `AWX job ${reference} completed successfully.`
        : `AWX job ${reference} ended as '${job.status}'. The action did NOT take effect. ${job.detail}`,
    };
    await manager.save(ResponseAction, action);

    // The job result is evidence either way. A failed remediation is a fact
    // worth keeping, not an absence of one.
    await manager.save(Evidence, manager.create(Evidence, {
      tenantId: action.tenantId,
      evidenceType: 'remediation_result',
      subjectType: action.targetType,
      subjectId: action.targetId,
      sourceSystem: 'awx',
      authority: 'authoritative',
      body: {
        actionKey: action.actionKey, actionType: action.actionType,
        jobId: reference, status: job.status, succeeded, hostSummary: job.hostSummary,
      },
      sensitivity: 'internal',
      validFrom: new Date(), validTo: null, observedAt: new Date(),
      source: `awx/job/${reference}`,
      confidence: 1.0,
    }));

    this.logger.log(`action ${action.actionKey}: AWX job ${reference} → ${job.status} (${action.status})`);
  }

  private async dispatchToAwx(action: ResponseAction, label: string): Promise<DispatchResult> {
    const envKey = this.awxTemplates[action.actionType as ActionType];
    if (!envKey) {
      return { dispatched: false, target: 'awx', reference: null,
        detail: `No AWX job template is mapped for ${action.actionType}. Not dispatched.` };
    }

    const templateId = process.env[envKey];
    if (!templateId) {
      return { dispatched: false, target: 'awx', reference: null,
        detail: `${label} maps to AWX template ${envKey}, which is not set. Not dispatched.` };
    }

    const connector = this.connectors.get('awx') as AwxConnector | undefined;
    if (!connector) {
      return { dispatched: false, target: 'awx', reference: null,
        detail: 'AWX connector unavailable.' };
    }

    // The allow-list is the last line of defence, not the first. Only ids
    // explicitly listed in configuration may ever be launched.
    const allowed = (process.env.AWX_ALLOWED_JOB_TEMPLATES ?? '')
      .split(',').map((s) => s.trim()).filter(Boolean).map(Number);

    try {
      const result = await connector.launchJob(Number(templateId), action.targetId, allowed);
      this.logger.log(`dispatched ${action.actionKey} (${action.actionType}) to AWX job ${result.jobId}`);
      return { dispatched: true, target: 'awx', reference: String(result.jobId),
        detail: `AWX job ${result.jobId} launched for ${action.targetId} (status ${result.status}).` };
    } catch (err: any) {
      this.logger.error(`AWX dispatch failed for ${action.actionKey}: ${err?.message ?? err}`);
      return { dispatched: false, target: 'awx', reference: null,
        detail: `AWX dispatch failed: ${String(err?.message ?? err).slice(0, 200)}` };
    }
  }
}
