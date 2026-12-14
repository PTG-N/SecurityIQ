import { Inject, Injectable, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { ResponseAction } from '../../entities';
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

/**
 * Injection token of the retired first constructor slot. Nothing provides it,
 * so Nest injects undefined (@Optional).
 */
export const RETIRED_CONNECTOR_SLOT = 'RETIRED_CONNECTOR_SLOT';

export interface DispatchResult {
  dispatched: boolean;
  target: string;
  reference: string | null;
  detail: string;
}

/**
 * Dispatches an approved response action to the system that will actually
 * perform it: SecurityIQ itself (`internal`) or the SecurityIQ agent through
 * agent-control (`edr_delegate`, `agent_operation`). Since decision 13 there
 * is no other executor: `mdm_delegate`, `network_delegate` and
 * `policy_enforce` actions stay approved and recorded but are NOT enforced,
 * and the result says so. An action that passes eight gates and then
 * silently does nothing is worse than no action, because the console would
 * say it happened.
 */
@Injectable()
export class DispatcherService {
  constructor(
    /**
     * Retired (decision 13): this slot held the open-source connector
     * registry. It is kept, never read, so callers that construct this class
     * positionally (the agent-control specs) keep compiling.
     */
    @Optional() @Inject(RETIRED_CONNECTOR_SLOT) _retired: unknown,
    private readonly config: ConfigService,
    @InjectDataSource() private readonly dataSource?: DataSource,
    /**
     * The EDR fallback (endpoint-security). OPTIONAL on purpose: when it is
     * absent, `edr_delegate` returns the honest "approved but NOT enforced"
     * outcome. Adding an execution path must not be able to change what
     * happens when there is no execution path.
     */
    @Optional() private readonly edr?: EdrResponseService,
    /**
     * The in-house SecurityIQ agent (agent-control). Also OPTIONAL, for the
     * same reason: without it, edr_delegate is not enforced.
     */
    @Optional() private readonly agentCommands?: AgentCommandService,
  ) {}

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
        // Device configuration changes (firewall, encryption, configuration
        // restore) have no executor: the SecurityIQ agent has no command for
        // them (docs/agent/CONTRACTS.md), and no other system is called.
        return { dispatched: false, target: spec.mode, reference: null,
          detail: `${spec.label} has no execution path: the SecurityIQ agent has no command for it. The action is approved and recorded but has NOT been enforced.` };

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
        // 2. The endpoint-security fallback, which reports the action as
        //    approved but not enforced (no other executor exists).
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
}
