import { Injectable } from '@nestjs/common';
import { ResponseAction } from '../../entities';
import { ACTION_CATALOGUE, ActionType } from '../response/action-catalogue';

export interface EdrDispatchResult {
  dispatched: boolean;
  target: string;
  reference: string | null;
  detail: string;
}

/** Per-OS support of one agent command (docs/agent/CONTRACTS.md "Command support by OS"). */
export interface AgentCommandSupport {
  windows: string;
  linux: string;
  macos: string;
}

/**
 * Which SecurityIQ agent command performs each `edr_delegate` response action,
 * and where it works. Copied from docs/agent/CONTRACTS.md ("Command support
 * by OS"); the agent's `respond` module owns every one of these commands.
 */
export const AGENT_RESPONSE_COMMANDS: Partial<Record<ActionType, { command: string; module: string; support: AgentCommandSupport }>> = {
  ISOLATE_ENDPOINT: { command: 'ISOLATE_ENDPOINT', module: 'respond',
    support: { windows: 'yes (WFP, netsh fallback)', linux: 'yes (nftables)', macos: 'yes (pf)' } },
  TERMINATE_PROCESS: { command: 'TERMINATE_PROCESS', module: 'respond',
    support: { windows: 'yes', linux: 'yes', macos: 'yes' } },
  QUARANTINE_FILE: { command: 'QUARANTINE_FILE', module: 'respond',
    support: { windows: 'yes', linux: 'yes', macos: 'yes' } },
  BLOCK_PROCESS: { command: 'BLOCK_PROCESS', module: 'respond',
    support: { windows: 'yes', linux: 'yes', macos: 'yes (killed after start)' } },
  BLOCK_HASH: { command: 'BLOCK_HASH', module: 'respond',
    support: { windows: 'yes', linux: 'yes', macos: 'yes (killed after start)' } },
};

/**
 * The fallback of the `edr_delegate` execution path.
 *
 * Since decision 13 (14 Dec 2026) the SecurityIQ agent is the only system that
 * performs endpoint response. `DispatcherService` first offers the action to
 * agent-control (a signed command bound to the device and to the gate
 * evaluation). When agent-control declines (no enrolled agent, revoked, no
 * recent heartbeat, or `respond` not healthy) it reaches this class, which
 * reports the honest outcome: approved and recorded, NOT enforced. There is
 * no other execution path, and none is invented here.
 */
@Injectable()
export class EdrResponseService {
  /** Whether an execution path other than the agent exists. Never, since decision 13. */
  available(): boolean {
    return false;
  }

  /**
   * What the SecurityIQ agent can enforce, per action type, before anyone
   * approves an action. Enforcement on a given device also needs an enrolled,
   * online agent whose `respond` module reports healthy.
   */
  capabilityReport(): {
    available: boolean;
    executor: string;
    actions: { actionType: string; label: string; command: string | null; module: string | null; support: AgentCommandSupport | null; enforceable: boolean; reason: string }[];
  } {
    const actions = (Object.keys(ACTION_CATALOGUE) as ActionType[])
      .filter((t) => ACTION_CATALOGUE[t].mode === 'edr_delegate')
      .map((t) => {
        const a = AGENT_RESPONSE_COMMANDS[t];
        return a
          ? { actionType: t, label: ACTION_CATALOGUE[t].label, command: a.command, module: a.module, support: a.support, enforceable: true,
            reason: `Performed by the SecurityIQ agent (${a.module} module) on a device whose agent is online and whose ${a.module} module is healthy.` }
          : { actionType: t, label: ACTION_CATALOGUE[t].label, command: null, module: null, support: null, enforceable: false,
            reason: 'No SecurityIQ agent command performs this action.' };
      });
    return { available: true, executor: 'SecurityIQ agent (agent-control signed commands)', actions };
  }

  /** Reached only when the agent path declined the action. */
  async dispatch(action: ResponseAction): Promise<EdrDispatchResult> {
    const spec = ACTION_CATALOGUE[action.actionType as ActionType];
    const label = spec?.label ?? action.actionType;
    return {
      dispatched: false, target: 'securityiq-agent', reference: null,
      detail: `${label}: no SecurityIQ agent on '${action.targetId}' can take this action now (not enrolled, revoked, `
        + 'no recent heartbeat, or the respond module is not healthy). The action is approved and recorded but has NOT been enforced.',
    };
  }
}
