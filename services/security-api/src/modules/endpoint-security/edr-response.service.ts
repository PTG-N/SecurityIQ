import { Injectable, Logger } from '@nestjs/common';
import { ResponseAction } from '../../entities';
import { ActionType } from '../response/action-catalogue';
import { ConnectorsService } from '../connectors/connectors.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';

export interface EdrDispatchResult {
  dispatched: boolean;
  target: string;
  reference: string | null;
  detail: string;
}

/**
 * The `edr_delegate` execution path (Phase 13).
 *
 * ── WHAT THIS FIXES ──────────────────────────────────────────────────────────
 * `DispatcherService` routed `mdm_delegate` actions to AWX and `internal`
 * actions to SecurityIQ, but every `edr_delegate` action — ISOLATE_ENDPOINT,
 * TERMINATE_PROCESS, QUARANTINE_FILE, BLOCK_HASH, BLOCK_PROCESS — returned
 * "requires a 'edr_delegate' connector, which is not configured". That was
 * honest but inert: an action could pass eight decision gates and then do
 * nothing. This class supplies the missing execution path via Wazuh Active
 * Response.
 *
 * ── WHAT IT DOES NOT CHANGE ──────────────────────────────────────────────────
 * Nothing about authorisation. The eight gates, the approval separation, the
 * capability check and the audit record all happen upstream in
 * `ResponseService` and are untouched. This class executes; it does not decide.
 * When Wazuh Active Response is unavailable or the command is not allow-listed,
 * it returns the SAME honest "approved but NOT enforced" outcome the dispatcher
 * returned before — the failure mode is preserved exactly.
 *
 * ── THE COMMAND MAPPING ──────────────────────────────────────────────────────
 * SecurityIQ action types map to NAMES of Active Response scripts configured in
 * the Wazuh manager's ossec.conf. The names are configurable because every
 * estate names them differently, and they are allow-listed in the Wazuh adapter
 * because a name that reaches `executeActiveResponse` without being on that
 * list does not run. There is no path from an action type to an arbitrary
 * command string.
 */
@Injectable()
export class EdrResponseService {
  private readonly logger = new Logger('endpoint-security:edr-response');

  /**
   * Action → environment variable naming the Wazuh AR command.
   *
   * Unmapped or unset means NOT dispatched — the action stays approved and
   * unenforced rather than being reported as done.
   */
  private readonly commandEnv: Partial<Record<ActionType, string>> = {
    ISOLATE_ENDPOINT: 'WAZUH_AR_ISOLATE',
    TERMINATE_PROCESS: 'WAZUH_AR_KILL_PROCESS',
    QUARANTINE_FILE: 'WAZUH_AR_QUARANTINE_FILE',
    BLOCK_PROCESS: 'WAZUH_AR_BLOCK_PROCESS',
    BLOCK_HASH: 'WAZUH_AR_BLOCK_HASH',
    BLOCK_IP: 'WAZUH_AR_BLOCK_IP',
  };

  constructor(private readonly connectors: ConnectorsService) {}

  /** Whether an EDR execution path exists at all in this deployment. */
  available(): boolean {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    return !!wazuh?.activeResponseAvailable();
  }

  /**
   * What this deployment could actually enforce, per action type.
   *
   * Surfaced to the UI so an analyst sees BEFORE approving that an action will
   * be recorded but not enforced — rather than discovering it in the outcome.
   */
  capabilityReport(): {
    available: boolean;
    allowedCommands: string[];
    actions: { actionType: string; command: string | null; enforceable: boolean; reason: string }[];
  } {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    const available = !!wazuh?.activeResponseAvailable();
    const allowed = wazuh?.allowedActiveResponseCommands() ?? [];

    const actions = Object.entries(this.commandEnv).map(([actionType, envKey]) => {
      const command = process.env[envKey!] ?? null;
      if (!available) {
        return { actionType, command, enforceable: false,
          reason: 'Wazuh Active Response is not enabled (WAZUH_ACTIVE_RESPONSE_ENABLED).' };
      }
      if (!command) {
        return { actionType, command: null, enforceable: false,
          reason: `No Wazuh AR command mapped. Set ${envKey}.` };
      }
      if (!allowed.includes(command)) {
        return { actionType, command, enforceable: false,
          reason: `Command '${command}' is not on WAZUH_ACTIVE_RESPONSE_COMMANDS.` };
      }
      return { actionType, command, enforceable: true,
        reason: `Enforced via Wazuh Active Response command '${command}'.` };
    });

    return { available, allowedCommands: allowed, actions };
  }

  /**
   * Dispatch one approved action to Wazuh Active Response.
   *
   * `action.targetId` is a SecurityIQ deviceId. Wazuh addresses agents by its
   * own numeric id, and the two are resolved through the `WAZUH-<id>` device
   * key the Wazuh connector already mints — rather than by hostname, which is
   * mutable and is exactly the wrong thing to isolate a machine on.
   */
  async dispatch(action: ResponseAction, hostname?: string | null): Promise<EdrDispatchResult> {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) {
      return { dispatched: false, target: 'edr_delegate', reference: null,
        detail: 'No EDR connector is registered. The action is approved and recorded but has NOT been enforced.' };
    }
    if (!wazuh.activeResponseAvailable()) {
      return { dispatched: false, target: 'wazuh', reference: null,
        detail: 'Wazuh Active Response is not enabled. Set WAZUH_ACTIVE_RESPONSE_ENABLED=true and an '
          + 'allow-list in WAZUH_ACTIVE_RESPONSE_COMMANDS. The action is approved and recorded but has NOT been enforced.' };
    }

    const envKey = this.commandEnv[action.actionType as ActionType];
    if (!envKey) {
      return { dispatched: false, target: 'wazuh', reference: null,
        detail: `No Wazuh Active Response command is mapped for ${action.actionType}. Not dispatched.` };
    }
    const command = process.env[envKey];
    if (!command) {
      return { dispatched: false, target: 'wazuh', reference: null,
        detail: `${action.actionType} maps to ${envKey}, which is not set. Not dispatched.` };
    }

    const agentId = await this.resolveAgentId(wazuh, action.targetId, hostname);
    if (!agentId) {
      return { dispatched: false, target: 'wazuh', reference: null,
        detail: `No Wazuh agent resolves for endpoint '${action.targetId}'. The endpoint may not run a `
          + 'Wazuh agent, or the agent has never connected. The action was NOT enforced.' };
    }

    const args = this.argumentsFor(action);
    const result = await wazuh.executeActiveResponse(agentId, command, args);

    if (result.dispatched) {
      this.logger.log(
        `dispatched ${action.actionKey} (${action.actionType}) to Wazuh agent ${agentId} via '${command}'`,
      );
    } else {
      this.logger.warn(`Wazuh AR refused ${action.actionKey}: ${result.detail}`);
    }

    return {
      dispatched: result.dispatched,
      target: 'wazuh',
      reference: result.reference,
      detail: result.detail,
    };
  }

  /**
   * Parameters an Active Response script receives.
   *
   * Only values the action catalogue already validated are forwarded — a pid is
   * a number, a hash matched /^[a-f0-9]{64}$/, a path matched an absolute-path
   * pattern. Nothing arbitrary reaches the script's argv.
   */
  private argumentsFor(action: ResponseAction): string[] {
    const p = (action.parameters ?? {}) as Record<string, unknown>;
    switch (action.actionType as ActionType) {
      case 'TERMINATE_PROCESS':
        return [String(p.pid ?? ''), String(p.processName ?? '')].filter(Boolean);
      case 'QUARANTINE_FILE':
        return [String(p.path ?? '')].filter(Boolean);
      case 'BLOCK_PROCESS':
        return [String(p.processName ?? '')].filter(Boolean);
      case 'BLOCK_HASH':
        return [String(p.sha256 ?? '')].filter(Boolean);
      case 'BLOCK_IP':
        return [String(p.address ?? '')].filter(Boolean);
      case 'ISOLATE_ENDPOINT':
      default:
        return [];
    }
  }

  /**
   * SecurityIQ deviceId → Wazuh agent id.
   *
   * Devices ingested from Wazuh carry the `WAZUH-<id>` key, which is exact.
   * Hostname matching is the fallback and is deliberately strict: isolating the
   * wrong machine because two hosts share a prefix is precisely the failure the
   * decision gates exist to prevent, and it must not be reintroduced here.
   */
  private async resolveAgentId(
    wazuh: WazuhConnector, deviceId: string, hostname?: string | null,
  ): Promise<string | null> {
    const direct = deviceId.match(/^WAZUH-(\d+)$/);
    if (direct) return direct[1];

    if (!hostname) return null;
    const agents = await wazuh.getAgents({ limit: 1000 });
    const match = agents.find(
      (a: any) => String(a?.name ?? '').toLowerCase() === hostname.toLowerCase(),
    );
    return match?.id ? String(match.id) : null;
  }
}
