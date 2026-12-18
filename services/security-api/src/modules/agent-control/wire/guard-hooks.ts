/**
 * Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md): the two optional
 * hooks the agent-guard module plugs into agent-control. Neither is
 * required: without the agent-guard module, commands and update notices
 * behave exactly as before. Dependency-free.
 */
import type { EntityManager } from 'typeorm';
import type { ReleaseRow } from './artifact-version';

/** Injection token of the command guard (AgentCommandService.issue). */
export const AGENT_COMMAND_GUARD = 'AGENT_COMMAND_GUARD';

/** Injection token of the update-notice filter (AgentSessionService.collect). */
export const AGENT_RELEASE_FILTER = 'AGENT_RELEASE_FILTER';

/** A guardrail refused a command; the message names the rule. */
export class GuardRefusedError extends Error {
  constructor(readonly rule: string, message: string) {
    super(message);
    this.name = 'GuardRefusedError';
  }
}

export interface CommandGuardInput {
  tenantId: string;
  deviceId: string;
  type: string;
  params: Record<string, string>;
  actor: string;
}

export interface CommandGuard {
  /**
   * Called inside the issuing transaction after parameter and approval
   * checks and before signing. Throws GuardRefusedError to refuse. May
   * return parameters to add (guardOverride after a two-person override).
   */
  check(manager: EntityManager, input: CommandGuardInput): Promise<{ addParams?: Record<string, string> } | undefined>;
}

export interface ReleaseFilter {
  /**
   * The release builds this device may be offered (rings, pins, halted
   * rollouts). Gets what the registry would offer; returns a subset or
   * the builds of a pinned version.
   */
  filter(manager: EntityManager, tenantId: string, deviceId: string, deviceGroup: string | null, platform: string,
    rows: ReleaseRow[]): Promise<ReleaseRow[]>;
}
