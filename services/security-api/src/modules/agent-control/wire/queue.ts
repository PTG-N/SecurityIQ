/**
 * Command queue rules: what may be delivered, when it expires, which results
 * move it, and whether a device can take a response action at all.
 *
 * Pure functions over plain records so the rules can be checked without a
 * database (see ../__selfcheck__). The services apply them in SQL/TypeORM.
 */

export type AgentCommandStatus =
  | 'queued' | 'delivered' | 'succeeded' | 'failed' | 'rejected' | 'unsupported' | 'expired';

export const TERMINAL_STATUSES: AgentCommandStatus[] = ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'];
export const OPEN_STATUSES: AgentCommandStatus[] = ['queued', 'delivered'];

/**
 * A delivered command with no result is re-sent after this long (at-least-once
 * delivery; the agent's replay store makes execution at-most-once). Without a
 * delay the agent — which polls again immediately after a non-empty response —
 * would spin on the same command until it reported a result.
 */
export const REDELIVERY_AFTER_MS = 60_000;

export interface QueuedCommandState {
  status: AgentCommandStatus;
  expiresAt: Date;
  deliveredAt?: Date | null;
}

export function isExpired(cmd: QueuedCommandState, now: Date): boolean {
  return cmd.expiresAt.getTime() <= now.getTime();
}

/** May this command go out in this poll? Expired commands are never (re-)sent. */
export function isDeliverable(cmd: QueuedCommandState, now: Date, redeliveryAfterMs = REDELIVERY_AFTER_MS): boolean {
  if (isExpired(cmd, now)) return false;
  if (cmd.status === 'queued') return true;
  if (cmd.status === 'delivered') {
    return !cmd.deliveredAt || now.getTime() - cmd.deliveredAt.getTime() >= redeliveryAfterMs;
  }
  return false;
}

/** Agent result status (Go lowercase or proto enum name) → stored status. */
export function normaliseResultStatus(raw: unknown): AgentCommandStatus | null {
  const s = String(raw ?? '').toUpperCase().replace(/^COMMAND_STATUS_/, '');
  switch (s) {
    case 'SUCCEEDED': return 'succeeded';
    case 'FAILED': return 'failed';
    case 'REJECTED': return 'rejected';
    case 'UNSUPPORTED': return 'unsupported';
    default: return null;
  }
}

/**
 * The status a result moves a command to, or null to ignore the result.
 *
 * - queued/delivered → the reported status.
 * - expired → the reported status as well: the agent may have executed the
 *   command just before it expired, and what actually happened outranks the
 *   server's timeout bookkeeping.
 * - already terminal (other than expired) → ignored; at-least-once delivery
 *   means duplicate results are expected and must be idempotent.
 */
export function applyResult(current: AgentCommandStatus, reported: AgentCommandStatus | null): AgentCommandStatus | null {
  if (!reported) return null;
  if (current === 'queued' || current === 'delivered' || current === 'expired') return reported;
  return null;
}

/** Clamp a requested lifetime to (0, 15 min]. Returns null when invalid. */
export function commandLifetimeSeconds(requested: number | undefined, fallback: number, max: number): number | null {
  const value = requested ?? fallback;
  if (!Number.isInteger(value) || value <= 0 || value > max) return null;
  return value;
}

// ── Response eligibility ────────────────────────────────────────────────────

export interface ModuleHealthRecord {
  module?: string;
  state?: string;
}

/** Go uses "healthy"; the proto JSON mapping uses "HEALTH_STATE_HEALTHY". Accept both. */
export function normaliseHealthState(raw: unknown): string {
  return String(raw ?? '').toLowerCase().replace(/^health_state_/, '');
}

export interface EligibilityInput {
  agentStatus: string | null | undefined;
  heartbeatReceivedAt: Date | null | undefined;
  modules: ModuleHealthRecord[] | null | undefined;
  supportedCommands: string[] | null | undefined;
  commandType: string;
  now: Date;
  maxHeartbeatAgeMs: number;
}

/**
 * Can this device's agent take this response action right now?
 * Every "no" carries the reason, because the dispatcher reports it.
 */
export function responseEligibility(i: EligibilityInput): { eligible: boolean; reason: string } {
  if (i.agentStatus !== 'active') return { eligible: false, reason: 'no active SecurityIQ agent is enrolled for this device' };
  if (!i.heartbeatReceivedAt) return { eligible: false, reason: 'the agent has not reported a heartbeat' };
  const age = i.now.getTime() - i.heartbeatReceivedAt.getTime();
  if (age > i.maxHeartbeatAgeMs) {
    return { eligible: false, reason: `the agent's last heartbeat is ${Math.round(age / 1000)}s old` };
  }
  const respond = (i.modules ?? []).find((m) => m?.module === 'respond');
  if (!respond) return { eligible: false, reason: "the agent does not run the 'respond' module" };
  if (normaliseHealthState(respond.state) !== 'healthy') {
    return { eligible: false, reason: `the agent's 'respond' module is ${normaliseHealthState(respond.state) || 'unknown'}` };
  }
  // supported_commands comes from Hello. Absent list = not yet known = refuse.
  if (!i.supportedCommands || !i.supportedCommands.includes(i.commandType)) {
    return { eligible: false, reason: `the agent has not declared support for ${i.commandType}` };
  }
  return { eligible: true, reason: 'agent respond module healthy' };
}
