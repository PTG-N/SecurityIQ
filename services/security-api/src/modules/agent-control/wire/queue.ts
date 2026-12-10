/**
 * Command queue rules: what may be delivered, when it expires, which results
 * move it, and whether a device can take a response action at all.
 *
 * Pure functions over plain records so the rules can be checked without a
 * database (see ../__selfcheck__). The services apply them in SQL/TypeORM.
 */

import { LONG_RUNNING_DEADLINE_SECONDS } from './catalogue';
import type { AgentCommandType } from './catalogue';

export type AgentCommandStatus =
  | 'queued' | 'delivered' | 'accepted' | 'succeeded' | 'failed' | 'rejected' | 'unsupported' | 'expired';

export const TERMINAL_STATUSES: AgentCommandStatus[] = ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'];
/** May still be delivered. (`accepted` is open too, but is never re-sent: the agent has it.) */
export const OPEN_STATUSES: AgentCommandStatus[] = ['queued', 'delivered'];
/** Waiting for an agent: not yet answered, or answered `accepted` and running (decision 3). */
export const UNFINISHED_STATUSES: AgentCommandStatus[] = ['queued', 'delivered', 'accepted'];

/** Detail recorded when an accepted command reaches its deadline with no final result. */
export const NO_FINAL_RESULT_DETAIL = 'no final result before deadline';

/**
 * The deadline sweep: $1 tenant, $2 NO_FINAL_RESULT_DETAIL, $3 device (when
 * `forDevice`). The accepted result is kept inside the new one.
 */
export function failOverdueAcceptedSql(forDevice: boolean): string {
  return `UPDATE agent_command
            SET status = 'failed', finished_at = now(), updated_at = now(),
                result = jsonb_build_object('status', 'failed', 'detail', $2::text, 'module', '',
                  'finished_at', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                  'deadline', true, 'accepted', result)
          WHERE tenant_id = $1 ${forDevice ? 'AND device_id = $3' : ''} AND status = 'accepted' AND final_deadline_at <= now()
          RETURNING id, type, device_id, response_action_id, final_deadline_at`;
}

/**
 * Device revoked (SR-09 follow-up): close every unfinished command of the
 * device at once instead of leaving it to the expiry and deadline sweeps.
 * Queued or delivered commands become `expired` (the device can no longer
 * fetch or acknowledge them); an `accepted` one becomes `failed` (it can no
 * longer report its outcome). $1 tenant, $2 device, $3 detail.
 */
export const CLOSE_REVOKED_DEVICE_COMMANDS_SQL = `UPDATE agent_command
            SET status = CASE WHEN status = 'accepted' THEN 'failed' ELSE 'expired' END,
                finished_at = now(), updated_at = now(),
                result = jsonb_build_object('status', CASE WHEN status = 'accepted' THEN 'failed' ELSE 'expired' END,
                  'detail', $3::text, 'module', '',
                  'finished_at', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                  'revoked', true, 'previous', result)
          WHERE tenant_id = $1 AND device_id = $2 AND status IN ('queued', 'delivered', 'accepted')
          RETURNING id, type, status, response_action_id`;

/**
 * Decision 3: until when an `accepted` command stays open. Long-running types
 * (INSTALL_PATCHES, INSTALL_SOFTWARE, UNINSTALL_SOFTWARE) get 24 hours from
 * issue, COLLECT_ARTEFACT 2 hours; every other type keeps its normal expiry.
 */
export function acceptedDeadline(type: string, issuedAt: Date, expiresAt: Date): Date {
  const seconds = LONG_RUNNING_DEADLINE_SECONDS[type as AgentCommandType];
  return seconds ? new Date(issuedAt.getTime() + seconds * 1000) : new Date(expiresAt.getTime());
}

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
    case 'ACCEPTED': return 'accepted';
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
 * - accepted → a FINAL status only (decision 3: the same command id reports
 *   its outcome later); a repeated `accepted` is ignored.
 * - already terminal (other than expired) → ignored; at-least-once delivery
 *   means duplicate results are expected and must be idempotent. That
 *   includes a late final result after the deadline sweep failed an accepted
 *   command: the service audits it but does not change the outcome.
 */
export function applyResult(current: AgentCommandStatus, reported: AgentCommandStatus | null): AgentCommandStatus | null {
  if (!reported) return null;
  if (current === 'queued' || current === 'delivered' || current === 'expired') return reported;
  if (current === 'accepted') return reported === 'accepted' ? null : reported;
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
  /** The agent module that must be healthy to take the command. Default `respond`. */
  module?: string;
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
  const name = i.module ?? 'respond';
  const owner = (i.modules ?? []).find((m) => m?.module === name);
  if (!owner) return { eligible: false, reason: `the agent does not run the '${name}' module` };
  if (normaliseHealthState(owner.state) !== 'healthy') {
    return { eligible: false, reason: `the agent's '${name}' module is ${normaliseHealthState(owner.state) || 'unknown'}` };
  }
  // supported_commands comes from Hello. Absent list = not yet known = refuse.
  if (!i.supportedCommands || !i.supportedCommands.includes(i.commandType)) {
    return { eligible: false, reason: `the agent has not declared support for ${i.commandType}` };
  }
  return { eligible: true, reason: `agent ${name} module healthy` };
}
