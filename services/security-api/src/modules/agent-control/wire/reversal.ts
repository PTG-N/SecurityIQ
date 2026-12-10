/**
 * Reversals: RELEASE_ISOLATION, UNBLOCK_HASH, UNBLOCK_PROCESS, RESTORE_FILE.
 *
 * The agent catalogue has a reversal for every reversible response command,
 * but the server's response catalogue (modules/response/action-catalogue.ts,
 * not this lane's) has no entry for them, so before round 11 nothing on the
 * server could ever issue one: an isolated pilot device could not be
 * released. Until the response layer adds them as gated actions
 * (docs/agent/proposals/control-plane-reversal-actions.md), a reversal is
 * issued ONLY as the undo of one earlier, gate-approved response action:
 *
 * - the original is a response action of this tenant targeting this device,
 *   of a reversible agent type, executed through the agent: its command
 *   reached the device (delivered) and the agent did not refuse it
 *   (`rejected` / `unsupported` applied nothing);
 * - the parameters come from the original, never from the caller
 *   (RESTORE_FILE takes the quarantineId the agent reported);
 * - the command carries the original's approval reference (the passed gate
 *   evaluation that authorised the change being undone), and at most one
 *   reversal per original may be open or succeeded;
 * - a newer delivered command of the same type and parameters supersedes the
 *   original (it must be reversed instead: undoing the older one would undo
 *   the newer one too).
 *
 * Pure and dependency-free; AgentCommandService does the I/O.
 */
import { AGENT_COMMAND_CATALOGUE, AGENT_RESPONSE_ACTIONS, isAgentCommandType } from './catalogue';
import type { AgentCommandType } from './catalogue';

export const REVERSAL_TYPES: AgentCommandType[] = AGENT_RESPONSE_ACTIONS
  .map((t) => AGENT_COMMAND_CATALOGUE[t].reversedBy)
  .filter((t): t is AgentCommandType => !!t);

export interface ReversalInput {
  deviceId: string;
  action: { actionType: string; targetType: string; targetId: string; mode: string } | null;
  /** The newest agent command issued for the action (same type), if any. */
  command: {
    type: string; deviceId: string; status: string; deliveredAt: Date | string | null;
    params: Record<string, unknown> | null; result: Record<string, any> | null; approvalRef: string;
  } | null;
}

export type ReversalPlan =
  | { ok: true; type: AgentCommandType; params: Record<string, string>; originalType: AgentCommandType }
  | { ok: false; status: 400 | 404 | 409; reason: string };

/** Agent results that mean nothing was changed on the device. */
const NOTHING_APPLIED = ['rejected', 'unsupported'];

export function planReversal(i: ReversalInput): ReversalPlan {
  const a = i.action;
  if (!a) return { ok: false, status: 404, reason: 'No such response action in this tenant.' };
  if (a.targetType !== 'endpoint' || a.targetId !== i.deviceId) {
    return { ok: false, status: 400, reason: `The response action targets ${a.targetType} ${String(a.targetId).slice(0, 64)}, not device ${i.deviceId}.` };
  }
  if (!isAgentCommandType(a.actionType) || !AGENT_RESPONSE_ACTIONS.includes(a.actionType)) {
    return { ok: false, status: 400, reason: `${String(a.actionType).slice(0, 64)} is not an agent response action.` };
  }
  const originalType = a.actionType;
  const type = AGENT_COMMAND_CATALOGUE[originalType].reversedBy;
  if (!type) return { ok: false, status: 400, reason: `${originalType} cannot be reversed.` };
  if (a.mode !== 'edr_delegate') return { ok: false, status: 400, reason: `The action ran as '${a.mode}', not through the agent.` };
  const c = i.command;
  if (!c || c.type !== originalType || c.deviceId !== i.deviceId) {
    return { ok: false, status: 409, reason: 'The action was never issued to the SecurityIQ agent on this device; there is nothing to reverse.' };
  }
  if (!c.deliveredAt) return { ok: false, status: 409, reason: `The ${originalType} command never reached the device (status ${c.status}); there is nothing to reverse.` };
  if (NOTHING_APPLIED.includes(c.status)) {
    return { ok: false, status: 409, reason: `The agent ${c.status} the ${originalType} command; nothing was changed on the device.` };
  }
  if (!c.approvalRef) return { ok: false, status: 409, reason: 'The original command carries no approval reference.' };

  const op = c.params ?? {};
  switch (type) {
    case 'RELEASE_ISOLATION':
      return { ok: true, type, params: {}, originalType };
    case 'UNBLOCK_HASH':
      if (typeof op.sha256 !== 'string') return { ok: false, status: 409, reason: 'The original BLOCK_HASH has no sha256.' };
      return { ok: true, type, params: { sha256: op.sha256 }, originalType };
    case 'UNBLOCK_PROCESS':
      if (typeof op.processName !== 'string') return { ok: false, status: 409, reason: 'The original BLOCK_PROCESS has no processName.' };
      return { ok: true, type, params: { processName: op.processName }, originalType };
    case 'RESTORE_FILE': {
      const q = c.result?.output?.quarantineId;
      if (c.status !== 'succeeded' || typeof q !== 'string' || !q) {
        return { ok: false, status: 409, reason: 'RESTORE_FILE needs the quarantineId of a succeeded QUARANTINE_FILE; the agent reported none.' };
      }
      return { ok: true, type, params: { quarantineId: q }, originalType };
    }
    default:
      return { ok: false, status: 400, reason: `${type} is not a supported reversal.` };
  }
}

/**
 * $1 tenant, $2 device, $3 reversal type, $4 original approval ref: a
 * reversal of the same original that is still open or succeeded.
 */
export const OPEN_OR_DONE_REVERSAL_SQL = `
  SELECT id, status FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND type = $3 AND approval_ref = $4
     AND status IN ('queued', 'delivered', 'accepted', 'succeeded')
   LIMIT 1`;

/**
 * Which parameter identifies "the same" standing effect per original type:
 * the agent keeps one isolation, one block per hash, one per process name.
 * QUARANTINE_FILE is absent: each quarantine is its own item (quarantineId),
 * so a newer one never makes restoring an older one wrong.
 */
export const SUPERSEDED_BY_KEY: Partial<Record<AgentCommandType, string>> = {
  ISOLATE_ENDPOINT: '', BLOCK_HASH: 'sha256', BLOCK_PROCESS: 'processName',
};

/**
 * $1 tenant, $2 device, $3 original type, $4 original command id, $5 key
 * parameter name ('' = any), $6 its value: a delivered, not refused command
 * of the same type (and key) issued after the original.
 */
export const NEWER_SAME_COMMAND_SQL = `
  SELECT n.id, n.response_action_id FROM agent_command n, agent_command o
   WHERE o.tenant_id = $1 AND o.id = $4
     AND n.tenant_id = $1 AND n.device_id = $2 AND n.type = $3 AND n.id <> o.id
     AND n.issued_at > o.issued_at AND n.delivered_at IS NOT NULL
     AND n.status NOT IN ('rejected', 'unsupported')
     AND ($5::text = '' OR n.params ->> $5::text = $6::text)
   LIMIT 1`;
