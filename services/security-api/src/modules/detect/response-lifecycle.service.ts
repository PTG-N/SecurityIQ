import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { parseJson, reasonParam } from './detect-common';
import { withdrawQueued } from './av.service';

const REJECTABLE = ['proposed', 'awaiting_approval', 'approved'];
const CANCELLABLE_BEFORE = ['proposed', 'awaiting_approval', 'approved'];
const OUTCOMES = ['took_effect', 'did_not_take_effect'] as const;

/**
 * Is the dispatch outcome of this action unknown? True when nobody can say
 * from the record whether the device acted:
 * - still `executing` and its command was delivered (or accepted) but is
 *   past its expiry or final deadline;
 * - `failed` because a delivered command expired unanswered, an accepted one
 *   missed its final deadline, or the device was revoked before answering.
 * A command that expired while still queued never reached the device: known.
 */
export function dispatchOutcomeUnknown(action: { status: string; outcome?: any }, cmd: any | null, now = Date.now()): { unknown: boolean; why: string } {
  if (!cmd) return { unknown: false, why: 'no agent command was issued for this action' };
  const delivered = !!cmd.delivered_at;
  const result = parseJson<any>(cmd.result) ?? {};
  if (action.status === 'executing') {
    const deadline = cmd.final_deadline_at ?? cmd.expires_at;
    if (delivered && deadline && new Date(deadline).getTime() < now) return { unknown: true, why: 'delivered to the agent, no final result before its deadline' };
    return { unknown: false, why: 'still within its deadline: wait for the agent\'s result' };
  }
  if (action.status === 'failed') {
    if (cmd.status === 'expired' && delivered) return { unknown: true, why: 'delivered to the agent but never acknowledged before expiry' };
    if (cmd.status === 'failed' && result.deadline === true) return { unknown: true, why: 'accepted by the agent, no final result before its deadline' };
    if (/revoked/i.test(String(action.outcome?.detail ?? ''))) return { unknown: true, why: 'the device was revoked before it reported a result' };
  }
  return { unknown: false, why: `the outcome is known (action ${action.status}, command ${cmd.status})` };
}

/**
 * Response action lifecycle additions (decision 15): reject, cancel, and
 * resolution of an unknown dispatch outcome. The eight decision gates and
 * the approve/execute flow are unchanged (response.service.ts); these only
 * close actions, and record who did it and why.
 */
@Injectable()
export class ResponseLifecycleService {
  constructor(private readonly audit: AuditService) {}

  private async action(m: EntityManager, tenantId: string, key: string) {
    const [a] = (await m.query(`SELECT * FROM response_action WHERE tenant_id = $1 AND action_key = $2 FOR UPDATE`, [tenantId, key])) ?? [];
    if (!a) throw new NotFoundException(`Action ${key} not found`);
    return a;
  }

  private async lastCommand(m: EntityManager, tenantId: string, actionId: string) {
    const [c] = (await m.query(
      `SELECT id, type, status, result, delivered_at, expires_at, final_deadline_at FROM agent_command
        WHERE tenant_id = $1 AND response_action_id = $2 ORDER BY issued_at DESC LIMIT 1`, [tenantId, actionId])) ?? [];
    return c ?? null;
  }

  private shape(a: any) {
    return { actionKey: a.action_key, actionType: a.action_type, targetId: a.target_id, status: a.status, requestedBy: a.requested_by,
      approvedBy: a.approved_by, completedAt: a.completed_at, failureReason: a.failure_reason, verificationStatus: a.verification_status,
      outcome: parseJson(a.outcome) };
  }

  async reject(m: EntityManager, p: Principal, key: string, body: any) {
    const reason = reasonParam(body?.reason);
    const a = await this.action(m, p.tenantId, key);
    if (a.requested_by === p.userId) throw new ForbiddenException('You cannot reject your own action; cancel it instead.');
    if (!REJECTABLE.includes(a.status)) throw new BadRequestException(`Action ${key} is ${a.status}; only a proposed or approved action can be rejected.`);
    const outcome = { ...(parseJson<any>(a.outcome) ?? {}), rejected: { by: p.userId, at: new Date().toISOString(), reason } };
    await m.query(`UPDATE response_action SET status = 'rejected', outcome = $3::jsonb, failure_reason = $4, completed_at = now(), updated_at = now()
                    WHERE tenant_id = $1 AND id = $2`, [p.tenantId, a.id, JSON.stringify(outcome), `rejected: ${reason}`.slice(0, 4096)]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'response.rejected', targetType: 'response_action', targetId: key,
      payload: { reason, previous: a.status } });
    return this.shape((await m.query(`SELECT * FROM response_action WHERE id = $1`, [a.id]))[0]);
  }

  async cancel(m: EntityManager, p: Principal, key: string, body: any) {
    const reason = reasonParam(body?.reason);
    const a = await this.action(m, p.tenantId, key);
    let withdrawn: string[] = [];
    if (a.status === 'executing') {
      const cmds = await m.query(`SELECT id FROM agent_command WHERE tenant_id = $1 AND response_action_id = $2`, [p.tenantId, a.id]);
      withdrawn = await withdrawQueued(m, p.tenantId, (cmds ?? []).map((c: any) => c.id));
      if (!withdrawn.length) {
        throw new BadRequestException(`Action ${key}'s command has already been delivered to the agent and cannot be recalled. `
          + 'Wait for its result, then reverse it if needed (POST /api/v1/agent-control/admin/devices/:deviceId/reversals).');
      }
    } else if (!CANCELLABLE_BEFORE.includes(a.status)) {
      throw new BadRequestException(`Action ${key} is ${a.status}; it cannot be cancelled.`);
    }
    const outcome = { ...(parseJson<any>(a.outcome) ?? {}), cancelled: { by: p.userId, at: new Date().toISOString(), reason, withdrawnCommands: withdrawn },
      detail: withdrawn.length ? 'Cancelled before the agent received the command. The action did NOT take effect.' : 'Cancelled before execution.' };
    await m.query(`UPDATE response_action SET status = 'cancelled', outcome = $3::jsonb, failure_reason = $4, completed_at = now(), updated_at = now()
                    WHERE tenant_id = $1 AND id = $2`, [p.tenantId, a.id, JSON.stringify(outcome), `cancelled: ${reason}`.slice(0, 4096)]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'response.cancelled', targetType: 'response_action', targetId: key,
      payload: { reason, previous: a.status, withdrawnCommands: withdrawn } });
    return { ...this.shape((await m.query(`SELECT * FROM response_action WHERE id = $1`, [a.id]))[0]), withdrawnCommands: withdrawn };
  }

  async resolveDispatch(m: EntityManager, p: Principal, key: string, body: any) {
    const reason = reasonParam(body?.reason);
    const outcomeIn = String(body?.outcome ?? '');
    if (!(OUTCOMES as readonly string[]).includes(outcomeIn)) throw new BadRequestException(`outcome must be one of ${OUTCOMES.join(', ')}.`);
    const evidence = typeof body?.evidence === 'string' ? body.evidence.slice(0, 2000) : null;
    const a = await this.action(m, p.tenantId, key);
    if (a.requested_by === p.userId) throw new ForbiddenException('The requester cannot resolve their own action\'s outcome; another person must confirm it.');
    const cmd = await this.lastCommand(m, p.tenantId, a.id);
    const state = dispatchOutcomeUnknown({ status: a.status, outcome: parseJson(a.outcome) }, cmd);
    if (!state.unknown) throw new BadRequestException(`Action ${key}'s dispatch outcome is not unknown: ${state.why}.`);
    const took = outcomeIn === 'took_effect';
    const outcome = { ...(parseJson<any>(a.outcome) ?? {}), resolution: { outcome: outcomeIn, by: p.userId, at: new Date().toISOString(), reason, evidence,
      why: state.why, agentCommandId: cmd?.id ?? null, agentCommandStatus: cmd?.status ?? null },
      detail: took ? `Resolved by ${p.userId}: the action took effect (confirmed outside the agent's report).`
        : `Resolved by ${p.userId}: the action did NOT take effect.` };
    await m.query(
      `UPDATE response_action SET status = $3, outcome = $4::jsonb, verification_status = $5, verified_at = now(), completed_at = coalesce(completed_at, now()),
              failure_reason = $6, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
      [p.tenantId, a.id, took ? 'completed' : 'failed', JSON.stringify(outcome), took ? 'verified' : 'failed',
        took ? null : `resolved as not taken effect: ${reason}`.slice(0, 4096)]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'response.dispatch_resolved', targetType: 'response_action', targetId: key,
      payload: { outcome: outcomeIn, reason, evidence, why: state.why, previous: a.status, agentCommandId: cmd?.id ?? null } });
    return this.shape((await m.query(`SELECT * FROM response_action WHERE id = $1`, [a.id]))[0]);
  }

  /** For the console: whether an action's outcome can be resolved, and why. */
  async dispatchState(m: EntityManager, tenantId: string, key: string) {
    const [a] = (await m.query(`SELECT * FROM response_action WHERE tenant_id = $1 AND action_key = $2`, [tenantId, key])) ?? [];
    if (!a) throw new NotFoundException(`Action ${key} not found`);
    const cmd = await this.lastCommand(m, tenantId, a.id);
    return { actionKey: key, status: a.status, command: cmd ? { id: cmd.id, status: cmd.status, deliveredAt: cmd.delivered_at } : null,
      ...dispatchOutcomeUnknown({ status: a.status, outcome: parseJson(a.outcome) }, cmd) };
  }
}
