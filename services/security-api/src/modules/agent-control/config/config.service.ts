import {
  BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { assertSeparationOfDuties } from '../../../common/auth/separation-of-duties';
import { AgentCommandService, CommandRefusedError } from '../agent-command.service';
import { bindTenant, returningRows } from '../agent-tenancy';
import { CommandKeyUnavailableError } from '../keys/command-key.service';
import { ConfigItem } from '../wire/catalogue';
import {
  APPROVE_ASSIGNMENT_SQL, DELETE_ASSIGNMENT_SQL, DELETE_BASELINE_SQL, DEVICE_COMMANDS_SQL, DEVICE_DRIFTS_SQL, DEVICE_SQL,
  FRESH_UNHANDLED_DRIFT_DEVICES_SQL, GET_BASELINE_SQL, GROUP_DEVICES_SQL, LATEST_CHANGES_SQL, LIST_ASSIGNMENTS_SQL,
  LIST_BASELINES_SQL, RECENT_CONFIG_EVENTS_SQL, UPSERT_ASSIGNMENT_SQL, UPSERT_BASELINE_SQL,
} from './config-sql';
import {
  CONFIG_CATALOGUE, ChangeRow, ConfigInputError, DriftEventRow, KEY_RE, Plan, assignmentApproval, baselineDigest,
  compliancePercent, hasHighImpact, itemStatus, itemsFor, lookupRemediation, parseBaselineInput, planDevice, rolloutThreshold,
} from './config-wire';

const GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,127}$/;
const ID_LIST_RE = /^[a-z0-9][a-z0-9._-]{0,127}(,[a-z0-9][a-z0-9._-]{0,127})*$/;

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof ConfigInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

export interface DispatchOutcome { device_id: string; plan: Plan['action']; reason: string; command_id?: string; error?: string }

/**
 * Configuration enforcement on the server (decision 14, batch F3;
 * docs/agent/CONFIG-ENFORCEMENT.md 6): baselines (config:write, audited),
 * assignments to device groups (large rollouts need a second person),
 * dispatch of APPLY_CONFIG_BASELINE (reconcile), REVERT_CONFIG, and the
 * per-device compliance, enforcement results and drift history.
 *
 * Baselines that enforce a high-impact item are never dispatched from here:
 * the operator proposes the device's whole baseline as an
 * APPLY_CONFIG_BASELINE response action (approvalRequest gives the exact
 * parameters), a second person approves it, the eight gates run, and the
 * dispatcher issues it bound to that approval.
 */
@Injectable()
export class ConfigEnforcementService {
  private readonly logger = new Logger('config');
  private readonly threshold = rolloutThreshold(process.env);

  constructor(
    private readonly audit: AuditService,
    private readonly commands: AgentCommandService,
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  catalogue() {
    return { items: CONFIG_CATALOGUE, rollout_approval_threshold: this.threshold };
  }

  // ── Baselines ───────────────────────────────────────────────────────────

  async listBaselines(m: EntityManager, tenantId: string) {
    return (await m.query(LIST_BASELINES_SQL, [tenantId])) ?? [];
  }

  async saveBaseline(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = badRequest(() => parseBaselineInput(body));
    const digest = baselineDigest(b.items);
    let [row] = returningRows(await m.query(UPSERT_BASELINE_SQL, [tenantId, b.baseline_key, b.name, b.description, JSON.stringify(b.items), digest, actor]));
    const changed = !!row;
    if (!row) [row] = (await m.query(GET_BASELINE_SQL, [tenantId, b.baseline_key])) ?? [];
    if (changed) {
      await this.audit.append(m, { tenantId, actor, action: 'config.baseline_saved', targetType: 'config_baseline', targetId: b.baseline_key,
        payload: { version: row.version, digest, items: b.items, high_impact: hasHighImpact(b.items) } });
      await this.reconcileAssignedTo(m, tenantId, b.baseline_key, actor);
    }
    return { ...row, changed };
  }

  async deleteBaseline(m: EntityManager, tenantId: string, actor: string, key: string) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad baseline key');
    const rows = returningRows(await m.query(DELETE_BASELINE_SQL, [tenantId, key]));
    if (!rows.length) {
      if (((await m.query(GET_BASELINE_SQL, [tenantId, key])) ?? []).length) throw new ConflictException(`Baseline ${key} is assigned; unassign it first.`);
      throw new NotFoundException(`No baseline ${key}.`);
    }
    await this.audit.append(m, { tenantId, actor, action: 'config.baseline_deleted', targetType: 'config_baseline', targetId: key });
    return { deleted: key };
  }

  // ── Assignments ─────────────────────────────────────────────────────────

  async listAssignments(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_ASSIGNMENTS_SQL, [tenantId])) ?? [];
    return rows.map((a) => ({
      device_group: a.device_group, baseline_key: a.baseline_key, baseline_version: a.version, digest: a.digest,
      device_count: Number(a.device_count), requested_by: a.requested_by, requested_at: a.requested_at,
      approved_by: a.approved_by, approved_at: a.approved_at, approved_version: a.approved_version,
      high_impact: hasHighImpact(a.items ?? []),
      approval: assignmentApproval({ device_count: Number(a.device_count), approved_digest: a.approved_digest, digest: a.digest, threshold: this.threshold }),
    }));
  }

  async assign(m: EntityManager, tenantId: string, actor: string, body: any) {
    const group = String(body?.device_group ?? '');
    const key = String(body?.baseline_key ?? '');
    if (!GROUP_RE.test(group)) throw new BadRequestException('device_group is required (letters, digits, space . _ : -; up to 128)');
    if (!KEY_RE.test(key) || !((await m.query(GET_BASELINE_SQL, [tenantId, key])) ?? []).length) throw new BadRequestException(`No baseline ${key}.`);
    const [row] = returningRows(await m.query(UPSERT_ASSIGNMENT_SQL, [tenantId, group, key, actor]));
    await this.audit.append(m, { tenantId, actor, action: 'config.assignment_saved', targetType: 'config_assignment', targetId: group, payload: { baseline_key: key } });
    const assignment = (await this.listAssignments(m, tenantId)).find((a) => a.device_group === group);
    const dispatched = assignment?.approval === 'pending_approval' ? [] : await this.reconcileGroup(m, tenantId, group, actor);
    return { ...row, approval: assignment?.approval, dispatched };
  }

  /**
   * Second-person approval of a large rollout, bound to the baseline's
   * current digest and version (an edit puts it back to pending).
   */
  async approveAssignment(m: EntityManager, tenantId: string, approver: string, group: string) {
    const a = (await this.listAssignments(m, tenantId)).find((x) => x.device_group === group);
    if (!a) throw new NotFoundException(`No assignment for device group ${group}.`);
    assertSeparationOfDuties({ id: group, kind: 'policy', createdBy: a.requested_by }, approver);
    const [row] = returningRows(await m.query(APPROVE_ASSIGNMENT_SQL, [tenantId, group, approver, a.digest, a.baseline_version]));
    if (!row) throw new ForbiddenException('The requester of an assignment cannot approve it.');
    await this.audit.append(m, { tenantId, actor: approver, action: 'config.assignment_approved', targetType: 'config_assignment', targetId: group,
      payload: { baseline_key: a.baseline_key, digest: a.digest, version: a.baseline_version, device_count: a.device_count } });
    const dispatched = await this.reconcileGroup(m, tenantId, group, approver);
    return { ...row, dispatched };
  }

  async unassign(m: EntityManager, tenantId: string, actor: string, group: string) {
    const rows = returningRows(await m.query(DELETE_ASSIGNMENT_SQL, [tenantId, group]));
    if (!rows.length) throw new NotFoundException(`No assignment for device group ${group}.`);
    // Devices keep their settings and their last baseline: nothing is reverted implicitly.
    await this.audit.append(m, { tenantId, actor, action: 'config.assignment_deleted', targetType: 'config_assignment', targetId: group });
    return { deleted: group, note: 'Devices keep their current settings; use revert to restore the previous values.' };
  }

  // ── Dispatch ────────────────────────────────────────────────────────────

  private async reconcileAssignedTo(m: EntityManager, tenantId: string, key: string, actor: string) {
    for (const a of await this.listAssignments(m, tenantId)) {
      if (a.baseline_key === key && a.approval !== 'pending_approval') await this.reconcileGroup(m, tenantId, a.device_group, actor);
    }
  }

  /** Plan and issue for every active device of a group (CONFIG-ENFORCEMENT.md 6.3). */
  async reconcileGroup(m: EntityManager, tenantId: string, group: string, actor: string, only?: Set<string>): Promise<DispatchOutcome[]> {
    const a = (await this.listAssignments(m, tenantId)).find((x) => x.device_group === group);
    if (!a || a.approval === 'pending_approval') return [];
    const [b] = (await m.query(GET_BASELINE_SQL, [tenantId, a.baseline_key])) ?? [];
    if (!b) return [];
    const out: DispatchOutcome[] = [];
    for (const d of (await m.query(GROUP_DEVICES_SQL, [tenantId, group])) ?? []) {
      if (only && !only.has(d.device_id)) continue;
      const desired = itemsFor(b.items as ConfigItem[], d.platform);
      const plan = planDevice(desired, (await m.query(DEVICE_COMMANDS_SQL, [tenantId, d.device_id])) ?? [],
        ((await m.query(DEVICE_DRIFTS_SQL, [tenantId, d.device_id])) ?? []).filter((x: any) => !x.reapplied));
      const o: DispatchOutcome = { device_id: d.device_id, plan: plan.action, reason: plan.reason };
      if (plan.action === 'issue') {
        try {
          const c = await this.commands.issue(m, {
            tenantId, deviceId: d.device_id, type: 'APPLY_CONFIG_BASELINE', actor,
            params: { items: plan.items, baselineId: a.baseline_key, baselineVersion: String(b.version) },
          });
          o.command_id = c.id;
        } catch (err) {
          if (!(err instanceof CommandRefusedError) && !(err instanceof CommandKeyUnavailableError)) throw err;
          o.error = err.message;
        }
      }
      out.push(o);
    }
    if (out.some((o) => o.command_id)) this.logger.log(`group ${group}: ${out.filter((o) => o.command_id).length} APPLY_CONFIG_BASELINE issued`);
    return out;
  }

  async reconcile(m: EntityManager, tenantId: string, actor: string) {
    const results: Record<string, DispatchOutcome[]> = {};
    for (const a of await this.listAssignments(m, tenantId)) results[a.device_group] = await this.reconcileGroup(m, tenantId, a.device_group, actor);
    return results;
  }

  /** Every minute: devices with a drift the agent did not re-apply (rate-limited, state lost). */
  @Cron('30 * * * * *')
  async reconcileDriftAllTenants(): Promise<void> {
    if (!this.dataSource) return;
    const tenants: Array<{ id: string }> = await this.dataSource.query('SELECT id FROM tenant');
    for (const t of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, t.id);
          const devices = new Set<string>(((await m.query(FRESH_UNHANDLED_DRIFT_DEVICES_SQL, [t.id])) ?? []).map((r: any) => r.device_id));
          if (!devices.size) return;
          for (const a of await this.listAssignments(m, t.id)) await this.reconcileGroup(m, t.id, a.device_group, 'config-reconcile', devices);
        });
      } catch (err) {
        this.logger.error(`drift reconcile for tenant ${t.id} failed: ${err}`);
      }
    }
  }

  // ── Revert ──────────────────────────────────────────────────────────────

  async revert(m: EntityManager, tenantId: string, actor: string, deviceId: string, body: any) {
    const reason = String(body?.reason ?? '').trim();
    if (reason.length < 3 || reason.length > 500) throw new BadRequestException('A reason (3-500 characters) is required to revert.');
    const ids = Array.isArray(body?.remediation_ids) ? body.remediation_ids.map(String).join(',') : String(body?.remediation_ids ?? '');
    if (ids && (!ID_LIST_RE.test(ids) || ids.split(',').some((i: string) => !lookupRemediation(i)))) {
      throw new BadRequestException('remediation_ids must be catalogue ids');
    }
    try {
      const c = await this.commands.issue(m, { tenantId, deviceId, type: 'REVERT_CONFIG', actor, params: ids ? { remediationIds: ids } : {} });
      await this.audit.append(m, { tenantId, actor, action: 'config.revert_issued', targetType: 'agent_command', targetId: c.id,
        payload: { deviceId, remediation_ids: ids || 'all', reason } });
      return { command_id: c.id, status: c.status, expires_at: c.expiresAt };
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  // ── Views ───────────────────────────────────────────────────────────────

  /** One device: desired items, each item's status from the agent's own results, commands and drift. */
  async device(m: EntityManager, tenantId: string, deviceId: string) {
    const [d] = (await m.query(DEVICE_SQL, [tenantId, deviceId])) ?? [];
    if (!d) throw new NotFoundException(`No device ${deviceId}.`);
    const a = d.device_group ? (await this.listAssignments(m, tenantId)).find((x) => x.device_group === d.device_group) : undefined;
    const [b] = a ? (await m.query(GET_BASELINE_SQL, [tenantId, a.baseline_key])) ?? [] : [];
    const desired = b ? itemsFor(b.items as ConfigItem[], d.platform) : [];
    const changes: ChangeRow[] = (await m.query(LATEST_CHANGES_SQL, [tenantId, deviceId])) ?? [];
    const drifts: DriftEventRow[] = (await m.query(DEVICE_DRIFTS_SQL, [tenantId, deviceId])) ?? [];
    const items = desired.map((i) => {
      const rem = lookupRemediation(i.id)!;
      const change = changes.find((c) => c.remediation_id === i.id);
      const drift = drifts.find((x) => x.remediation_id === i.id);
      return { ...i, title: rem.title, check_id: rem.check_id, impact: rem.impact, status: itemStatus(change, drift),
        last_result: change ?? null, last_drift: drift ?? null };
    });
    const commands = (await m.query(DEVICE_COMMANDS_SQL, [tenantId, deviceId])) ?? [];
    const plan = b ? planDevice(desired, commands, drifts.filter((x) => !x.reapplied)) : null;
    return {
      device: d, assignment: a ?? null, baseline: b ? { baseline_key: b.baseline_key, version: b.version } : null,
      items, compliance_percent: compliancePercent(items.map((i) => i.status)), commands, plan,
      approval_request: plan?.action === 'needs_approval' ? this.approvalRequest(deviceId, plan.items, b) : null,
    };
  }

  /** The exact response action to propose for a baseline with high-impact items. */
  approvalRequest(deviceId: string, items: string, b: { baseline_key: string; version: number }) {
    return { actionType: 'APPLY_CONFIG_BASELINE', targetType: 'endpoint', targetId: deviceId, automationLevel: 'one_click_approve',
      parameters: { items, baselineId: b.baseline_key, baselineVersion: String(b.version) } };
  }

  /** Every device of every assigned group with its compliance. */
  async compliance(m: EntityManager, tenantId: string) {
    const out: any[] = [];
    for (const a of await this.listAssignments(m, tenantId)) {
      for (const d of (await m.query(GROUP_DEVICES_SQL, [tenantId, a.device_group])) ?? []) {
        const v = await this.device(m, tenantId, d.device_id);
        const counts: Record<string, number> = {};
        for (const i of v.items) counts[i.status] = (counts[i.status] ?? 0) + 1;
        out.push({ device_id: d.device_id, hostname: d.hostname, platform: d.platform, device_group: a.device_group,
          baseline_key: a.baseline_key, baseline_version: a.baseline_version, approval: a.approval,
          compliance_percent: v.compliance_percent, counts, items: v.items.length, plan: v.plan?.action ?? null });
      }
    }
    return out;
  }

  async events(m: EntityManager, tenantId: string, kind: 'results' | 'drift', deviceId?: string, limit = 100) {
    const types = kind === 'drift' ? ['config_drift'] : ['config_change'];
    const n = Math.min(Math.max(Number(limit) || 100, 1), 500);
    return (await m.query(RECENT_CONFIG_EVENTS_SQL, [tenantId, types, deviceId || null, n])) ?? [];
  }
}
