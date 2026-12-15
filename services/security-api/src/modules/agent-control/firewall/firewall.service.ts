import {
  BadRequestException, ConflictException, Injectable, Logger, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { SelfApprovalError } from '../../../common/auth/separation-of-duties';
import { AgentCommandService, CommandRefusedError } from '../agent-command.service';
import { AgentPolicyService } from '../agent-policy.service';
import { returningRows } from '../agent-tenancy';
import { CommandKeyUnavailableError } from '../keys/command-key.service';
import { parsePolicyGroup, PolicyGroupError } from '../wire/policy-target';
import {
  APPROVE_ROLLOUT_SQL, CURRENT_ROLLOUTS_SQL, DECIDE_ROLLOUT_SQL, DEVICE_STATUS_SQL, GET_POLICY_SQL, GET_ROLLOUT_SQL, INSERT_ROLLOUT_SQL,
  LIST_POLICIES_SQL, LIST_ROLLOUTS_SQL, MARK_DISPATCHED_SQL, RECENT_BLOCKS_SQL, TARGET_DEVICES_SQL, UPSERT_POLICY_SQL,
} from './firewall-sql';
import {
  FirewallInputError, SINGLE_PERSON_MAX_DEVICES, deviceFirewallState, parsePolicyInput, sectionText, validateFirewallDocument,
} from './firewall-wire';

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof FirewallInputError || err instanceof PolicyGroupError) throw new BadRequestException(err.message);
    throw err;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const note = (v: unknown) => (typeof v === 'string' ? v.slice(0, 2000) : '');

/**
 * Host firewall management (decision 14, batch F2; docs/agent/HOST-FIREWALL.md):
 * policy editor, two-person rollouts, per-device status and blocked
 * connections. The only issuer of APPLY_FIREWALL_POLICY and
 * REMOVE_FIREWALL_POLICY.
 */
@Injectable()
export class FirewallService {
  private readonly logger = new Logger('firewall');

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly commands: AgentCommandService,
  ) {}

  // ── Policies ────────────────────────────────────────────────────────────

  async listPolicies(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_POLICIES_SQL, [tenantId])) ?? [];
    return rows.map((r) => {
      let summary: unknown = null;
      try { summary = validateFirewallDocument(r.document); } catch { summary = null; }
      return { ...r, summary };
    });
  }

  async savePolicy(m: EntityManager, p: Principal, body: unknown) {
    const input = badRequest(() => parsePolicyInput(body));
    const { text, sha256 } = badRequest(() => sectionText(input.document));
    const [row] = returningRows(await m.query(UPSERT_POLICY_SQL, [
      p.tenantId, input.policy_key, input.name, input.description, text, text, sha256, p.userId,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'firewall.policy_saved', targetType: 'firewall_policy', targetId: input.policy_key,
      payload: { sha256, version: row?.version, summary: validateFirewallDocument(input.document) },
    });
    return { ...row, summary: validateFirewallDocument(input.document) };
  }

  // ── Rollouts ────────────────────────────────────────────────────────────

  async listRollouts(m: EntityManager, tenantId: string, limit = 50) {
    return (await m.query(LIST_ROLLOUTS_SQL, [tenantId, Math.min(Math.max(limit, 1), 200)])) ?? [];
  }

  private async targets(m: EntityManager, tenantId: string, group: string | null): Promise<string[]> {
    return ((await m.query(TARGET_DEVICES_SQL, [tenantId, group])) ?? []).map((r: any) => String(r.device_id));
  }

  /**
   * Request a rollout: `apply` a saved policy, or `remove` the managed rule
   * set, for a device group (or the tenant default). One device: issued at
   * once. More: waits for a different person's approval.
   */
  async requestRollout(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    const action = b.action === 'remove' ? 'remove' : b.action === undefined || b.action === 'apply' ? 'apply' : null;
    if (!action) throw new BadRequestException('action must be apply or remove');
    const group = badRequest(() => parsePolicyGroup(b.device_group));
    const reason = note(b.reason);
    let policy: any = null;
    if (action === 'apply') {
      if (typeof b.policy_key !== 'string') throw new BadRequestException('policy_key is required to apply a policy');
      [policy] = (await m.query(GET_POLICY_SQL, [p.tenantId, b.policy_key])) ?? [];
      if (!policy) throw new NotFoundException(`No firewall policy ${b.policy_key}.`);
      const summary = badRequest(() => validateFirewallDocument(policy.document));
      if (!summary.enabled) throw new BadRequestException(`Firewall policy ${b.policy_key} has "enabled": false; the agents would refuse to apply it.`);
    }
    const devices = await this.targets(m, p.tenantId, group);
    const needsApproval = devices.length > SINGLE_PERSON_MAX_DEVICES;
    const [row] = returningRows(await m.query(INSERT_ROLLOUT_SQL, [
      p.tenantId, action, policy?.policy_key ?? null, policy?.version ?? null, group, policy?.section_text ?? null,
      policy?.section_sha256 ?? null, devices.length, 'pending_approval', reason, p.userId,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'firewall.rollout_requested', targetType: 'firewall_rollout', targetId: row.id,
      payload: { action, policyKey: policy?.policy_key ?? null, sha256: policy?.section_sha256 ?? null, deviceGroup: group,
        targetDevices: devices.length, needsApproval, reason },
    });
    if (needsApproval) return { ...row, needs_approval: true };
    return { ...(await this.dispatch(m, p.tenantId, p.userId, row.id)), needs_approval: false };
  }

  async approve(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.rollout(m, p.tenantId, id);
    if (r.status !== 'pending_approval' || r.approved_by) throw new ConflictException(`Rollout ${id} is ${r.status}, not waiting for approval.`);
    if (r.requested_by === p.userId) throw new SelfApprovalError('firewall rollout', id);
    const decided = returningRows(await m.query(APPROVE_ROLLOUT_SQL, [p.tenantId, id, p.userId, note(isObj(body) ? body.note : '')]));
    if (!decided.length) throw new ConflictException(`Rollout ${id} was decided meanwhile.`);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'firewall.rollout_approved', targetType: 'firewall_rollout', targetId: id,
      payload: { requestedBy: r.requested_by, action: r.action, sha256: r.section_sha256, deviceGroup: r.device_group, targetDevices: r.target_devices },
    });
    return this.dispatch(m, p.tenantId, p.userId, id);
  }

  async reject(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.rollout(m, p.tenantId, id);
    if (r.status !== 'pending_approval') throw new ConflictException(`Rollout ${id} is ${r.status}, not waiting for approval.`);
    const [row] = returningRows(await m.query(DECIDE_ROLLOUT_SQL, [p.tenantId, id, 'rejected', null, p.userId, note(isObj(body) ? body.note : '')]));
    if (!row) throw new ConflictException(`Rollout ${id} was decided meanwhile.`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'firewall.rollout_rejected', targetType: 'firewall_rollout', targetId: id });
    return row;
  }

  private async rollout(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('bad rollout id');
    const [r] = (await m.query(GET_ROLLOUT_SQL, [tenantId, id])) ?? [];
    if (!r) throw new NotFoundException(`No firewall rollout ${id}.`);
    return r;
  }

  /**
   * Publish the `firewall` section for the group (apply) and issue the
   * signed command to every targeted device. Re-dispatching an already
   * dispatched rollout re-issues the command to the devices that are not in
   * sync (offline devices, drift), without publishing again.
   */
  async dispatch(m: EntityManager, tenantId: string, actor: string, id: string) {
    const r = await this.rollout(m, tenantId, id);
    if (r.status === 'rejected') throw new ConflictException(`Rollout ${id} was rejected.`);
    if (r.status === 'pending_approval' && r.target_devices > SINGLE_PERSON_MAX_DEVICES && !r.approved_by) {
      throw new ConflictException(`Rollout ${id} reaches ${r.target_devices} devices and waits for a second person's approval.`);
    }
    const redispatch = r.status === 'dispatched';
    if (redispatch) {
      const current = ((await m.query(CURRENT_ROLLOUTS_SQL, [tenantId])) ?? []).find((c: any) => (c.device_group ?? null) === (r.device_group ?? null));
      if (current && current.id !== r.id) throw new ConflictException(`Rollout ${id} has been superseded by ${current.id}.`);
    }
    let version: string | null = r.agent_policy_version ?? null;
    if (r.action === 'apply' && !redispatch) {
      const current = await this.policies.targetFor(m, tenantId, r.device_group ?? null);
      const sections: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
      sections.firewall = r.section_text; // the exact text whose SHA-256 the command names
      const pol = await this.policies.publish(m, tenantId, actor, sections, r.device_group ?? null);
      version = String(pol.version);
    }
    let devices = await this.targets(m, tenantId, r.device_group ?? null);
    if (redispatch) {
      const status = await this.deviceStatus(m, tenantId);
      const inSync = new Set(status.filter((d: any) => d.state === 'in_sync').map((d: any) => d.device_id));
      devices = devices.filter((d) => !inSync.has(d));
    }
    const type = r.action === 'apply' ? 'APPLY_FIREWALL_POLICY' : 'REMOVE_FIREWALL_POLICY';
    const params = r.action === 'apply' ? { policySha256: r.section_sha256 } : {};
    const issued: Array<{ device_id: string; command_id: string }> = [];
    const refused: Array<{ device_id: string; reason: string }> = [];
    for (const deviceId of devices) {
      try {
        const c = await this.commands.issue(m, { tenantId, deviceId, type, params, approvalRef: r.id, actor: `firewall-rollout:${actor}` });
        issued.push({ device_id: deviceId, command_id: c.id });
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
        if (err instanceof CommandRefusedError) { refused.push({ device_id: deviceId, reason: err.message }); continue; }
        throw err;
      }
    }
    const summary = { issued, refused, redispatch };
    const [row] = returningRows(await m.query(MARK_DISPATCHED_SQL, [tenantId, id, version, JSON.stringify(summary)]));
    await this.audit.append(m, {
      tenantId, actor, action: 'firewall.rollout_dispatched', targetType: 'firewall_rollout', targetId: id,
      payload: { type, sha256: r.section_sha256, agentPolicyVersion: version, issued: issued.length, refused: refused.length, redispatch },
    });
    this.logger.log(`rollout ${id}: ${type} issued to ${issued.length} device(s), ${refused.length} refused`);
    return row;
  }

  // ── Status and events ───────────────────────────────────────────────────

  async deviceStatus(m: EntityManager, tenantId: string, device = '') {
    const rows: any[] = (await m.query(DEVICE_STATUS_SQL, [tenantId, device])) ?? [];
    const current: any[] = (await m.query(CURRENT_ROLLOUTS_SQL, [tenantId])) ?? [];
    const byGroup = new Map(current.map((c) => [c.device_group ?? null, c]));
    return rows.map((r) => {
      const expected = byGroup.get(r.device_group ?? null) ?? byGroup.get(null) ?? null;
      const s = isObj(r.status) ? r.status : {};
      const out = {
        device_id: r.device_id, hostname: r.hostname, platform: r.platform, device_group: r.device_group ?? null,
        last_heartbeat_at: r.last_heartbeat_at, health: r.module_health ?? null,
        last_state: s.state ?? null, status_at: r.status_at ?? null,
        applied_sha256: s.state === 'applied' || s.state === 'drift' ? s.policy_sha256 ?? null : null,
        mode: s.mode ?? null, method: s.method ?? null, default_inbound: s.default_inbound ?? null,
        rules_applied: s.rules_applied ?? null, rules_skipped: s.rules_skipped ?? [], drift: s.state === 'drift' ? (s.drift ?? s.reason ?? null) : null,
        reason: s.reason ?? null,
        last_rollback: r.rolled_back_at ? { at: r.rolled_back_at, reason: r.rollback?.reason ?? null, reverted_sha256: r.rollback?.reverted_sha256 ?? null } : null,
        expected: expected ? { rollout_id: expected.id, action: expected.action, policy_key: expected.policy_key, sha256: expected.section_sha256 } : null,
      };
      return { ...out, state: deviceFirewallState({ ...out, expected_sha256: expected?.section_sha256 ?? null, expected_action: expected?.action ?? null }) };
    });
  }

  async blocks(m: EntityManager, tenantId: string, limit: number, device = '') {
    const n = Math.min(Math.max(Number.isFinite(limit) ? limit : 100, 1), 500);
    return (await m.query(RECENT_BLOCKS_SQL, [tenantId, n, device])) ?? [];
  }
}
