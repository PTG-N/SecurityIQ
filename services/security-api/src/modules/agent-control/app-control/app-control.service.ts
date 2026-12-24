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
import { GuardRefusedError } from '../wire/guard-hooks';
import { parsePolicyGroup, PolicyGroupError } from '../wire/policy-target';
import {
  APPROVE_ROLLOUT_SQL, AUDIT_ROWS_SQL, CURRENT_ROLLOUTS_SQL, DEVICE_STATUS_SQL, EVENTS_SQL, GET_POLICY_SQL, GET_ROLLOUT_SQL,
  INSERT_ROLLOUT_SQL, LIST_POLICIES_SQL, LIST_ROLLOUTS_SQL, MARK_DISPATCHED_SQL, NEXT_COMPILE_SEQ_SQL, REJECT_ROLLOUT_SQL,
  TARGET_DEVICES_SQL, UPSERT_POLICY_SQL,
} from './app-control-sql';
import {
  AppControlDocument, AppControlInputError, Mode, compile, deviceAppControlState, needsApproval, parseDocument, parsePolicyInput,
  ruleCounts, sectionText, suggest,
} from './app-control-wire';

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof AppControlInputError || err instanceof PolicyGroupError) throw new BadRequestException(err.message);
    throw err;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const note = (v: unknown) => (typeof v === 'string' ? v.slice(0, 2000) : '');

/**
 * Windows App Control (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md):
 * typed policy editor, compiler, two-person rollouts, per-device status,
 * audit and block events and rule suggestions. The only issuer of
 * APPLY_APP_CONTROL_POLICY and REMOVE_APP_CONTROL_POLICY.
 */
@Injectable()
export class AppControlService {
  private readonly logger = new Logger('app-control');

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly commands: AgentCommandService,
  ) {}

  // ── Policies ────────────────────────────────────────────────────────────

  async listPolicies(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_POLICIES_SQL, [tenantId])) ?? [];
    return rows.map((r) => {
      let counts: unknown = null;
      try { counts = ruleCounts(parseDocument(r.document)); } catch { counts = null; }
      return { ...r, rule_counts: counts };
    });
  }

  private async policy(m: EntityManager, tenantId: string, key: string) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad policy key');
    const [row] = (await m.query(GET_POLICY_SQL, [tenantId, key])) ?? [];
    if (!row) throw new NotFoundException(`No App Control policy ${key}.`);
    return row;
  }

  async getPolicy(m: EntityManager, tenantId: string, key: string) {
    const { base_xml, supplemental_xml, section_text, ...rest } = await this.policy(m, tenantId, key);
    return { ...rest, rule_counts: ruleCounts(parseDocument(rest.document)) };
  }

  async compiled(m: EntityManager, tenantId: string, key: string) {
    const r = await this.policy(m, tenantId, key);
    return { policy_key: r.policy_key, mode: r.mode, policy_version: r.policy_version, section_sha256: r.section_sha256,
      base_xml: r.base_xml, supplemental_xml: r.supplemental_xml };
  }

  /** Save typed rules: validated, compiled, versioned, audited. */
  async savePolicy(m: EntityManager, p: Principal, key: string, body: unknown) {
    const input = badRequest(() => parsePolicyInput(key, body));
    return this.store(m, p, input.policy_key, input.name, input.description, input.document, 'app_control.policy_saved');
  }

  private async store(m: EntityManager, p: Principal, key: string, name: string, description: string, doc: AppControlDocument, action: string,
    extra: Record<string, unknown> = {}) {
    const [{ seq }] = await m.query(NEXT_COMPILE_SEQ_SQL);
    const compiledPolicy = badRequest(() => compile(doc, key, Number(seq)));
    const { text, sha256 } = badRequest(() => sectionText(doc, key, compiledPolicy));
    const [row] = returningRows(await m.query(UPSERT_POLICY_SQL, [
      p.tenantId, key, name, description, doc.mode, JSON.stringify(doc), compiledPolicy.policy_version, compiledPolicy.base_xml,
      compiledPolicy.supplemental_xml, text, sha256, p.userId,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action, targetType: 'app_control_policy', targetId: key,
      payload: { sha256, version: row?.version, mode: doc.mode, policyVersion: compiledPolicy.policy_version, counts: ruleCounts(doc), ...extra },
    });
    return { ...row, rule_counts: ruleCounts(doc) };
  }

  // ── Rollouts ────────────────────────────────────────────────────────────

  async listRollouts(m: EntityManager, tenantId: string, limit = 50) {
    return (await m.query(LIST_ROLLOUTS_SQL, [tenantId, Math.min(Math.max(Number.isFinite(limit) ? limit : 50, 1), 200)])) ?? [];
  }

  private async targets(m: EntityManager, tenantId: string, group: string | null): Promise<string[]> {
    return ((await m.query(TARGET_DEVICES_SQL, [tenantId, group])) ?? []).map((r: any) => String(r.device_id));
  }

  /**
   * Request a rollout: apply a saved policy (its mode) or remove the
   * SecurityIQ policies, for a device group (or the tenant default).
   * Enforce, or more than five devices, waits for a different person.
   */
  async requestRollout(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    const action = b.action === 'remove' ? 'remove' : b.action === undefined || b.action === 'apply' ? 'apply' : null;
    if (!action) throw new BadRequestException('action must be apply or remove');
    const group = badRequest(() => parsePolicyGroup(b.device_group));
    const reason = note(b.reason);
    let pol: any = null;
    let mode: Mode | null = null;
    if (action === 'apply') {
      if (typeof b.policy_key !== 'string') throw new BadRequestException('policy_key is required to apply a policy');
      pol = await this.policy(m, p.tenantId, b.policy_key);
      mode = pol.mode === 'enforce' ? 'enforce' : 'audit';
    }
    const devices = await this.targets(m, p.tenantId, group);
    const approval = needsApproval(action, mode, devices.length);
    const [row] = returningRows(await m.query(INSERT_ROLLOUT_SQL, [
      p.tenantId, action, mode, pol?.policy_key ?? null, pol?.version ?? null, group, pol?.section_text ?? null, pol?.section_sha256 ?? null,
      devices.length, reason, p.userId,
    ]));
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'app_control.rollout_requested', targetType: 'app_control_rollout', targetId: row.id,
      payload: { action, mode, policyKey: pol?.policy_key ?? null, sha256: pol?.section_sha256 ?? null, deviceGroup: group,
        targetDevices: devices.length, needsApproval: approval, reason },
    });
    if (approval) return { ...row, needs_approval: true };
    return { ...(await this.dispatch(m, p.tenantId, p.userId, row.id)), needs_approval: false };
  }

  async approve(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.rollout(m, p.tenantId, id);
    if (r.status !== 'pending_approval' || r.approved_by) throw new ConflictException(`Rollout ${id} is ${r.status}, not waiting for approval.`);
    if (r.requested_by === p.userId) throw new SelfApprovalError('App Control rollout', id);
    const decided = returningRows(await m.query(APPROVE_ROLLOUT_SQL, [p.tenantId, id, p.userId, note(isObj(body) ? body.note : '')]));
    if (!decided.length) throw new ConflictException(`Rollout ${id} was decided meanwhile.`);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'app_control.rollout_approved', targetType: 'app_control_rollout', targetId: id,
      payload: { requestedBy: r.requested_by, action: r.action, mode: r.mode, sha256: r.section_sha256, deviceGroup: r.device_group,
        targetDevices: r.target_devices },
    });
    return this.dispatch(m, p.tenantId, p.userId, id);
  }

  async reject(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.rollout(m, p.tenantId, id);
    if (r.status !== 'pending_approval') throw new ConflictException(`Rollout ${id} is ${r.status}, not waiting for approval.`);
    const [row] = returningRows(await m.query(REJECT_ROLLOUT_SQL, [p.tenantId, id, p.userId, note(isObj(body) ? body.note : '')]));
    if (!row) throw new ConflictException(`Rollout ${id} was decided meanwhile.`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'app_control.rollout_rejected', targetType: 'app_control_rollout', targetId: id });
    return row;
  }

  private async rollout(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('bad rollout id');
    const [r] = (await m.query(GET_ROLLOUT_SQL, [tenantId, id])) ?? [];
    if (!r) throw new NotFoundException(`No App Control rollout ${id}.`);
    return r;
  }

  /**
   * Publish the `appcontrol` section for the group (apply) and issue the
   * signed command to every targeted device. Re-dispatching re-issues to
   * devices not in sync, without publishing again. Protected devices are
   * refused by the agent-guard command guard for enforce mode (listed in
   * the summary) unless a two-person override exists.
   */
  async dispatch(m: EntityManager, tenantId: string, actor: string, id: string) {
    const r = await this.rollout(m, tenantId, id);
    if (r.status === 'rejected') throw new ConflictException(`Rollout ${id} was rejected.`);
    if (r.status === 'pending_approval' && !r.approved_by && needsApproval(r.action, r.mode, r.target_devices)) {
      throw new ConflictException(`Rollout ${id} waits for a second person's approval (enforce mode, or more than five devices).`);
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
      sections.appcontrol = r.section_text; // the exact text whose SHA-256 the command names
      const pol = await this.policies.publish(m, tenantId, actor, sections, r.device_group ?? null);
      version = String(pol.version);
    }
    let devices = await this.targets(m, tenantId, r.device_group ?? null);
    if (redispatch) {
      const status = await this.deviceStatus(m, tenantId);
      const inSync = new Set(status.filter((d: any) => d.state === 'in_sync').map((d: any) => d.device_id));
      devices = devices.filter((d) => !inSync.has(d));
    }
    const type = r.action === 'apply' ? 'APPLY_APP_CONTROL_POLICY' : 'REMOVE_APP_CONTROL_POLICY';
    const params: Record<string, string> = r.action === 'apply' ? { policySha256: r.section_sha256, mode: r.mode } : {};
    const issued: Array<{ device_id: string; command_id: string }> = [];
    const refused: Array<{ device_id: string; reason: string }> = [];
    for (const deviceId of devices) {
      try {
        const c = await this.commands.issue(m, { tenantId, deviceId, type, params, approvalRef: r.id, actor: `app-control-rollout:${actor}` });
        issued.push({ device_id: deviceId, command_id: c.id });
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
        if (err instanceof CommandRefusedError || err instanceof GuardRefusedError) { refused.push({ device_id: deviceId, reason: err.message }); continue; }
        throw err;
      }
    }
    const summary = { issued, refused, redispatch };
    const [row] = returningRows(await m.query(MARK_DISPATCHED_SQL, [tenantId, id, version, JSON.stringify(summary)]));
    await this.audit.append(m, {
      tenantId, actor, action: 'app_control.rollout_dispatched', targetType: 'app_control_rollout', targetId: id,
      payload: { type, mode: r.mode, sha256: r.section_sha256, agentPolicyVersion: version, issued: issued.length, refused: refused.length, redispatch },
    });
    this.logger.log(`rollout ${id}: ${type} issued to ${issued.length} device(s), ${refused.length} refused`);
    return row;
  }

  // ── Status, events, suggestions ─────────────────────────────────────────

  async deviceStatus(m: EntityManager, tenantId: string, device = '') {
    if (device && !DEVICE_RE.test(device)) throw new BadRequestException('bad device id');
    const rows: any[] = (await m.query(DEVICE_STATUS_SQL, [tenantId, device])) ?? [];
    const current: any[] = (await m.query(CURRENT_ROLLOUTS_SQL, [tenantId])) ?? [];
    const byGroup = new Map(current.map((c) => [c.device_group ?? null, c]));
    return rows.map((r) => {
      const expected = byGroup.get(r.device_group ?? null) ?? byGroup.get(null) ?? null;
      const s = isObj(r.status) ? r.status : {};
      const applied = ['applied', 'suspended', 'resumed'].includes(s.state) ? s.policy_sha256 ?? null : null;
      const out = {
        device_id: r.device_id, hostname: r.hostname, platform: r.platform, device_group: r.device_group ?? null,
        last_heartbeat_at: r.last_heartbeat_at, health: r.module_health ?? null,
        last_state: s.state ?? null, status_at: r.status_at ?? null, applied_sha256: applied, policy_key: s.policy_key ?? null,
        mode: s.state === 'suspended' ? 'audit (suspended)' : (s.mode ?? null), method: s.method ?? null, reason: s.reason ?? null,
        restart_required: s.restart_required === true, audits_24h: Number(r.audits_24h ?? 0), blocks_24h: Number(r.blocks_24h ?? 0),
        expected: expected ? { rollout_id: expected.id, action: expected.action, mode: expected.mode, policy_key: expected.policy_key,
          sha256: expected.section_sha256 } : null,
      };
      return { ...out, state: deviceAppControlState({ ...out, expected_sha256: expected?.section_sha256 ?? null, expected_action: expected?.action ?? null }) };
    });
  }

  async events(m: EntityManager, tenantId: string, q: { limit?: string; device?: string; mode?: string; since_hours?: string }) {
    const n = Math.min(Math.max(Number(q.limit ?? 100) || 100, 1), 500);
    const device = q.device ?? '';
    if (device && !DEVICE_RE.test(device)) throw new BadRequestException('bad device id');
    const mode = q.mode ?? '';
    if (!['', 'audit', 'enforce'].includes(mode)) throw new BadRequestException('mode is audit or enforce');
    const hours = Math.min(Math.max(Number(q.since_hours ?? 168) || 168, 1), 24 * 90);
    const since = new Date(Date.now() - hours * 3600_000).toISOString();
    const status = mode === 'audit' ? 'detected' : mode === 'enforce' ? 'blocked' : '';
    const rows: any[] = (await m.query(EVENTS_SQL, [tenantId, n, device, status, since])) ?? [];
    return rows.map((r) => ({ ...r, outcome: r.response_status === 'blocked' ? 'blocked' : 'would_have_been_blocked' }));
  }

  async suggestions(m: EntityManager, tenantId: string, q: { days?: string; policy_key?: string }) {
    const days = Math.min(Math.max(Number(q.days ?? 14) || 14, 1), 30);
    const since = new Date(Date.now() - days * 86400_000).toISOString();
    let existing: AppControlDocument | null = null;
    if (q.policy_key) existing = parseDocument((await this.policy(m, tenantId, q.policy_key)).document);
    const rows = (await m.query(AUDIT_ROWS_SQL, [tenantId, since])) ?? [];
    return { days, policy_key: q.policy_key ?? null, audit_events: rows.length, items: suggest(rows, existing) };
  }

  /** Add the chosen suggestions to a policy as allow rules (a new policy version; still needs a rollout). */
  async acceptSuggestions(m: EntityManager, p: Principal, key: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const keys = Array.isArray(b.keys) ? b.keys.filter((k: unknown): k is string => typeof k === 'string' && /^[0-9a-f]{16}$/.test(k)) : [];
    if (!keys.length || keys.length > 200) throw new BadRequestException('keys: 1-200 suggestion keys');
    const pol = await this.policy(m, p.tenantId, key);
    const doc = parseDocument(pol.document);
    const days = Math.min(Math.max(Number(b.days ?? 14) || 14, 1), 30);
    const since = new Date(Date.now() - days * 86400_000).toISOString();
    const all = suggest((await m.query(AUDIT_ROWS_SQL, [p.tenantId, since])) ?? [], doc, 1000);
    const chosen = all.filter((s) => keys.includes(s.key));
    if (chosen.length !== keys.length) throw new ConflictException('Some suggestions are no longer current; reload them.');
    const used = new Set([...doc.allow.publishers, ...doc.allow.hashes, ...doc.allow.paths, ...doc.deny.publishers, ...doc.deny.hashes].map((r) => r.id));
    const next: AppControlDocument = JSON.parse(JSON.stringify(doc));
    for (const s of chosen) {
      let id = s.rule.id;
      for (let i = 2; used.has(id); i++) id = `${s.rule.id.slice(0, 60)}-${i}`;
      used.add(id);
      if (s.kind === 'publisher') next.allow.publishers.push({ ...(s.rule as any), id });
      else next.allow.hashes.push({ ...(s.rule as any), id });
    }
    const validated = badRequest(() => parseDocument(next));
    return this.store(m, p, key, pol.name, pol.description, validated, 'app_control.suggestions_accepted',
      { accepted: chosen.map((s) => ({ key: s.key, kind: s.kind, id: s.rule.id })) });
  }
}
