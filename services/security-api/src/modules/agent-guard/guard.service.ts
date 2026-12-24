import { BadRequestException, ForbiddenException, Injectable, Logger, NotFoundException, Optional, ServiceUnavailableException } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { createHash, randomUUID } from 'crypto';
import { readFileSync } from 'fs';
import { ModuleRef } from '@nestjs/core';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Tenant } from '../../entities';
import { AgentCommandService, CommandRefusedError } from '../agent-control/agent-command.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { bindTenant, returningRows, withTenant } from '../agent-control/agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from '../agent-control/keys/command-key.service';
import { checkLocalAbsPath } from '../agent-control/wire/pathsafe';
import { CommandGuard, CommandGuardInput, GuardRefusedError } from '../agent-control/wire/guard-hooks';
import {
  COMMAND_FEATURE, DESTRUCTIVE_TYPES, DEVICE_CHANGING_TYPES, FEATURES, Feature, GuardSettings, HARD_LIMITS, PROTECTED_TYPES,
  SAFE_MODE_FEATURES, SYSTEM_ACTOR, decideBlastRadius, enforceOnly, decideRate, formatToken, matchesProtected, offlineCode, offlineCodeVerifier,
  offlineKeyBytes, settingsFromRow, tokenSigningBytes, validateSettings,
} from './guard-core';
import * as Q from './guard-sql';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const MODULE_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const PROC_RE = /^[^/\\:*?"<>|\x00-\x1f]{1,255}$/;
const NON_DISABLEABLE = ['agent', 'agentctl', 'posture'];
export const REQUEST_KINDS = ['uninstall_token', 'offline_code', 'kill_switch', 'protected_override', 'protected_removal', 'blast_radius', 'group_safe_mode'] as const;
type RequestKind = typeof REQUEST_KINDS[number];

type Q = Record<string, unknown>;
const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
function page(q: Q, max = 500, def = 100) {
  const limit = Math.min(Math.max(Number(q.limit) || def, 1), max);
  const offset = Math.max(Number(q.offset) || 0, 0);
  return { limit, offset };
}
function reasonOf(v: unknown): string {
  const r = str(v, 500);
  if (r.length < 3) throw new BadRequestException('reason is required (3-500 characters).');
  return r;
}

/**
 * Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md): server-side
 * guardrails and fleet control.
 *
 * - The command guard (AGENT_COMMAND_GUARD) runs inside
 *   AgentCommandService.issue for every command: kill switches, safe mode,
 *   protected assets (two-person overrides), rate limits and blast radius
 *   with waves and hard caps. Every refusal is a decision row.
 * - Two-person requests (requester != approver, CHECK in the table):
 *   uninstall tokens, offline codes, kill switches, protected overrides and
 *   removals, blast-radius approvals, group safe mode.
 * - The signed `agentctl` policy section is composed here and published to
 *   the tenant default and every group policy, so devices get it at their
 *   next session poll.
 */
@Injectable()
export class AgentGuardService implements CommandGuard {
  private readonly logger = new Logger('agent-guard');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly moduleRef: ModuleRef,
    @Optional() private readonly keys?: CommandKeyService,
  ) {}

  /** Resolved lazily: AgentCommandService itself takes this module's command guard. */
  private commandService(): AgentCommandService {
    return this.moduleRef.get(AgentCommandService, { strict: false });
  }

  // ── Settings ──────────────────────────────────────────────────────────

  async settingsOf(m: EntityManager, t: string): Promise<GuardSettings> {
    const [row] = (await m.query(Q.SETTINGS_SQL, [t])) ?? [];
    return settingsFromRow(row?.settings);
  }

  async settings(m: EntityManager, t: string) {
    const [row] = (await m.query(Q.SETTINGS_SQL, [t])) ?? [];
    return { settings: settingsFromRow(row?.settings), hard_limits: HARD_LIMITS, updated_by: row?.updated_by ?? null, updated_at: row?.updated_at ?? null,
      offline_codes: this.offlineKeySource() };
  }

  async updateSettings(m: EntityManager, t: string, actor: string, body: unknown) {
    const cur = await this.settingsOf(m, t);
    const next = validateSettings(cur, body);
    if (typeof next === 'string') {
      await this.decide(m, t, actor, 'settings', 'refused', null, null, { reason: next });
      throw new BadRequestException(next);
    }
    await m.query(Q.UPSERT_SETTINGS_SQL, [t, JSON.stringify(next), actor]);
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.settings_updated', targetType: 'agent_guard', targetId: t, payload: { settings: next } });
    await this.decide(m, t, actor, 'settings', 'recorded', null, null, { settings: next });
    await this.publishAgentctl(m, t, actor);
    return this.settings(m, t);
  }

  // ── Decisions ─────────────────────────────────────────────────────────

  async decide(m: EntityManager, t: string, actor: string, rule: string, outcome: 'allowed' | 'refused' | 'needs_approval' | 'recorded',
    type: string | null, device: string | null, detail: Record<string, unknown>) {
    await m.query(Q.INSERT_DECISION_SQL, [t, actor.slice(0, 200), rule.slice(0, 64), outcome, type, device, JSON.stringify(detail)]);
  }

  /** A refusal survives the caller's rollback: its own transaction. */
  private async decideDurably(t: string, actor: string, rule: string, outcome: 'refused' | 'needs_approval', type: string, device: string, detail: Record<string, unknown>) {
    try {
      await withTenant(this.dataSource, t, (m) => this.decide(m, t, actor, rule, outcome, type, device, detail));
    } catch (err) {
      this.logger.warn(`decision not recorded: ${(err as Error)?.message ?? err}`);
    }
  }

  async decisions(m: EntityManager, t: string, q: Q) {
    const p = page(q);
    const outcome = str(q.outcome, 32);
    if (outcome && !['allowed', 'refused', 'needs_approval', 'recorded'].includes(outcome)) throw new BadRequestException('outcome is allowed|refused|needs_approval|recorded.');
    const rows = (await m.query(Q.DECISIONS_SQL, [t, outcome, str(q.rule, 64), str(q.device_id, 128), p.limit, p.offset])) ?? [];
    return { items: rows.map(({ total, ...r }: any) => r), total: rows[0]?.total ?? 0, limit: p.limit, offset: p.offset };
  }

  // ── The command guard ─────────────────────────────────────────────────

  async check(m: EntityManager, input: CommandGuardInput): Promise<{ addParams?: Record<string, string> } | undefined> {
    const { tenantId: t, deviceId, type, params, actor } = input;
    const refuse = async (rule: string, detail: string, outcome: 'refused' | 'needs_approval' = 'refused', extra: Record<string, unknown> = {}) => {
      await this.decideDurably(t, actor, rule, outcome, type, deviceId, { detail, params, ...extra });
      throw new GuardRefusedError(rule, `Guardrail ${rule}: ${detail}`);
    };
    if (params.guardOverride !== undefined) await refuse('override_forged', 'guardOverride is added only by an approved two-person override');
    if (actor === SYSTEM_ACTOR && (type === 'ROLLBACK_AGENT_UPDATE' || type === 'SET_UNINSTALL_CODE')) return undefined;
    const settings = await this.settingsOf(m, t);
    const gated = !enforceOnly(type, params);
    const feature = gated ? COMMAND_FEATURE[type] as Feature | undefined : undefined;
    if (feature) {
      const ks = (await m.query(Q.KILL_SWITCHES_SQL, [t])) ?? [];
      if (ks.some((k: any) => k.feature === feature && k.engaged)) await refuse('kill_switch', `the fleet kill switch for ${feature} is engaged`);
      if (SAFE_MODE_FEATURES.includes(feature)) {
        const [d] = (await m.query(Q.DEVICE_GROUP_SQL, [t, deviceId])) ?? [];
        const [sm] = (await m.query(Q.DEVICE_SAFE_MODE_SQL, [t, deviceId, d?.device_group ?? ''])) ?? [];
        if (sm?.on) await refuse('safe_mode', `the device${d?.device_group ? ` or its group ${d.device_group}` : ''} is in safe mode (monitoring only)`);
      }
    }
    let addParams: Record<string, string> | undefined;
    if (PROTECTED_TYPES.includes(type) && gated) {
      const live = (await m.query(Q.PROTECTED_LIVE_SQL, [t])) ?? [];
      const procs = live.filter((a: any) => a.kind === 'process').map((a: any) => a.value);
      const paths = live.filter((a: any) => a.kind === 'path').map((a: any) => a.value);
      const why = matchesProtected(type, params, procs, paths);
      if (why) await refuse('protected_asset', why);
      const [p] = (await m.query(Q.IS_PROTECTED_DEVICE_SQL, [t, deviceId, settings.protected_tags])) ?? [];
      if (p?.protected) {
        const used = returningRows(await m.query(Q.USE_OVERRIDE_SQL, [t, deviceId, type]));
        if (!used.length) await refuse('protected_device', `${deviceId} is a protected asset; ${type} needs an approved two-person override (protected_override)`);
        addParams = { guardOverride: used[0].id };
        await this.decide(m, t, actor, 'protected_device', 'allowed', type, deviceId, { override: used[0].id });
        await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.override_used', targetType: 'agent_guard_request', targetId: used[0].id,
          payload: { deviceId, type } });
      }
    }
    if (DESTRUCTIVE_TYPES.includes(type) && actor !== SYSTEM_ACTOR) {
      const [c] = (await m.query(Q.RATE_COUNTS_SQL, [t, deviceId, actor, DESTRUCTIVE_TYPES, SYSTEM_ACTOR])) ?? [];
      const r = decideRate({ tenant: c?.tenant ?? 0, operator: c?.operator ?? 0, device: c?.device ?? 0, limits: settings.rate_limits });
      if (!r.ok) { const f = r as { rule: string; detail: string }; await refuse(f.rule, f.detail); }
    }
    if (DEVICE_CHANGING_TYPES.includes(type) && actor !== SYSTEM_ACTOR) {
      const [b] = (await m.query(Q.BLAST_COUNTS_SQL, [t, type, settings.blast_radius.window_minutes, deviceId, SYSTEM_ACTOR])) ?? [];
      const [f] = (await m.query(Q.ACTIVE_FLEET_SQL, [t])) ?? [];
      const [ap] = (await m.query(Q.BLAST_APPROVAL_SQL, [t, type])) ?? [];
      let approval = null;
      if (ap) {
        const ps = ap.params ?? {};
        const [w] = (await m.query(Q.WAVE_COUNT_SQL, [t, type, Number(ps.wave_interval_minutes) || 60, SYSTEM_ACTOR])) ?? [];
        approval = { max_devices: Number(ps.max_devices), wave_size: Number(ps.wave_size), wave_interval_minutes: Number(ps.wave_interval_minutes),
          devicesInWave: w?.n ?? 0, waveStartedAt: w?.started ? new Date(w.started) : null };
      }
      const d = decideBlastRadius({ devicesInWindow: b?.others ?? 0, deviceAlreadyCounted: !!b?.counted, activeFleet: f?.n ?? 0,
        settings: settings.blast_radius, approval });
      if (!d.ok) {
        const f = d as { rule: string; detail: string; next_wave_at?: string };
        await refuse(`blast_radius_${f.rule}`, f.detail, f.rule === 'needs_approval' ? 'needs_approval' : 'refused', f.next_wave_at ? { next_wave_at: f.next_wave_at } : {});
      }
      if (d.ok && d.rule === 'approved_wave') {
        await this.decide(m, t, actor, 'blast_radius_wave', 'allowed', type, deviceId, { approval: ap.id });
      }
    }
    return addParams ? { addParams } : undefined;
  }

  // ── Protected assets ─────────────────────────────────────────────────

  async protectedAssets(m: EntityManager, t: string) {
    const s = await this.settingsOf(m, t);
    const assets = (await m.query(Q.PROTECTED_LIVE_SQL, [t])) ?? [];
    const devices = ((await m.query(Q.PROTECTED_DEVICES_SQL, [t, s.protected_tags])) ?? []).map((r: any) => r.device_id);
    return { items: assets, protected_tags: s.protected_tags, protected_devices: devices,
      note: 'Isolation, firewall blocks, process blocks and quarantine are refused on protected devices by the server and the agent; '
        + 'an override needs two people. Removing an asset needs a second person.' };
  }

  async addProtected(m: EntityManager, t: string, actor: string, b: Q) {
    const kind = str(b.kind, 16);
    const value = str(b.value, 1024);
    if (!['device', 'tag', 'process', 'path'].includes(kind)) throw new BadRequestException('kind is device|tag|process|path.');
    if (kind === 'device' && !DEVICE_RE.test(value)) throw new BadRequestException('value must be a device id.');
    if (kind === 'tag' && !/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(value)) throw new BadRequestException('value must be a tag of [a-z0-9._:-].');
    if (kind === 'process' && !PROC_RE.test(value)) throw new BadRequestException('value must be a bare executable name.');
    if (kind === 'path') {
      const e = checkLocalAbsPath(value);
      if (e) throw new BadRequestException(`path: ${e}`);
    }
    const rows = returningRows(await m.query(Q.INSERT_PROTECTED_SQL, [t, kind, value, str(b.reason, 500), actor]));
    if (!rows.length) throw new BadRequestException(`${kind} ${value} is already protected.`);
    if (kind === 'tag') {
      const s = await this.settingsOf(m, t);
      if (!s.protected_tags.includes(value)) {
        s.protected_tags = [...s.protected_tags, value].slice(0, 64);
        await m.query(Q.UPSERT_SETTINGS_SQL, [t, JSON.stringify(s), actor]);
      }
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.protected_added', targetType: 'agent_protected_asset', targetId: rows[0].id, payload: { kind, value } });
    await this.decide(m, t, actor, 'protected_asset', 'recorded', null, kind === 'device' ? value : null, { added: { kind, value } });
    await this.publishAgentctl(m, t, actor);
    return { id: rows[0].id, kind, value };
  }

  // ── Two-person requests ──────────────────────────────────────────────

  async requests(m: EntityManager, t: string, q: Q) {
    await m.query(Q.EXPIRE_REQUESTS_SQL, [t]);
    const p = page(q);
    const kind = str(q.kind, 32);
    if (kind && !REQUEST_KINDS.includes(kind as RequestKind)) throw new BadRequestException(`kind is one of ${REQUEST_KINDS.join(', ')}.`);
    const rows = (await m.query(Q.REQUESTS_SQL, [t, kind, str(q.state, 16), p.limit, p.offset])) ?? [];
    return { items: rows.map(({ total, ...r }: any) => r), total: rows[0]?.total ?? 0, limit: p.limit, offset: p.offset };
  }

  /** Validate a request's parameters per kind. */
  private async requestParams(m: EntityManager, t: string, kind: RequestKind, b: Q): Promise<{ params: Record<string, unknown>; minutes: number }> {
    const s = await this.settingsOf(m, t);
    const device = () => {
      const d = str(b.device_id, 128);
      if (!DEVICE_RE.test(d)) throw new BadRequestException('device_id is required.');
      return d;
    };
    switch (kind) {
      case 'uninstall_token': {
        const purpose = str(b.purpose, 16) || 'uninstall';
        if (!['uninstall', 'stop'].includes(purpose)) throw new BadRequestException('purpose is uninstall|stop.');
        const validity = b.validity_minutes === undefined ? s.token_validity_minutes : Number(b.validity_minutes);
        if (!Number.isInteger(validity) || validity < HARD_LIMITS.token_validity_minutes[0] || validity > HARD_LIMITS.token_validity_minutes[1]) {
          throw new BadRequestException(`validity_minutes must be ${HARD_LIMITS.token_validity_minutes.join('-')}.`);
        }
        const d = device();
        const [row] = (await m.query(Q.DEVICE_GROUP_SQL, [t, d])) ?? [];
        if (!row) throw new NotFoundException(`No enrolled agent ${d}.`);
        return { params: { device_id: d, purpose, validity_minutes: validity }, minutes: 24 * 60 };
      }
      case 'offline_code': {
        if (!this.offlineKeySource().available) throw new ServiceUnavailableException(`Offline codes are not available: ${this.offlineKeySource().reason}`);
        return { params: { device_id: device() }, minutes: 24 * 60 };
      }
      case 'kill_switch': {
        const feature = str(b.feature, 32);
        if (!FEATURES.includes(feature as Feature)) throw new BadRequestException(`feature is one of ${FEATURES.join(', ')}.`);
        if (typeof b.engage !== 'boolean') throw new BadRequestException('engage must be true or false.');
        return { params: { feature, engage: b.engage }, minutes: 24 * 60 };
      }
      case 'protected_override': {
        const type = str(b.command_type, 64);
        if (!PROTECTED_TYPES.includes(type)) throw new BadRequestException(`command_type is one of ${PROTECTED_TYPES.join(', ')}.`);
        return { params: { device_id: device(), command_type: type }, minutes: 4 * 60 };
      }
      case 'protected_removal': {
        const id = str(b.asset_id, 64);
        if (!UUID_RE.test(id)) throw new BadRequestException('asset_id is required.');
        return { params: { asset_id: id }, minutes: 24 * 60 };
      }
      case 'blast_radius': {
        const type = str(b.command_type, 64);
        if (!DEVICE_CHANGING_TYPES.includes(type)) throw new BadRequestException(`command_type is one of ${DEVICE_CHANGING_TYPES.join(', ')}.`);
        const n = (k: string, lo: number, hi: number) => {
          const v = Number(b[k]);
          if (!Number.isInteger(v) || v < lo || v > hi) throw new BadRequestException(`${k} must be ${lo}-${hi} (hard limit).`);
          return v;
        };
        const max = n('max_devices', 1, HARD_LIMITS.hard_cap_devices_per_window);
        const wave = n('wave_size', ...HARD_LIMITS.wave_size);
        const interval = n('wave_interval_minutes', ...HARD_LIMITS.wave_interval_minutes);
        const hours = b.valid_hours === undefined ? 24 : n('valid_hours', 1, 168);
        return { params: { command_type: type, max_devices: max, wave_size: Math.min(wave, max), wave_interval_minutes: interval }, minutes: hours * 60 };
      }
      case 'group_safe_mode': {
        const g = str(b.device_group, 64);
        if (!GROUP_RE.test(g)) throw new BadRequestException('device_group is required.');
        if (typeof b.engage !== 'boolean') throw new BadRequestException('engage must be true or false.');
        return { params: { device_group: g, engage: b.engage }, minutes: 24 * 60 };
      }
    }
  }

  async createRequest(m: EntityManager, t: string, actor: string, b: Q) {
    const kind = str(b.kind, 32) as RequestKind;
    if (!REQUEST_KINDS.includes(kind)) throw new BadRequestException(`kind is one of ${REQUEST_KINDS.join(', ')}.`);
    const reason = reasonOf(b.reason);
    const { params, minutes } = await this.requestParams(m, t, kind, (b.params && typeof b.params === 'object' ? b.params : b) as Q);
    const [row] = returningRows(await m.query(Q.INSERT_REQUEST_SQL, [t, kind, JSON.stringify(params), reason, actor, minutes]));
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.request_created', targetType: 'agent_guard_request', targetId: row.id, payload: { kind, params, reason } });
    await this.decide(m, t, actor, `request_${kind}`, 'needs_approval', null, (params.device_id as string) ?? null, { request: row.id, params });
    return { ...row, result: null };
  }

  async rejectRequest(m: EntityManager, t: string, actor: string, id: string, b: Q) {
    if (!UUID_RE.test(id)) throw new BadRequestException('id must be a request id.');
    const [cur] = (await m.query(Q.REQUEST_SQL, [t, id])) ?? [];
    if (!cur) throw new NotFoundException('No such request.');
    if (cur.requested_by === actor) throw new ForbiddenException('The requester cannot decide their own request.');
    const rows = returningRows(await m.query(Q.DECIDE_REQUEST_SQL, [t, id, 'rejected', actor, JSON.stringify({ note: str(b.note, 500) }), null]));
    if (!rows.length) throw new BadRequestException(`Request is ${cur.state}, not pending.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.request_rejected', targetType: 'agent_guard_request', targetId: id, payload: { kind: cur.kind } });
    await this.decide(m, t, actor, `request_${cur.kind}`, 'refused', null, cur.params?.device_id ?? null, { request: id, rejected_by: actor });
    return { ...rows[0], result: null };
  }

  /** Approve (a different person) and carry the request out. */
  async approveRequest(m: EntityManager, t: string, actor: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('id must be a request id.');
    await m.query(Q.EXPIRE_REQUESTS_SQL, [t]);
    const [cur] = (await m.query(Q.REQUEST_SQL, [t, id])) ?? [];
    if (!cur) throw new NotFoundException('No such request.');
    if (cur.requested_by === actor) throw new ForbiddenException('Two-person rule: the requester cannot approve their own request.');
    if (cur.state !== 'pending') throw new BadRequestException(`Request is ${cur.state}, not pending.`);
    const p = cur.params ?? {};
    let result: Record<string, unknown> = {};
    let expiresAt: string | null = null;
    switch (cur.kind as RequestKind) {
      case 'uninstall_token': {
        const now = Math.floor(Date.now() / 1000);
        const naf = now + Number(p.validity_minutes) * 60;
        const tokenId = randomUUID();
        if (!this.keys) throw new ServiceUnavailableException('No command key: tokens cannot be signed.');
        const payload = tokenSigningBytes(tokenId, p.device_id, t, p.purpose, now - 60, naf);
        let sig: Buffer;
        try {
          const { signer } = await this.keys.signerForDevice(m, t, p.device_id);
          sig = await signer.sign(payload);
        } catch (err) {
          if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
          throw err;
        }
        result = { token: formatToken(payload, sig), token_id: tokenId, device_id: p.device_id, purpose: p.purpose,
          not_after: new Date(naf * 1000).toISOString(), token_sha256: createHash('sha256').update(formatToken(payload, sig)).digest('hex') };
        expiresAt = new Date(naf * 1000).toISOString();
        break;
      }
      case 'offline_code': {
        const key = await this.offlineKey(m, t);
        const [st] = (await m.query(Q.OFFLINE_STATE_SQL, [t, p.device_id])) ?? [];
        if (!st?.delivered_generation) throw new BadRequestException(`${p.device_id} has not confirmed an offline-code verifier yet; it gets one at its next check-in.`);
        const gen = Number(st.delivered_generation);
        result = { code: offlineCode(key, p.device_id, gen), generation: `g${gen}`, device_id: p.device_id };
        await m.query(`UPDATE agent_offline_code_state SET revealed_at = now() WHERE tenant_id = $1 AND device_id = $2`, [t, p.device_id]);
        break;
      }
      case 'kill_switch': {
        await m.query(Q.UPSERT_KILL_SWITCH_SQL, [t, p.feature, !!p.engage, cur.requested_by, actor, id]);
        result = { feature: p.feature, engaged: !!p.engage };
        break;
      }
      case 'protected_override':
        result = { device_id: p.device_id, command_type: p.command_type, note: 'single use; the next matching command carries guardOverride' };
        break;
      case 'protected_removal': {
        const rows = returningRows(await m.query(Q.REMOVE_PROTECTED_SQL, [t, p.asset_id, actor]));
        if (!rows.length) throw new BadRequestException('The asset is no longer protected.');
        result = { removed: rows[0] };
        break;
      }
      case 'blast_radius':
        result = { ...p };
        break;
      case 'group_safe_mode':
        await m.query(Q.UPSERT_SAFE_MODE_SQL, [t, 'group', p.device_group, !!p.engage, cur.reason, cur.requested_by, null]);
        result = { device_group: p.device_group, engaged: !!p.engage };
        break;
    }
    const rows = returningRows(await m.query(Q.DECIDE_REQUEST_SQL, [t, id, 'approved', actor, JSON.stringify(result), expiresAt]));
    if (!rows.length) throw new BadRequestException('The request changed while it was approved; try again.');
    const audited = { ...result };
    delete audited.token;
    delete audited.code;
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.request_approved', targetType: 'agent_guard_request', targetId: id,
      payload: { kind: cur.kind, requestedBy: cur.requested_by, result: audited } });
    await this.decide(m, t, actor, `request_${cur.kind}`, 'allowed', null, p.device_id ?? null, { request: id, approved_by: actor, result: audited });
    if (['kill_switch', 'protected_removal', 'group_safe_mode'].includes(cur.kind)) await this.publishAgentctl(m, t, actor);
    return { ...rows[0], result };
  }

  /** The secret of an approved token or code request: requester or approver only, while valid. */
  async requestSecret(m: EntityManager, t: string, actor: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('id must be a request id.');
    const [cur] = (await m.query(Q.REQUEST_SQL, [t, id])) ?? [];
    if (!cur) throw new NotFoundException('No such request.');
    if (actor !== cur.requested_by && actor !== cur.decided_by) throw new ForbiddenException('Only the requester and the approver can see it.');
    if (cur.state !== 'approved' || new Date(cur.expires_at).getTime() < Date.now()) throw new BadRequestException(`Request is ${cur.state}.`);
    if (!['uninstall_token', 'offline_code'].includes(cur.kind)) throw new BadRequestException('Only token and offline-code requests have a secret.');
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.secret_viewed', targetType: 'agent_guard_request', targetId: id, payload: { kind: cur.kind } });
    return { id, kind: cur.kind, ...cur.result };
  }

  // ── Kill switches, safe mode, modules ────────────────────────────────

  async killSwitches(m: EntityManager, t: string) {
    const rows = (await m.query(Q.KILL_SWITCHES_SQL, [t])) ?? [];
    const by = new Map<string, Record<string, unknown>>(rows.map((r: any) => [r.feature, r]));
    return { items: FEATURES.map((f) => ({ feature: f, engaged: false, ...(by.get(f) ?? {}) })),
      note: 'Engaging or releasing a kill switch is a two-person request (kind kill_switch); it reaches every device at its next check-in.' };
  }

  async safeMode(m: EntityManager, t: string) {
    return { items: (await m.query(Q.SAFE_MODE_SQL, [t])) ?? [] };
  }

  /** SET_SAFE_MODE to one device (the command guard's blast radius applies). */
  async setDeviceSafeMode(m: EntityManager, t: string, actor: string, deviceId: string, b: Q) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('device id required.');
    const state = str(b.state, 4);
    if (state !== 'on' && state !== 'off') throw new BadRequestException('state is on|off.');
    const reason = reasonOf(b.reason);
    const cmd = await this.issue(m, { tenantId: t, deviceId, type: 'SET_SAFE_MODE', params: { state, reason }, actor });
    await m.query(Q.UPSERT_SAFE_MODE_SQL, [t, 'device', deviceId, state === 'on', reason, actor, cmd.id]);
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.safe_mode', targetType: 'device', targetId: deviceId, payload: { state, reason, command: cmd.id } });
    await this.decide(m, t, actor, 'safe_mode', 'recorded', 'SET_SAFE_MODE', deviceId, { state, reason, command: cmd.id });
    return { command_id: cmd.id, device_id: deviceId, state };
  }

  async resetBreaker(m: EntityManager, t: string, actor: string, b: Q) {
    const deviceId = str(b.device_id, 128);
    const mod = str(b.module, 32) || 'all';
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('device_id is required.');
    if (mod !== 'all' && !MODULE_RE.test(mod)) throw new BadRequestException('module must be a module name or all.');
    const cmd = await this.issue(m, { tenantId: t, deviceId, type: 'RESET_CIRCUIT_BREAKER', params: { module: mod }, actor });
    await this.decide(m, t, actor, 'circuit_breaker_reset', 'recorded', 'RESET_CIRCUIT_BREAKER', deviceId, { module: mod, command: cmd.id });
    return { command_id: cmd.id, device_id: deviceId, module: mod };
  }

  async modules(m: EntityManager, t: string, q: Q) {
    const toggles = (await m.query(Q.MODULE_TOGGLES_SQL, [t])) ?? [];
    const states = ((await m.query(Q.MODULE_STATES_SQL, [t, str(q.device_group, 64)])) ?? []).map((r: any) => ({
      device_id: r.device_id, hostname: r.hostname, device_group: r.device_group, heartbeat_at: r.received_at,
      modules: (Array.isArray(r.module_health) ? r.module_health : []).map((h: any) => ({ module: h.module, state: h.state, detail: h.detail ?? null })),
    }));
    return { toggles, devices: states };
  }

  async setModules(m: EntityManager, t: string, actor: string, b: Q) {
    const group = str(b.device_group, 64);
    if (group && !GROUP_RE.test(group)) throw new BadRequestException('device_group must be a group name ("" = tenant default).');
    const mods = b.modules;
    if (!mods || typeof mods !== 'object' || Array.isArray(mods)) throw new BadRequestException('modules must be {name: true|false|null}.');
    const entries = Object.entries(mods as Record<string, unknown>);
    if (!entries.length || entries.length > 64) throw new BadRequestException('1-64 modules.');
    for (const [name, v] of entries) {
      if (!MODULE_RE.test(name)) throw new BadRequestException(`${name} is not a module name.`);
      if (v === false && NON_DISABLEABLE.includes(name)) throw new BadRequestException(`${name} cannot be turned off.`);
      if (v !== true && v !== false && v !== null) throw new BadRequestException(`${name}: true, false or null (inherit).`);
    }
    for (const [name, v] of entries) {
      if (v === null) await m.query(Q.DELETE_MODULE_TOGGLE_SQL, [t, group, name]);
      else await m.query(Q.UPSERT_MODULE_TOGGLE_SQL, [t, group, name, v, actor]);
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'agent_guard.modules_set', targetType: 'device_group', targetId: group || '(default)', payload: { modules: mods } });
    await this.decide(m, t, actor, 'module_control', 'recorded', null, null, { device_group: group || null, modules: mods });
    await this.publishAgentctl(m, t, actor);
    return this.modules(m, t, {});
  }

  // ── Device view, breakers, tamper ─────────────────────────────────────

  async deviceGuard(m: EntityManager, t: string, deviceId: string) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('device id required.');
    const [d] = (await m.query(Q.DEVICE_GROUP_SQL, [t, deviceId])) ?? [];
    if (!d) throw new NotFoundException(`No enrolled agent ${deviceId}.`);
    const s = await this.settingsOf(m, t);
    const latest = (await m.query(Q.DEVICE_HEALTH_EVENTS_SQL, [t, deviceId])) ?? [];
    const by = (k: string) => latest.find((r: any) => r.kind === k);
    const [hb] = (await m.query(`SELECT module_health, received_at, cpu_percent, rss_bytes FROM agent_heartbeat WHERE tenant_id = $1 AND device_id = $2`, [t, deviceId])) ?? [];
    const [prot] = (await m.query(Q.IS_PROTECTED_DEVICE_SQL, [t, deviceId, s.protected_tags])) ?? [];
    const [sm] = (await m.query(Q.DEVICE_SAFE_MODE_SQL, [t, deviceId, d.device_group ?? ''])) ?? [];
    const [code] = (await m.query(Q.OFFLINE_STATE_SQL, [t, deviceId])) ?? [];
    return {
      device_id: deviceId, hostname: d.hostname, device_group: d.device_group, platform: d.platform,
      reported: by('guard_state') ? { at: by('guard_state').occurred_at, ...by('guard_state').raw_event } : null,
      server: { protected: !!prot?.protected, safe_mode: !!sm?.on, offline_code_generation: code ? `g${code.generation}` : null,
        offline_code_delivered: code?.delivered_generation ? `g${code.delivered_generation}` : null },
      modules: Array.isArray(hb?.module_health) ? hb.module_health : [],
      heartbeat_at: hb?.received_at ?? null, cpu_percent: hb ? Number(hb.cpu_percent) : null, rss_bytes: hb ? Number(hb.rss_bytes) : null,
      last_events: latest.map((r: any) => ({ type: r.event_type, kind: r.kind, at: r.occurred_at })),
    };
  }

  async breakers(m: EntityManager, t: string) {
    const rows = (await m.query(Q.BREAKER_EVENTS_SQL, [t])) ?? [];
    const seen = new Set<string>();
    const items: any[] = [];
    for (const r of rows) {
      const key = `${r.device_id}|${r.raw_event?.target_module}`;
      if (seen.has(key)) continue;
      seen.add(key);
      items.push({ device_id: r.device_id, hostname: r.hostname, module: r.raw_event?.target_module, state: r.raw_event?.state,
        reason: r.raw_event?.reason ?? null, at: r.occurred_at, detail: r.raw_event });
    }
    return { items, tripped: items.filter((i) => i.state === 'tripped').length };
  }

  async tamper(m: EntityManager, t: string, q: Q) {
    const p = page(q);
    const days = Math.min(Math.max(Number(q.days) || 7, 1), 90);
    const rows = (await m.query(Q.TAMPER_EVENTS_SQL, [t, days, str(q.device_id, 128), p.limit, p.offset])) ?? [];
    return { items: rows.map(({ total, ...r }: any) => r), total: rows[0]?.total ?? 0, limit: p.limit, offset: p.offset, days };
  }

  // ── The agentctl section ─────────────────────────────────────────────

  /** Compose the section for one group (null = tenant default). */
  async composeSection(m: EntityManager, t: string, group: string | null): Promise<Record<string, unknown>> {
    const s = await this.settingsOf(m, t);
    const ks = ((await m.query(Q.KILL_SWITCHES_SQL, [t])) ?? []).filter((k: any) => k.engaged).map((k: any) => k.feature);
    const sm = ((await m.query(Q.SAFE_MODE_SQL, [t])) ?? []).filter((r: any) => r.scope === 'group' && r.engaged).map((r: any) => r.target);
    const toggles = (await m.query(Q.MODULE_TOGGLES_SQL, [t])) ?? [];
    const modules: Record<string, boolean> = {};
    for (const tg of toggles.filter((x: any) => x.device_group === '')) modules[tg.module] = tg.enabled;
    for (const tg of toggles.filter((x: any) => group && x.device_group === group)) modules[tg.module] = tg.enabled;
    const live = (await m.query(Q.PROTECTED_LIVE_SQL, [t])) ?? [];
    const devices = ((await m.query(Q.PROTECTED_DEVICES_SQL, [t, s.protected_tags])) ?? []).map((r: any) => r.device_id);
    return {
      safe_mode: !!group && sm.includes(group),
      kill_switches: ks,
      modules,
      protected: {
        devices,
        processes: live.filter((a: any) => a.kind === 'process').map((a: any) => a.value).slice(0, 256),
        paths: live.filter((a: any) => a.kind === 'path').map((a: any) => a.value).slice(0, 256),
      },
      circuit_breaker: s.circuit_breaker,
      uninstall_protection: { enabled: s.uninstall_protection },
    };
  }

  /**
   * Publish the agentctl section into the tenant default policy and every
   * group that has a policy or guard state of its own. One new policy
   * version per target, in the caller's transaction.
   */
  async publishAgentctl(m: EntityManager, t: string, actor: string): Promise<{ published: Array<{ device_group: string | null; version: string }> }> {
    const groups = new Set<string | null>([null]);
    for (const r of (await m.query(`SELECT DISTINCT device_group FROM agent_policy WHERE tenant_id = $1 AND device_group IS NOT NULL`, [t])) ?? []) groups.add(r.device_group);
    for (const r of (await m.query(Q.SAFE_MODE_SQL, [t])) ?? []) if (r.scope === 'group') groups.add(r.target);
    for (const r of (await m.query(Q.MODULE_TOGGLES_SQL, [t])) ?? []) if (r.device_group) groups.add(r.device_group);
    const out: Array<{ device_group: string | null; version: string }> = [];
    for (const g of groups) {
      const section = await this.composeSection(m, t, g);
      const current = await this.policies.targetFor(m, t, g);
      // A group without a policy of its own starts from the default's sections.
      const base = (current?.sections ?? {}) as Record<string, string>;
      if (base.agentctl && JSON.stringify(JSON.parse(base.agentctl)) === JSON.stringify(section)) continue;
      try {
        const p = await this.policies.publish(m, t, actor, { ...base, agentctl: section }, g);
        out.push({ device_group: g, version: String(p.version) });
      } catch (err) {
        this.logger.warn(`agentctl section for ${g ?? '(default)'} not published: ${(err as Error)?.message ?? err}`);
        throw err;
      }
    }
    if (out.length) {
      await this.decide(m, t, actor, 'agentctl_published', 'recorded', null, null, { published: out });
    }
    return { published: out };
  }

  // ── Commands issued by the guard ──────────────────────────────────────

  private async issue(m: EntityManager, input: { tenantId: string; deviceId: string; type: string; params: Record<string, string>; actor: string }) {
    try {
      return await this.commandService().issue(m, input);
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  // ── Offline codes ────────────────────────────────────────────────────

  /** Where the tenant offline-code key comes from (AGENT_GUARD_SECRET_FILE, else a deterministic Ed25519 signature). */
  offlineKeySource(): { available: boolean; source: string; reason?: string } {
    if ((process.env.AGENT_GUARD_SECRET_FILE ?? '').trim()) return { available: true, source: 'AGENT_GUARD_SECRET_FILE' };
    if (!this.keys) return { available: false, source: 'none', reason: 'no command key service' };
    return { available: true, source: 'command key (Ed25519 only)' };
  }

  private async offlineKey(m: EntityManager, t: string): Promise<Buffer> {
    const file = (process.env.AGENT_GUARD_SECRET_FILE ?? '').trim();
    if (file) {
      const secret = readFileSync(file);
      if (secret.length < 32) throw new ServiceUnavailableException('AGENT_GUARD_SECRET_FILE must hold at least 32 bytes.');
      return createHash('sha256').update(Buffer.concat([Buffer.from(`siq-offline-key-v1|${t}|`), secret])).digest();
    }
    if (!this.keys) throw new ServiceUnavailableException('Offline codes are not available: no command key.');
    let signer;
    try {
      signer = await this.keys.signerFor(t);
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    if (signer.algorithm !== 'ed25519') {
      throw new ServiceUnavailableException('Offline codes are not available: the command key is not Ed25519 (signatures are not deterministic); set AGENT_GUARD_SECRET_FILE.');
    }
    return createHash('sha256').update(await signer.sign(offlineKeyBytes(t))).digest();
  }

  /** Every 5 minutes: confirm delivered verifiers, rotate used codes, send verifiers to devices without one. */
  @Cron('30 */5 * * * *')
  async offlineCodeSweep(): Promise<void> {
    if (!this.offlineKeySource().available) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, tenant.id);
          await this.offlineCodesFor(m, tenant.id);
        });
      } catch (err) {
        this.logger.warn(`offline-code sweep for ${tenant.id}: ${(err as Error)?.message ?? err}`);
      }
    }
  }

  async offlineCodesFor(m: EntityManager, t: string, limit = 25): Promise<number> {
    await m.query(Q.OFFLINE_DELIVERED_SQL, [t]);
    await m.query(Q.OFFLINE_ROTATE_SQL, [t]);
    const pending = (await m.query(Q.OFFLINE_PENDING_SQL, [t, limit])) ?? [];
    if (!pending.length) return 0;
    let key: Buffer;
    try {
      key = await this.offlineKey(m, t);
    } catch {
      return 0;
    }
    let n = 0;
    for (const p of pending) {
      const gen = Number(p.generation);
      const code = offlineCode(key, p.device_id, gen);
      try {
        const cmd = await this.commandService().issue(m, { tenantId: t, deviceId: p.device_id, type: 'SET_UNINSTALL_CODE',
          params: { codeVerifier: offlineCodeVerifier(code, p.device_id, `g${gen}`), generation: `g${gen}` }, actor: SYSTEM_ACTOR });
        await m.query(Q.UPSERT_OFFLINE_ISSUED_SQL, [t, p.device_id, gen, cmd.id]);
        n++;
      } catch (err) {
        this.logger.warn(`SET_UNINSTALL_CODE for ${p.device_id} not issued: ${(err as Error)?.message ?? err}`);
      }
    }
    return n;
  }
}
