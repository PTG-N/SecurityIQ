import {
  BadRequestException, ConflictException, ForbiddenException, HttpException, HttpStatus, Injectable, Logger, NotFoundException, Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { AgentCommandService, CommandRefusedError } from '../agent-command.service';
import { AgentPolicyService } from '../agent-policy.service';
import { AgentDeviceContext, returningRows, withTenant } from '../agent-tenancy';
import { CommandKeyUnavailableError } from '../keys/command-key.service';
import { GuardRefusedError } from '../wire/guard-hooks';
import { parsePolicyGroup, PolicyGroupError } from '../wire/policy-target';
import {
  APPROVE_REQUEST_SQL, COUNT_VIEW_SQL, ESCROW_EVENTS_SQL, EXPIRE_REQUESTS_SQL, FLEET_SQL, GET_REQUEST_SQL, GET_SETTINGS_SQL, HISTORY_SQL,
  INSERT_KEY_SQL, INSERT_REQUEST_SQL, KEY_FOR_REVEAL_SQL, LIST_REQUESTS_SQL, LIVE_KEY_SQL, MARK_REVEALED_SQL, OPEN_ESCROW_COMMAND_SQL, RATE_SQL,
  RECENT_ESCROW_COMMAND_SQL, REJECT_REQUEST_SQL, SET_ROTATE_SQL, SUPERSEDE_SQL, UPSERT_SETTINGS_SQL,
} from './bitlocker-sql';
import {
  BitLockerInputError, DEVICE_RE, REQUESTS_PER_DEVICE_PER_DAY, REQUESTS_PER_USER_PER_DAY, REVEAL_WINDOW_MINUTES, VolumeStatus,
  bitlockerSection, compliance, complianceCsv, needsEscrow, parseEscrowBody, parseRequestInput, volumeFrom,
} from './bitlocker-wire';
import { EscrowKeyProvider, EscrowKeysUnavailableError, EscrowOpenError, openSealed, seal, transportPublicSpki, unseal } from './escrow-crypto';
import { escrowKeyProviderFromEnv } from './escrow-keys';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof BitLockerInputError || err instanceof PolicyGroupError) throw new BadRequestException(err.message);
    throw err;
  }
}

/**
 * BitLocker escrow (decision 17, SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2):
 * the agent's escrow call, envelope encryption at rest, fleet status and the
 * MGT-02.1 control, recovery requests with a second person's approval and a
 * single audited reveal, rotation after a view, and automatic escrow.
 * No method logs, audits or returns a recovery password except reveal().
 */
@Injectable()
export class BitLockerService {
  private readonly logger = new Logger('bitlocker');
  private keys: EscrowKeyProvider | null;
  private keysError: string;
  private sweeping = false;

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly commands: AgentCommandService,
    @Optional() @InjectDataSource() private readonly ds?: DataSource,
  ) {
    const p = escrowKeyProviderFromEnv();
    this.keys = 'error' in p ? null : p;
    this.keysError = 'error' in p ? p.error : '';
  }

  /** Replace the escrow key provider (tests). */
  useKeys(p: EscrowKeyProvider | null, error = 'no provider'): void {
    this.keys = p;
    this.keysError = p ? '' : error;
  }

  private provider(): EscrowKeyProvider {
    if (!this.keys) throw new ServiceUnavailableException(this.keysError);
    return this.keys;
  }

  keysStatus() {
    return { configured: !!this.keys, provider: this.keys?.name ?? null, detail: this.keysError || null };
  }

  // ── Agent: escrow ───────────────────────────────────────────────────────

  async agentEscrow(device: AgentDeviceContext, body: unknown) {
    if (!this.ds) throw new ServiceUnavailableException('no database');
    const keys = this.provider();
    const { binding, sealed } = badRequest(() => parseEscrowBody(body, device.deviceId));
    return withTenant(this.ds, device.tenantId, async (m) => {
      const [cmd] = (await m.query(OPEN_ESCROW_COMMAND_SQL, [device.tenantId, device.deviceId, binding.commandId])) ?? [];
      if (!cmd) throw new ForbiddenException('no open BitLocker command with this id for this device');
      const t = await keys.transport(device.tenantId);
      if (t.keyId !== binding.keyId) throw new ForbiddenException('unknown escrow key id (policy out of date)');
      let opened: { password: Buffer; fingerprint: Buffer };
      try {
        opened = openSealed(t.key, binding, sealed);
      } catch (err) {
        if (err instanceof EscrowOpenError) throw new ForbiddenException(`escrow message refused: ${err.message}`);
        throw err;
      }
      try {
        const env = await seal(keys, device.tenantId, device.deviceId, binding.protectorId, opened.password);
        await m.query(SUPERSEDE_SQL, [device.tenantId, device.deviceId, binding.protectorId]);
        const [row] = returningRows(await m.query(INSERT_KEY_SQL, [device.tenantId, device.deviceId, binding.volume, binding.protectorId,
          env.ciphertext, env.iv, env.tag, env.wrappedKey, env.kekRef, env.provider, binding.keyId, binding.commandId]));
        await this.audit.append(m, {
          tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'bitlocker.key_escrowed', targetType: 'bitlocker_recovery_key',
          targetId: row.id, payload: { deviceId: device.deviceId, volume: binding.volume, protectorId: binding.protectorId, commandId: binding.commandId,
            commandType: cmd.type, provider: env.provider },
        });
        return { stored: true, escrow_id: row.id, fingerprint: opened.fingerprint.toString('base64') };
      } finally {
        opened.password.fill(0);
      }
    });
  }

  // ── Fleet, device, compliance ───────────────────────────────────────────

  private shape(r: any, now: Date) {
    const volumes = (Array.isArray(r.volumes) ? r.volumes : []).map(volumeFrom).filter((v: VolumeStatus | null): v is VolumeStatus => !!v);
    const escrowed: any[] = Array.isArray(r.escrowed) ? r.escrowed : [];
    const set = new Set<string>(escrowed.map((e) => e.protector_id));
    const c = compliance(r.platform, volumes, set, now);
    const os = volumes.find((v) => v.volume_type === 'os') ?? volumes.find((v) => v.volume === 'C:') ?? null;
    return {
      device_id: r.device_id, hostname: r.hostname, platform: r.platform, device_group: r.device_group ?? null,
      last_heartbeat_at: r.last_heartbeat_at, module_health: r.module_health ?? null, volumes,
      escrowed: escrowed.map((e) => ({ id: e.id, volume: e.volume, protector_id: e.protector_id, escrowed_at: e.escrowed_at,
        view_count: e.view_count, last_viewed_at: e.last_viewed_at })),
      os_volume: os?.volume ?? null, encryption_method: os?.encryption_method ?? null, protection: os?.protection ?? null,
      tpm: os?.tpm ?? null, reported_at: os?.reported_at ?? null, compliance: c,
      pending_escrow: needsEscrow(volumes, set),
    };
  }

  async fleet(m: EntityManager, tenantId: string, device = '') {
    if (device && !DEVICE_RE.test(device)) throw new BadRequestException('bad device id');
    const now = new Date();
    const rows: any[] = (await m.query(FLEET_SQL, [tenantId, device])) ?? [];
    const items = rows.map((r) => this.shape(r, now));
    const count = (s: string) => items.filter((i) => i.compliance.state === s).length;
    return {
      summary: {
        devices: items.length, compliant: count('pass'), non_compliant: count('fail'), unknown: count('unknown'), not_applicable: count('not_applicable'),
        encrypted: items.filter((i) => i.compliance.disk_encrypted).length, escrowed: items.filter((i) => i.compliance.key_escrowed).length,
        pending_escrow: items.filter((i) => i.pending_escrow.length > 0).length,
      },
      keys: this.keysStatus(),
      items,
    };
  }

  async device(m: EntityManager, tenantId: string, deviceId: string) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('bad device id');
    const f = await this.fleet(m, tenantId, deviceId);
    const item = f.items[0];
    if (!item) throw new NotFoundException(`device ${deviceId} has no active agent`);
    const history = (await m.query(HISTORY_SQL, [tenantId, deviceId])) ?? [];
    const events = ((await m.query(ESCROW_EVENTS_SQL, [tenantId, deviceId])) ?? []).map((e: any) => ({
      event_key: e.event_key, occurred_at: e.occurred_at, outcome: e.raw_event?.outcome ?? null, volume: e.raw_event?.volume ?? null,
      protector_id: e.raw_event?.protector_id ?? null, reason: e.raw_event?.reason ?? null,
    }));
    return { ...item, history, escrow_events: events };
  }

  async complianceReport(m: EntityManager, tenantId: string) {
    const f = await this.fleet(m, tenantId);
    return {
      control: { id: 'MGT-02.1', name: 'Disk encrypted and recovery key escrowed', requirement: 'SME MGT-02.1, RPT-01, ZTA-02 posture: disk encrypted' },
      generated_at: new Date().toISOString(), summary: f.summary,
      items: f.items.map((i) => ({ device_id: i.device_id, hostname: i.hostname, control: 'MGT-02.1', state: i.compliance.state,
        reason: i.compliance.reason, disk_encrypted: i.compliance.disk_encrypted, key_escrowed: i.compliance.key_escrowed, reported_at: i.reported_at })),
    };
  }

  async complianceCsv(m: EntityManager, tenantId: string): Promise<string> {
    return complianceCsv((await this.complianceReport(m, tenantId)).items);
  }

  /** ZTA-02 posture input: device id -> disk encrypted and key escrowed. */
  async postureInputs(m: EntityManager, tenantId: string) {
    const f = await this.fleet(m, tenantId);
    return { items: f.items.map((i) => ({ device_id: i.device_id, disk_encrypted: i.compliance.disk_encrypted,
      recovery_key_escrowed: i.compliance.key_escrowed, state: i.compliance.state, reported_at: i.reported_at })) };
  }

  // ── Policy and settings ─────────────────────────────────────────────────

  async getPolicy(m: EntityManager, tenantId: string, groupInput: unknown) {
    const group = badRequest(() => parsePolicyGroup(groupInput ?? null));
    const current = await this.policies.targetFor(m, tenantId, group);
    let section: any = null;
    try { section = current?.sections?.bitlocker ? JSON.parse(current.sections.bitlocker) : null; } catch { section = null; }
    if (section) delete section.escrow_public_key;
    return { device_group: group, policy_version: current ? String(current.version) : null, section, keys: this.keysStatus() };
  }

  async publishPolicy(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = badRequest(() => parsePolicyGroup(b.device_group ?? null));
    const keys = this.provider();
    const t = await keys.transport(p.tenantId);
    const section = badRequest(() => bitlockerSection(b.policy, t.keyId, transportPublicSpki(t.key).toString('base64')));
    const current = await this.policies.targetFor(m, p.tenantId, group);
    const sections: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
    sections.bitlocker = JSON.stringify(section);
    const pol = await this.policies.publish(m, p.tenantId, p.userId, sections, group);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.policy_published', targetType: 'agent_policy', targetId: String(pol.version),
      payload: { deviceGroup: group, enabled: section.enabled, allowAddProtector: section.allow_add_protector === true, keyId: section.escrow_key_id ?? null },
    });
    return { device_group: group, version: String(pol.version), sections: Object.keys(sections), escrow_key_id: section.escrow_key_id ?? null };
  }

  async settings(m: EntityManager, tenantId: string) {
    const [r] = (await m.query(GET_SETTINGS_SQL, [tenantId])) ?? [];
    return r ?? { auto_escrow: true, rotate_after_view: true, updated_by: null, updated_at: null };
  }

  async saveSettings(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    for (const k of Object.keys(b)) if (!['auto_escrow', 'rotate_after_view'].includes(k)) throw new BadRequestException(`unknown setting ${k}`);
    const cur = await this.settings(m, p.tenantId);
    const auto = typeof b.auto_escrow === 'boolean' ? b.auto_escrow : cur.auto_escrow;
    const rot = typeof b.rotate_after_view === 'boolean' ? b.rotate_after_view : cur.rotate_after_view;
    const [r] = returningRows(await m.query(UPSERT_SETTINGS_SQL, [p.tenantId, auto, rot, p.userId]));
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.settings_changed', targetType: 'bitlocker_settings',
      targetId: p.tenantId, payload: { autoEscrow: auto, rotateAfterView: rot } });
    return r;
  }

  // ── Commands ────────────────────────────────────────────────────────────

  private async issue(m: EntityManager, tenantId: string, deviceId: string, type: 'ESCROW_BITLOCKER_KEY' | 'ROTATE_BITLOCKER_KEY',
    params: Record<string, string>, actor: string) {
    try {
      return await this.commands.issue(m, { tenantId, deviceId, type, params, actor });
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      if (err instanceof CommandRefusedError || err instanceof GuardRefusedError) throw new ConflictException(err.message);
      throw err;
    }
  }

  async escrowNow(m: EntityManager, p: Principal, deviceId: string, body: unknown) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('bad device id');
    this.provider();
    const b = isObj(body) ? body : {};
    const params: Record<string, string> = {};
    if (b.volume !== undefined && b.volume !== '') {
      if (typeof b.volume !== 'string' || !/^[A-Za-z]:?$/.test(b.volume)) throw new BadRequestException('volume must be a drive letter');
      params.volume = b.volume[0].toLowerCase();
    }
    if (b.add_protector === true) params.addProtector = 'yes';
    const c = await this.issue(m, p.tenantId, deviceId, 'ESCROW_BITLOCKER_KEY', params, p.userId);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.escrow_requested', targetType: 'device',
      targetId: deviceId, payload: { commandId: c.id, ...params } });
    return { command_id: c.id, type: c.type, status: c.status };
  }

  /** One automatic-escrow pass for a tenant: devices reporting a recovery password the server does not hold. */
  async runAutoEscrow(m: EntityManager, tenantId: string, actor: string) {
    const s = await this.settings(m, tenantId);
    if (!s.auto_escrow || !this.keys) return { issued: [], skipped: !this.keys ? 'escrow keys not configured' : 'auto_escrow off' };
    const f = await this.fleet(m, tenantId);
    const issued: Array<{ device_id: string; command_id: string; volumes: string[] }> = [];
    for (const d of f.items) {
      if (!d.pending_escrow.length || d.platform !== 'windows' && d.platform !== 'linux') continue;
      if (((await m.query(RECENT_ESCROW_COMMAND_SQL, [tenantId, d.device_id])) ?? []).length) continue;
      try {
        const c = await this.commands.issue(m, { tenantId, deviceId: d.device_id, type: 'ESCROW_BITLOCKER_KEY', params: {}, actor });
        issued.push({ device_id: d.device_id, command_id: c.id, volumes: d.pending_escrow });
      } catch (err) {
        this.logger.warn(`auto-escrow ${d.device_id}: ${(err as Error).message}`);
      }
    }
    if (issued.length) {
      await this.audit.append(m, { tenantId, actor, action: 'bitlocker.auto_escrow', targetType: 'tenant', targetId: tenantId, payload: { issued } });
    }
    return { issued };
  }

  /** Every ten minutes: automatic escrow for every tenant. */
  @Cron('20 */10 * * * *')
  async autoEscrowAllTenants(): Promise<void> {
    if (!this.ds || !this.keys || this.sweeping) return;
    this.sweeping = true;
    try {
      const tenants: Array<{ id: string }> = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        try {
          await withTenant(this.ds, t.id, (m) => this.runAutoEscrow(m, t.id, 'system:bitlocker-auto-escrow'));
        } catch (err) {
          this.logger.error(`auto-escrow for tenant ${t.id}: ${(err as Error).message}`);
        }
      }
    } finally {
      this.sweeping = false;
    }
  }

  // ── Recovery requests (two people, one reveal) ──────────────────────────

  async listRequests(m: EntityManager, tenantId: string, limit = 100) {
    await m.query(EXPIRE_REQUESTS_SQL, [tenantId]);
    return (await m.query(LIST_REQUESTS_SQL, [tenantId, Math.min(Math.max(Number(limit) || 100, 1), 500)])) ?? [];
  }

  async request(m: EntityManager, p: Principal, body: unknown) {
    const input = badRequest(() => parseRequestInput(body));
    this.provider();
    const [rate] = (await m.query(RATE_SQL, [p.tenantId, p.userId, input.device_id])) ?? [{ by_user: 0, by_device: 0 }];
    if (Number(rate.by_user) >= REQUESTS_PER_USER_PER_DAY) {
      throw new HttpException(`at most ${REQUESTS_PER_USER_PER_DAY} recovery requests per person in 24 hours`, HttpStatus.TOO_MANY_REQUESTS);
    }
    if (Number(rate.by_device) >= REQUESTS_PER_DEVICE_PER_DAY) {
      throw new HttpException(`at most ${REQUESTS_PER_DEVICE_PER_DAY} recovery requests per device in 24 hours`, HttpStatus.TOO_MANY_REQUESTS);
    }
    const [key] = (await m.query(LIVE_KEY_SQL, [p.tenantId, input.device_id, input.protector_id, input.volume])) ?? [];
    if (!key) throw new NotFoundException(`no escrowed recovery key for ${input.device_id} ${input.volume}`);
    const [row] = returningRows(await m.query(INSERT_REQUEST_SQL, [p.tenantId, input.device_id, key.volume, key.protector_id, key.id,
      input.reason, input.ticket, p.userId]));
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.recovery_requested', targetType: 'bitlocker_recovery_request',
      targetId: row.id, payload: { deviceId: input.device_id, volume: key.volume, protectorId: key.protector_id, reason: input.reason, ticket: input.ticket } });
    return this.getRequest(m, p.tenantId, row.id);
  }

  private async getRequest(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('bad request id');
    const [r] = (await m.query(GET_REQUEST_SQL, [tenantId, id])) ?? [];
    if (!r) throw new NotFoundException(`recovery request ${id} not found`);
    return r;
  }

  async approve(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.getRequest(m, p.tenantId, id);
    if (r.requested_by === p.userId) throw new ForbiddenException('the requester cannot approve their own recovery request (two people)');
    if (r.status !== 'pending_approval') throw new ConflictException(`recovery request ${id} is ${r.status}`);
    const note = isObj(body) && typeof body.note === 'string' ? body.note.slice(0, 2000) : '';
    const rows = returningRows(await m.query(APPROVE_REQUEST_SQL, [p.tenantId, id, p.userId, note]));
    if (!rows.length) throw new ConflictException(`recovery request ${id} cannot be approved`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.recovery_approved', targetType: 'bitlocker_recovery_request',
      targetId: id, payload: { deviceId: r.device_id, requestedBy: r.requested_by, note } });
    return this.getRequest(m, p.tenantId, id);
  }

  async reject(m: EntityManager, p: Principal, id: string, body: unknown) {
    await this.getRequest(m, p.tenantId, id);
    const note = isObj(body) && typeof body.note === 'string' ? body.note.slice(0, 2000) : '';
    const rows = returningRows(await m.query(REJECT_REQUEST_SQL, [p.tenantId, id, note]));
    if (!rows.length) throw new ConflictException(`recovery request ${id} is not waiting for approval`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.recovery_rejected', targetType: 'bitlocker_recovery_request',
      targetId: id, payload: { note } });
    return this.getRequest(m, p.tenantId, id);
  }

  /**
   * The single reveal: the requester, once, within 30 minutes of a second
   * person's approval. Audited; the key is rotated afterwards when the
   * tenant setting says so.
   */
  async reveal(m: EntityManager, p: Principal, id: string, ip: string) {
    const keys = this.provider();
    const r = await this.getRequest(m, p.tenantId, id);
    if (r.requested_by !== p.userId) throw new ForbiddenException('only the requester can view the key they asked for');
    if (r.status !== 'approved') throw new ConflictException(`recovery request ${id} is ${r.status}; a key is shown once, after approval`);
    const [marked] = returningRows(await m.query(MARK_REVEALED_SQL, [p.tenantId, id, p.userId, String(ip ?? '').slice(0, 64)]));
    if (!marked) throw new ConflictException(`recovery request ${id} expired (${REVEAL_WINDOW_MINUTES} minutes after approval) or was already viewed`);
    const [k] = (await m.query(KEY_FOR_REVEAL_SQL, [p.tenantId, marked.key_id])) ?? [];
    if (!k) throw new NotFoundException('escrowed key not found');
    let password: Buffer;
    try {
      password = await unseal(keys, p.tenantId, k.device_id, k.protector_id, {
        ciphertext: k.ciphertext, iv: k.iv, tag: k.tag, wrappedKey: k.wrapped_key, kekRef: k.kek_ref, provider: k.provider });
    } catch (err) {
      if (err instanceof EscrowKeysUnavailableError) throw new ServiceUnavailableException(err.message);
      throw new ServiceUnavailableException('the escrowed key could not be decrypted');
    }
    await m.query(COUNT_VIEW_SQL, [p.tenantId, k.id]);
    let rotation: Record<string, unknown> = { requested: false };
    const s = await this.settings(m, p.tenantId);
    if (s.rotate_after_view) {
      try {
        const c = await this.commands.issue(m, { tenantId: p.tenantId, deviceId: k.device_id, type: 'ROTATE_BITLOCKER_KEY',
          params: { volume: marked.volume[0].toLowerCase(), protectorId: k.protector_id.slice(1, -1).toLowerCase() }, actor: `bitlocker-rotate-after-view:${p.userId}` });
        await m.query(SET_ROTATE_SQL, [p.tenantId, id, c.id]);
        rotation = { requested: true, command_id: c.id };
      } catch (err) {
        rotation = { requested: false, error: (err as Error).message };
      }
    }
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'bitlocker.recovery_key_viewed', targetType: 'bitlocker_recovery_key',
      targetId: k.id, payload: { requestId: id, deviceId: k.device_id, protectorId: k.protector_id, approvedBy: r.approved_by, ip: String(ip ?? '').slice(0, 64),
        rotation } });
    const out = { request_id: id, device_id: k.device_id, volume: marked.volume, protector_id: k.protector_id,
      recovery_password: password.toString('utf8'), mask_after_seconds: 60, rotation };
    password.fill(0);
    return out;
  }
}
