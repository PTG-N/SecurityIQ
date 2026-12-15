import {
  BadRequestException, Injectable, Logger, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { AgentCommand, AgentPolicy, Tenant } from '../../../entities';
import { AgentCommandService, CommandRefusedError } from '../agent-command.service';
import { AgentPolicyService } from '../agent-policy.service';
import { bindTenant, returningRows } from '../agent-tenancy';
import { CommandKeyUnavailableError } from '../keys/command-key.service';
import {
  DELETE_POLICY_SQL, DEVICES_SEEN_SQL, EXCEPTIONS_SQL, LAST_APPLY_SHA_SQL, LAST_DC_COMMAND_SQL, LIST_POLICIES_SQL, POLICY_GROUPS_SQL,
  RECENT_BLOCKS_SQL, RECONCILE_DEVICES_SQL, UPSERT_POLICY_SQL,
} from './device-control-sql';
import {
  DeviceControlInputError, DeviceControlPolicy, composeDeviceControl, parsePolicyInput, parseScope, reconcileStep,
  sectionSha256, sectionText, validateDeviceControlPolicy,
} from './device-control-wire';

const DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const USB_DEVICE_RE = /^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$/;
/** Devices that polled within this many minutes are reconciled. */
const RECENT_MINUTES = 10;

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof DeviceControlInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const clampLimit = (n: number, def = 100) => Math.min(Math.max(Number.isFinite(n) ? Math.floor(n) : def, 1), 500);

/**
 * Device control on the control plane (decision 14 F1): the base policy and
 * per-group overrides (config:write, audited), publishing the composed
 * section into each group's signed agent policy, reconciling every device
 * with an APPLY_ / REMOVE_DEVICE_CONTROL command whenever its target section
 * changes (rule 7: policy reaches enforcement only by a verified command),
 * devices seen, blocks, exceptions and break glass.
 */
@Injectable()
export class DeviceControlService {
  private readonly logger = new Logger('device-control');

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly commands: AgentCommandService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── Policy ──────────────────────────────────────────────────────────────

  private async stored(m: EntityManager, tenantId: string): Promise<{ base: DeviceControlPolicy | null; overrides: Map<string, DeviceControlPolicy>; rows: any[] }> {
    const rows: any[] = (await m.query(LIST_POLICIES_SQL, [tenantId])) ?? [];
    let base: DeviceControlPolicy | null = null;
    const overrides = new Map<string, DeviceControlPolicy>();
    for (const r of rows) {
      const p = typeof r.policy === 'string' ? JSON.parse(r.policy) : r.policy;
      if (r.scope === '') base = p;
      else overrides.set(r.scope, p);
    }
    return { base, overrides, rows };
  }

  /** Base, overrides, and the composed section (with its SHA-256) per scope. */
  async getPolicy(m: EntityManager, tenantId: string) {
    const { base, overrides, rows } = await this.stored(m, tenantId);
    const effective: Array<{ device_group: string | null; section: DeviceControlPolicy; sha256: string }> = [];
    if (base || overrides.size) {
      const s = composeDeviceControl(base, null);
      effective.push({ device_group: null, section: s, sha256: sectionSha256(sectionText(s)) });
      for (const [g, o] of overrides) {
        const c = composeDeviceControl(base, o);
        effective.push({ device_group: g, section: c, sha256: sectionSha256(sectionText(c)) });
      }
    }
    return {
      base, overrides: [...overrides].map(([device_group, policy]) => ({ device_group, policy })),
      updated: rows.map((r) => ({ device_group: r.scope || null, updated_by: r.updated_by, updated_at: r.updated_at })),
      effective,
    };
  }

  /** Save the base (no device_group) or a group override; every composed result must be valid. */
  async savePolicy(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const scope = badRequest(() => parseScope(b.device_group));
    const policy = badRequest(() => parsePolicyInput(b.policy));
    const { base, overrides } = await this.stored(m, tenantId);
    const nextBase = scope === '' ? policy : base;
    const next = new Map(overrides);
    if (scope !== '') next.set(scope, policy);
    for (const [g, o] of [['', null] as [string, DeviceControlPolicy | null], ...next]) {
      const errs = validateDeviceControlPolicy(composeDeviceControl(nextBase, o));
      if (errs.length) throw new BadRequestException(`The composed policy for ${g || 'the default'} is invalid: ${errs.slice(0, 5).join('; ')}.`);
    }
    const [row] = returningRows(await m.query(UPSERT_POLICY_SQL, [tenantId, scope, JSON.stringify(policy), actor]));
    await this.audit.append(m, {
      tenantId, actor, action: 'device_control.policy_saved', targetType: 'device_control_policy', targetId: scope || 'default',
      payload: { device_group: scope || null, policy },
    });
    return { device_group: scope || null, policy, updated_at: row?.updated_at ?? null };
  }

  async deleteOverride(m: EntityManager, tenantId: string, actor: string, group: string) {
    const scope = badRequest(() => parseScope(group));
    if (!scope) throw new BadRequestException('Only a group override can be deleted; edit the base policy instead.');
    const gone = returningRows(await m.query(DELETE_POLICY_SQL, [tenantId, scope]));
    if (!gone.length) throw new NotFoundException(`No override for group ${scope}.`);
    await this.audit.append(m, { tenantId, actor, action: 'device_control.override_deleted', targetType: 'device_control_policy', targetId: scope });
    return { deleted: scope };
  }

  /**
   * Publish the composed section into the signed agent policy of the
   * default (device_group null), one group, or (all: true) the default and
   * every group with an override or its own policy; other sections are kept.
   * Then reconcile: every device whose target section changed gets an
   * APPLY_DEVICE_CONTROL naming the section's SHA-256.
   */
  async publish(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const { base, overrides } = await this.stored(m, tenantId);
    if (!base && !overrides.size) throw new BadRequestException('Save a device control policy first.');
    let scopes: Array<string | null>;
    if (b.all === true) {
      const groups = new Set<string>(overrides.keys());
      for (const r of (await m.query(POLICY_GROUPS_SQL, [tenantId])) ?? []) groups.add(r.device_group);
      scopes = [null, ...[...groups].sort()];
    } else {
      const s = badRequest(() => parseScope(b.device_group));
      scopes = [s || null];
    }
    const published: Array<{ device_group: string | null; version: string; sha256: string }> = [];
    for (const group of scopes) {
      const section = composeDeviceControl(base, group ? overrides.get(group) ?? null : null);
      const text = sectionText(section);
      const current = await this.policies.targetFor(m, tenantId, group);
      const sections: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
      sections.devicecontrol = text; // a string: signed byte for byte as written
      const policy: AgentPolicy = await this.policies.publish(m, tenantId, actor, sections, group);
      published.push({ device_group: group, version: String(policy.version), sha256: sectionSha256(text) });
    }
    await this.audit.append(m, {
      tenantId, actor, action: 'device_control.published', targetType: 'device_control_policy', targetId: b.all === true ? 'all' : (scopes[0] ?? 'default'),
      payload: { published },
    });
    const commands = await this.reconcile(m, tenantId, actor);
    return { published, commands };
  }

  /**
   * Bring every recently seen device (or one) in line with its target
   * section: APPLY_DEVICE_CONTROL when the section's hash is not the one in
   * force, REMOVE_DEVICE_CONTROL when the section is gone.
   */
  async reconcile(m: EntityManager, tenantId: string, actor: string, deviceId = '', force = false) {
    const devices: Array<{ device_id: string; device_group: string | null }> =
      (await m.query(RECONCILE_DEVICES_SQL, [tenantId, RECENT_MINUTES, deviceId])) ?? [];
    const targets = new Map<string, string | null>();
    const out: Array<{ device_id: string; type: string; command_id?: string; refused?: string }> = [];
    for (const d of devices) {
      const key = d.device_group ?? '';
      if (!targets.has(key)) {
        const p = await this.policies.targetFor(m, tenantId, d.device_group);
        const text = p?.sections?.devicecontrol;
        targets.set(key, typeof text === 'string' && text.trim() && text.trim() !== 'null' ? sectionSha256(text) : null);
      }
      const [last] = (await m.query(LAST_DC_COMMAND_SQL, [tenantId, d.device_id])) ?? [];
      let lastApplySha: string | null = null;
      if (last?.type === 'REMOVE_DEVICE_CONTROL') {
        const [a] = (await m.query(LAST_APPLY_SHA_SQL, [tenantId, d.device_id])) ?? [];
        lastApplySha = a?.sha ?? null;
      }
      const step = reconcileStep(targets.get(key) ?? null, last ?? null, Date.now(), { lastApplySha, force });
      if (step.issue === null) continue;
      const params: Record<string, string> = 'sha' in step ? { policySha256: step.sha } : {};
      try {
        const c: AgentCommand = await this.commands.issue(m, {
          tenantId, deviceId: d.device_id, type: step.issue, actor,
          params,
        });
        out.push({ device_id: d.device_id, type: step.issue, command_id: c.id });
      } catch (err) {
        if (err instanceof CommandRefusedError || err instanceof CommandKeyUnavailableError) {
          out.push({ device_id: d.device_id, type: step.issue, refused: err.message });
          continue;
        }
        throw err;
      }
    }
    return out;
  }

  /** Every 2 minutes: reconcile every tenant (devices that came back online, failed attempts after 30 minutes). */
  @Cron('30 */2 * * * *')
  async reconcileAllTenants(): Promise<void> {
    if (!this.dataSource) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, tenant.id);
          const issued = await this.reconcile(m, tenant.id, 'device-control-reconcile');
          if (issued.length) this.logger.log(`tenant ${tenant.id}: ${issued.length} device control command(s)`);
        });
      } catch (err) {
        this.logger.error(`device control reconcile for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }

  // ── Devices, blocks, exceptions ─────────────────────────────────────────

  async devicesSeen(m: EntityManager, tenantId: string, limit: number, device = '') {
    return ((await m.query(DEVICES_SEEN_SQL, [tenantId, clampLimit(limit, 200), device])) ?? []).map((r: any) => ({
      ...r, blocks: Number(r.blocks ?? 0),
      id: r.vendor_id && r.product_id ? `${r.vendor_id}:${r.product_id}${r.serial && USB_DEVICE_RE.test(`${r.vendor_id}:${r.product_id}:${r.serial}`) ? `:${r.serial}` : ''}` : null,
    }));
  }

  async blocks(m: EntityManager, tenantId: string, limit: number, device = '') {
    return (await m.query(RECENT_BLOCKS_SQL, [tenantId, clampLimit(limit), device])) ?? [];
  }

  async exceptions(m: EntityManager, tenantId: string, limit: number) {
    const now = Math.floor(Date.now() / 1000);
    return ((await m.query(EXCEPTIONS_SQL, [tenantId, clampLimit(limit)])) ?? []).map((r: any) => {
      const params = isObj(r.parameters) ? r.parameters : {};
      const exp = Number(params.expiresAt);
      let state: string;
      if (!r.command_id) state = ['proposed', 'awaiting_approval'].includes(r.status) ? 'awaiting_approval'
        : r.status === 'approved' ? 'approved_not_executed' : `not_issued (${r.status})`;
      else if (['queued', 'delivered', 'accepted'].includes(r.command_status)) state = 'issued';
      else if (r.command_status !== 'succeeded') state = `failed (${r.command_status})`;
      else if (r.revoke_status === 'succeeded') state = 'revoked';
      else state = Number.isFinite(exp) && exp > now ? 'active' : 'expired';
      return {
        action_key: r.action_key, device_id: r.device_id, device: params.device ?? null,
        expires_at: Number.isFinite(exp) ? new Date(exp * 1000).toISOString() : null,
        requested_by: r.requested_by, approved_by: r.approved_by ?? [], requested_at: r.requested_at,
        action_status: r.status, command_id: r.command_id ?? null, command_status: r.command_status ?? null, state,
      };
    });
  }

  // ── Break glass and revoke ──────────────────────────────────────────────

  private async issueOne(m: EntityManager, tenantId: string, actor: string, deviceId: string, type: string, params: Record<string, string>) {
    if (!DEVICE_ID_RE.test(deviceId)) throw new BadRequestException('bad device id');
    try {
      return await this.commands.issue(m, { tenantId, deviceId, type, params, actor });
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  /** REMOVE_DEVICE_CONTROL on one device: no approval (it only removes restrictions), a reason, audited. */
  async breakGlass(m: EntityManager, tenantId: string, actor: string, deviceId: string, body: unknown) {
    const reason = String(isObj(body) ? body.reason ?? '' : '').trim().slice(0, 500);
    if (!reason) throw new BadRequestException('A reason is required for break glass.');
    const c = await this.issueOne(m, tenantId, actor, deviceId, 'REMOVE_DEVICE_CONTROL', {});
    await this.audit.append(m, { tenantId, actor, action: 'device_control.break_glass', targetType: 'endpoint', targetId: deviceId,
      payload: { reason, command_id: c.id } });
    return { id: c.id, type: c.type, status: c.status, expires_at: c.expiresAt };
  }

  /** REVOKE_DEVICE_EXCEPTION: ends an exception early (no approval: it only tightens). */
  async revokeException(m: EntityManager, tenantId: string, actor: string, deviceId: string, body: unknown) {
    const device = String(isObj(body) ? body.device ?? '' : '');
    if (!USB_DEVICE_RE.test(device)) throw new BadRequestException('device must be vvvv:pppp or vvvv:pppp:serial');
    const reason = String(isObj(body) ? body.reason ?? '' : '').trim().slice(0, 500);
    const c = await this.issueOne(m, tenantId, actor, deviceId, 'REVOKE_DEVICE_EXCEPTION', { device });
    await this.audit.append(m, { tenantId, actor, action: 'device_control.exception_revoked', targetType: 'endpoint', targetId: deviceId,
      payload: { device, reason, command_id: c.id } });
    return { id: c.id, type: c.type, status: c.status };
  }

  /** Re-check one device now (console "re-apply"). */
  async reapply(m: EntityManager, tenantId: string, actor: string, deviceId: string) {
    if (!DEVICE_ID_RE.test(deviceId)) throw new BadRequestException('bad device id');
    return { commands: await this.reconcile(m, tenantId, actor, deviceId, true) };
  }
}
