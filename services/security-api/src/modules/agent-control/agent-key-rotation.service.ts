import {
  BadRequestException, ConflictException, Inject, Injectable, Logger, NotImplementedException, Optional, ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Tenant } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { bindTenant, returningRows } from './agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import { AgentKeyResignService } from './agent-key-resign.service';
import {
  KeyRotationRow, WireKeyRotation, chooseDeviceKey, commandKeySha256, keyRotationFromRow, keyRotationSigningBytes,
  parseReportedKeySha256, rotationDue, rotationSchedule, toWireKeyRotation,
} from './wire/key-rotation';
import {
  DEVICE_KEY_NOTICE_SQL, DEVICE_KEY_REPORT_SQL, DEVICE_KEY_STATE_SQL,
  KEY_ROTATION_ACTIVE_SQL, KEY_ROTATION_COMPLETE_SQL, KEY_ROTATION_DUE_SQL, KEY_ROTATION_FLAG_DEVICES_SQL,
  KEY_ROTATION_INSERT_SQL, KEY_ROTATION_LIST_SQL, KEY_ROTATION_LOCK_SQL, KEY_ROTATION_PROGRESS_SQL,
} from './wire/key-rotation-sql';

/** Above this many flagged devices the retirement audit lists only the first ones (the rest are in agent_device_command_key). */
const MAX_AUDITED_DEVICE_IDS = 500;

/**
 * Command-key rotation, server side (security review SR-22). The per-device
 * key choice is CommandKeyService.signerForDevice; this service runs the
 * rotation's life cycle:
 *
 * 1. `start` (admin, audited): under a per-tenant lock, refuse a second
 *    active rotation (409), ask the provider for a NEW key (a new Key Vault
 *    key, or a generated dev-file key), and record old/new refs, their
 *    SHA-256, the new public key and not_before (default now + 1 h).
 * 2. Every session poll: `recordReported` keeps the device's
 *    `command_key_sha256`; `noticeFor` returns the signed `key_rotation` for
 *    a device that does not report the new key yet (signed by the OLD key
 *    once per device, then cached).
 * 3. `sweep` (every minute): once not_before + 24 h has passed, flag every
 *    device that never reported the new key for re-enrolment, retire the old
 *    key (rotation → completed) and audit both.
 */
@Injectable()
export class AgentKeyRotationService {
  private readonly logger = new Logger('agent-key-rotation');

  constructor(
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
    @Optional() private readonly resign?: AgentKeyResignService,
  ) {}

  /** Start a tenant-wide rotation in `manager`'s tenant transaction. */
  async start(manager: EntityManager, tenantId: string, actor: string, body: Record<string, unknown> = {}, now = new Date()) {
    const provider = this.keys.rotatable();
    if (!provider) {
      throw new NotImplementedException(`The command key provider '${this.keys.providerName()}' cannot rotate keys (file and azure-keyvault can).`);
    }
    let lead = this.config.keyRotationLeadSeconds;
    if (body.not_before_in_seconds !== undefined && body.not_before_in_seconds !== null) {
      lead = Number(body.not_before_in_seconds);
    }
    let schedule: { notBefore: Date; graceEndsAt: Date };
    try {
      schedule = rotationSchedule(now, lead);
    } catch (err) {
      throw new BadRequestException(`not_before_in_seconds: ${(err as Error).message}.`);
    }

    // One rotation at a time per tenant: the lock serialises starts, so a
    // second request waits, then sees the first and is refused before any
    // key is created. The partial unique index is the backstop.
    await manager.query(KEY_ROTATION_LOCK_SQL, [tenantId]);
    const active = await manager.query(KEY_ROTATION_ACTIVE_SQL, [tenantId]);
    if (Array.isArray(active) && active.length) {
      const a = keyRotationFromRow(active[0])!;
      throw new ConflictException(`A command-key rotation is already in progress (id ${a.id}, not_before ${a.notBefore.toISOString()}); `
        + 'it must finish (24 hours after not_before) before another starts.');
    }

    let oldRef: string;
    let oldSigner;
    try {
      const previous = await this.keys.rotationFor(manager, tenantId);
      if (previous) {
        oldRef = previous.newKeyRef;
        oldSigner = await this.keys.signerForRotationKey(tenantId, previous, 'new');
      } else {
        oldRef = await provider.currentKeyRef(tenantId);
        oldSigner = await provider.signerForRef(tenantId, oldRef);
      }
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(`The current command key is unavailable: ${err.message}`);
      throw err;
    }

    let newRef: string;
    let newKey: Buffer;
    try {
      newRef = await provider.createRotationKey(tenantId);
      const newSigner = await provider.signerForRef(tenantId, newRef);
      newKey = newSigner.publicKeyBytes();
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(`No new command key could be created: ${err.message}`);
      throw err;
    }
    const oldSha = commandKeySha256(oldSigner.publicKeyBytes());
    const newSha = commandKeySha256(newKey);
    if (oldSha === newSha) throw new ServiceUnavailableException('The provider returned the current key as the new key; rotation refused.');

    let row: KeyRotationRow;
    try {
      const inserted = returningRows(await manager.query(KEY_ROTATION_INSERT_SQL, [
        tenantId, provider.name, oldRef, oldSha, newRef, newSha, newKey.toString('base64'), schedule.notBefore.toISOString(), actor,
      ]));
      row = keyRotationFromRow(inserted[0])!;
    } catch (err: any) {
      if ((err?.code ?? err?.driverError?.code) === '23505') throw new ConflictException('A command-key rotation is already in progress.');
      throw err;
    }
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.command_key_rotation_started', targetType: 'agent_command_key_rotation', targetId: row.id,
      payload: {
        provider: provider.name, oldKeySha256: oldSha, newKeySha256: newSha, oldKeyRef: oldRef, newKeyRef: newRef,
        notBefore: row.notBefore.toISOString(), graceEndsAt: row.graceEndsAt.toISOString(),
      },
    });
    this.logger.log(`tenant ${tenantId}: command-key rotation ${row.id} started; not_before ${row.notBefore.toISOString()}`);
    return this.view(row);
  }

  /** Rotation history and, for the active one, how many devices report the new key. */
  async list(manager: EntityManager, tenantId: string, limit = 20) {
    const rows = (await manager.query(KEY_ROTATION_LIST_SQL, [tenantId, Math.max(1, Math.min(limit, 100))])) ?? [];
    const current = await this.keys.rotationFor(manager, tenantId);
    let progress: Record<string, number> | null = null;
    if (current?.state === 'active') {
      const [p] = (await manager.query(KEY_ROTATION_PROGRESS_SQL, [tenantId, current.newKeySha256])) ?? [];
      progress = p ? {
        devices: Number(p.devices), reportingNewKey: Number(p.reporting_new_key), needsReenrolment: Number(p.needs_reenrolment),
      } : null;
      // Re-sign of held policy/artefacts after the switch (queued, inProgress, done, abandoned).
      if (progress && this.resign) {
        const r = await this.resign.progress(manager, tenantId, current.id);
        progress = { ...progress, resignQueued: r.queued, resignInProgress: r.inProgress, resignDone: r.done, resignAbandoned: r.abandoned };
      }
    }
    return { active: current?.state === 'active' ? { ...this.view(current), progress } : null, items: rows };
  }

  /** Keep the key hash a device reported (`command_key_sha256`); malformed values are ignored. */
  async recordReported(manager: EntityManager, tenantId: string, deviceId: string, reported: unknown, now = new Date()): Promise<void> {
    const sha = parseReportedKeySha256(reported);
    if (!sha) return;
    await manager.query(DEVICE_KEY_REPORT_SQL, [tenantId, deviceId, sha, now.toISOString()]);
  }

  /**
   * The signed key_rotation for this device's SessionResponse, or NULL. Sent
   * while the device does not report the new key and the old key is still
   * accepted (until not_before + 24 h). Signed by the OLD key, the one the
   * device holds, once per device and rotation; later polls reuse it.
   */
  async noticeFor(manager: EntityManager, tenantId: string, deviceId: string, now = new Date()): Promise<WireKeyRotation | null> {
    const rotation = await this.keys.rotationFor(manager, tenantId);
    if (!rotation || rotation.state !== 'active') return null;
    const rows = await manager.query(DEVICE_KEY_STATE_SQL, [tenantId, deviceId]);
    const row = Array.isArray(rows) ? rows[0] : null;
    const choice = chooseDeviceKey(rotation, row ? { reportedSha256: row.reported_sha256 ?? null, needsReenrolment: row.needs_reenrolment === true } : null, now);
    if (choice.key !== 'old' || !choice.sendRotation) return null;
    const notBefore = Math.floor(rotation.notBefore.getTime() / 1000);
    if (row?.rotation_id === rotation.id && typeof row.rotation_signature === 'string') {
      return toWireKeyRotation(rotation.newPublicKey, notBefore, Buffer.from(row.rotation_signature, 'base64'));
    }
    const signer = await this.keys.signerForRotationKey(tenantId, rotation, 'old');
    const signature = await signer.sign(keyRotationSigningBytes(deviceId, rotation.newPublicKey, notBefore));
    await manager.query(DEVICE_KEY_NOTICE_SQL, [tenantId, deviceId, rotation.id, signature.toString('base64'), now.toISOString()]);
    return toWireKeyRotation(rotation.newPublicKey, notBefore, signature);
  }

  /** An enrolment pinned `commandPublicKey`: that is the device's key now, and any re-enrolment flag is cleared. */
  async recordEnrolled(manager: EntityManager, tenantId: string, deviceId: string, commandPublicKey: Buffer, now = new Date()): Promise<void> {
    await this.keys.recordEnrolledKey(manager, tenantId, deviceId, commandPublicKey, now);
  }

  /**
   * Retire the old key of a rotation whose grace period is over: flag every
   * device that never reported the new key for re-enrolment and mark the
   * rotation completed. Both audited. Idempotent.
   */
  async sweepTenant(manager: EntityManager, tenantId: string, now = new Date()): Promise<{ retired: string | null; flagged: string[] }> {
    const due = ((await manager.query(KEY_ROTATION_DUE_SQL, [tenantId, now.toISOString()])) ?? []).map(keyRotationFromRow) as KeyRotationRow[];
    const rotation = due.find((r) => rotationDue(r, now));
    if (!rotation) return { retired: null, flagged: [] };
    const flagged = returningRows<{ device_id: string }>(await manager.query(KEY_ROTATION_FLAG_DEVICES_SQL, [
      tenantId, rotation.id, now.toISOString(), rotation.newKeySha256,
    ])).map((r) => r.device_id).sort();
    const done = returningRows(await manager.query(KEY_ROTATION_COMPLETE_SQL, [tenantId, rotation.id, now.toISOString(), flagged.length]));
    if (!done.length) return { retired: null, flagged: [] };
    if (flagged.length) {
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.command_key_reenrolment_required', targetType: 'agent_command_key_rotation', targetId: rotation.id,
        payload: {
          reason: 'never reported the rotated command key within 24 hours of not_before',
          count: flagged.length, deviceIds: flagged.slice(0, MAX_AUDITED_DEVICE_IDS), truncated: flagged.length > MAX_AUDITED_DEVICE_IDS,
        },
      });
    }
    await this.audit.append(manager, {
      tenantId, actor: 'system', action: 'agent.command_key_retired', targetType: 'agent_command_key_rotation', targetId: rotation.id,
      payload: {
        oldKeySha256: rotation.oldKeySha256, oldKeyRef: rotation.oldKeyRef, newKeySha256: rotation.newKeySha256,
        graceEndedAt: rotation.graceEndsAt.toISOString(), devicesFlagged: flagged.length,
      },
    });
    this.logger.log(`tenant ${tenantId}: rotation ${rotation.id} completed, old key retired, ${flagged.length} device(s) flagged for re-enrolment`);
    return { retired: rotation.id, flagged };
  }

  /** Every minute, every tenant (RLS forces the walk). */
  @Cron('15 * * * * *')
  async sweepAllTenants(): Promise<void> {
    if (!this.dataSource) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (manager) => {
          await bindTenant(manager, tenant.id);
          await this.sweepTenant(manager, tenant.id);
        });
      } catch (err) {
        this.logger.error(`command-key retirement sweep for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }

  private view(r: KeyRotationRow) {
    return {
      id: r.id, state: r.state, provider: r.provider,
      old_key_sha256: r.oldKeySha256, new_key_sha256: r.newKeySha256,
      new_public_key: r.newPublicKey.toString('base64'),
      not_before: r.notBefore.toISOString(), grace_ends_at: r.graceEndsAt.toISOString(),
    };
  }
}
