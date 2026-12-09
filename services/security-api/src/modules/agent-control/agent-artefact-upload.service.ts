import { HttpException, Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Tenant } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentDeviceContext, bindTenant, returningRows, withTenant } from './agent-tenancy';
import {
  ArtefactUploadRepo, UploadHooks, UploadOptions, UploadOutcome, UploadRow, completeUpload, newHooks, receiveChunk, uploadStatus,
} from './artifacts/artefact-upload-flow';
import { ArtefactUploadStore, OpenedBundle } from './artifacts/artefact-upload-store';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';
import { INCOMPLETE_UPLOAD_TTL_HOURS, UploadCommand, UploadState } from './wire/artefact-upload';
import {
  CLAIM_UPLOAD_SQL, COMPLETE_UPLOAD_SQL, DEVICE_UPLOADS_SQL, DOWNLOADABLE_ARTEFACT_SQL, LOCK_UPLOAD_FOR_COMMAND_SQL,
  REJECT_UPLOAD_SQL, SWEEP_EXPIRED_SQL, SWEEP_INCOMPLETE_SQL, UPLOAD_COMMAND_SQL, UPLOAD_FOR_COMMAND_SQL,
} from './wire/artefact-upload-sql';

/** A row of agent_artefact_upload as raw SQL returns it → UploadRow. */
export function toUploadRow(r: any): UploadRow {
  return {
    id: r.id, commandId: r.command_id, deviceId: r.device_id, artefactId: r.artefact_id ?? null,
    sha256: r.sha256, size: Number(r.size), chunks: Number(r.chunks), format: r.format ?? null,
    state: r.state as UploadState, storageKey: r.storage_key ?? null,
    storedAt: r.stored_at ? new Date(r.stored_at) : null, expiresAt: r.expires_at ? new Date(r.expires_at) : null,
  };
}

export function toUploadCommand(r: any): UploadCommand {
  return {
    id: r.id, deviceId: r.device_id, type: r.type, status: r.status,
    issuedAt: new Date(r.issued_at), expiresAt: new Date(r.expires_at),
    finalDeadlineAt: r.final_deadline_at ? new Date(r.final_deadline_at) : null,
    result: r.result ?? null, responseActionId: r.response_action_id ?? null,
  };
}

/**
 * The upload repository over one tenant-bound transaction, with the SQL in
 * wire/artefact-upload-sql.ts (the Postgres self-check runs the same
 * statements as securityiq_app under forced RLS).
 */
export function sqlUploadRepo(manager: EntityManager, audit: AuditService, tenantId: string, actor: string): ArtefactUploadRepo {
  return {
    async command(commandId) {
      const rows = await manager.query(UPLOAD_COMMAND_SQL, [tenantId, commandId]);
      return rows?.[0] ? toUploadCommand(rows[0]) : null;
    },
    async upload(commandId, lock) {
      const rows = await manager.query(lock ? LOCK_UPLOAD_FOR_COMMAND_SQL : UPLOAD_FOR_COMMAND_SQL, [tenantId, commandId]);
      return rows?.[0] ? toUploadRow(rows[0]) : null;
    },
    async claim(i) {
      const inserted = returningRows(await manager.query(CLAIM_UPLOAD_SQL, [tenantId, i.deviceId, i.commandId, i.sha256, i.size, i.chunks]));
      if (inserted[0]) return toUploadRow(inserted[0]);
      const rows = await manager.query(UPLOAD_FOR_COMMAND_SQL, [tenantId, i.commandId]);
      if (!rows?.[0]) throw new Error(`upload for command ${i.commandId} neither inserted nor found`);
      return toUploadRow(rows[0]);
    },
    async complete(uploadId, i) {
      const rows = returningRows(await manager.query(COMPLETE_UPLOAD_SQL,
        [tenantId, uploadId, i.artefactId, i.format, i.storageKey, i.retentionDays]));
      return rows[0] ? { storedAt: new Date(rows[0].stored_at), expiresAt: new Date(rows[0].expires_at) } : null;
    },
    async reject(uploadId, detail) {
      await manager.query(REJECT_UPLOAD_SQL, [tenantId, uploadId, detail.slice(0, 1024)]);
    },
    async audit(e) {
      await audit.append(manager, { tenantId, actor, action: e.action, targetType: e.targetType, targetId: e.targetId, payload: e.payload });
    },
  };
}

/** A non-200 outcome as the HTTP error the agent receives. */
export function uploadHttpError(o: { status: number; body: { reason: string } }): HttpException {
  return new HttpException({ type: 'https://securityiq/errors/artefact-upload', title: o.body.reason, status: o.status, detail: o.body.reason }, o.status);
}

/**
 * Agent artefact uploads (docs/agent/WIRE.md "Artefact upload") and their
 * retention. The checks live in artifacts/artefact-upload-flow.ts and
 * wire/artefact-upload.ts; this binds them to the tenant's transaction, the
 * audit chain and the configured store.
 */
@Injectable()
export class AgentArtefactUploadService {
  private readonly logger = new Logger('agent-artefact-upload');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly store: ArtefactUploadStore,
    private readonly audit: AuditService,
    @Optional() private readonly settings?: AgentTenantSettingsService,
  ) {}

  /**
   * The tenant's upload cap and retention: the server values, lowered by the
   * tenant's agent_tenant_settings (read in the same tenant transaction).
   */
  private async options(manager: EntityManager, tenantId: string): Promise<UploadOptions> {
    if (!this.settings) return { maxBytes: this.config.artefactUploadMaxBytes, retentionDays: this.config.artefactRetentionDays };
    const l = await this.settings.limits(manager, tenantId);
    return { maxBytes: l.artefactUploadMaxBytes, retentionDays: l.artefactRetentionDays };
  }

  /**
   * Run one operation in the device's tenant transaction. A refusal comes
   * back as an outcome (so a recorded rejection commits) and is thrown as
   * the HTTP error after commit; post-commit / post-rollback storage work
   * runs from the hooks.
   */
  private async run<T>(
    device: AgentDeviceContext,
    op: (repo: ArtefactUploadRepo, hooks: UploadHooks, opts: UploadOptions) => Promise<UploadOutcome<T>>,
  ): Promise<T> {
    const hooks = newHooks();
    let outcome: UploadOutcome<T>;
    try {
      outcome = await withTenant(this.dataSource, device.tenantId, async (m) =>
        op(sqlUploadRepo(m, this.audit, device.tenantId, `device:${device.deviceId}`), hooks, await this.options(m, device.tenantId)));
    } catch (err) {
      for (const h of hooks.afterRollback) await h().catch((e) => this.logger.warn(`cleanup after rollback failed: ${e}`));
      throw err;
    }
    for (const h of hooks.afterCommit) await h().catch((e) => this.logger.warn(`cleanup after commit failed (the sweep retries): ${e}`));
    if (outcome.status !== 200) {
      this.logger.warn(`artefact upload ${outcome.status} for ${device.deviceId}: ${(outcome.body as { reason: string }).reason}`);
      throw uploadHttpError(outcome as { status: number; body: { reason: string } });
    }
    return outcome.body as T;
  }

  chunk(device: AgentDeviceContext, commandId: string, index: string, headers: Record<string, unknown>, body: Buffer) {
    return this.run(device, (repo, _hooks, opts) => receiveChunk(repo, this.store, device, { commandId, index, headers, body }, opts));
  }

  status(device: AgentDeviceContext, commandId: string) {
    return this.run(device, (repo) => uploadStatus(repo, this.store, device, commandId));
  }

  complete(device: AgentDeviceContext, commandId: string, body: unknown) {
    return this.run(device, (repo, hooks, opts) => completeUpload(repo, this.store, device, commandId, body, opts, hooks));
  }

  // ── Operators ──────────────────────────────────────────────────────────

  /**
   * Open a stored bundle for an operator (tenant-bound `manager`) and audit
   * the download. Null when there is no such complete, unexpired artefact in
   * this tenant, or its bytes are gone.
   */
  async openForDownload(manager: EntityManager, tenantId: string, actor: string, artefactId: string):
    Promise<{ row: UploadRow; opened: OpenedBundle } | null> {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(artefactId)) return null;
    const { retentionDays } = await this.options(manager, tenantId);
    const rows = await manager.query(DOWNLOADABLE_ARTEFACT_SQL, [tenantId, artefactId, retentionDays]);
    if (!rows?.[0]) return null;
    const row = toUploadRow(rows[0]);
    const opened = row.storageKey ? await this.store.openBundle(tenantId, row.storageKey) : null;
    if (!opened) {
      this.logger.error(`artefact ${artefactId} (tenant ${tenantId}) is recorded complete but its bytes are missing`);
      return null;
    }
    if (opened.size !== row.size) {
      opened.stream.destroy();
      this.logger.error(`artefact ${artefactId} (tenant ${tenantId}) has ${opened.size} bytes in storage, recorded ${row.size}; not served`);
      return null;
    }
    try {
      await this.audit.append(manager, {
        tenantId, actor, action: 'agent.artefact_downloaded', targetType: 'agent_artefact', targetId: artefactId,
        payload: { deviceId: row.deviceId, commandId: row.commandId, sha256: row.sha256, size: row.size },
      });
    } catch (err) {
      opened.stream.destroy();
      throw err;
    }
    return { row, opened };
  }

  async listForDevice(manager: EntityManager, tenantId: string, deviceId: string, limit = 100) {
    const rows = await manager.query(DEVICE_UPLOADS_SQL, [tenantId, deviceId, Math.min(Math.max(limit, 1), 500)]);
    return (rows ?? []).map((r: any) => ({
      artefact_ref: r.artefact_id ?? null, command_id: r.command_id, state: r.state, sha256: r.sha256,
      size: Number(r.size), chunks: Number(r.chunks), format: r.format ?? null, detail: r.detail ?? null,
      created_at: r.created_at, stored_at: r.stored_at ?? null, expires_at: r.expires_at ?? null, deleted_at: r.deleted_at ?? null,
    }));
  }

  // ── Retention ──────────────────────────────────────────────────────────

  /**
   * One tenant: incomplete uploads older than 24 hours lose their chunks
   * (state abandoned), and complete bundles past retention are deleted
   * (state expired; the tenant's current retention applies, so shortening it
   * takes effect at the next sweep). Storage is deleted before the transaction commits, so
   * a storage failure rolls the row back and the next sweep retries.
   */
  async sweepTenant(manager: EntityManager, tenantId: string): Promise<{ abandoned: number; expired: number }> {
    const stale = returningRows<{ id: string; command_id: string; device_id: string; state: string }>(
      await manager.query(SWEEP_INCOMPLETE_SQL, [tenantId, INCOMPLETE_UPLOAD_TTL_HOURS]));
    for (const r of stale) {
      await this.store.discardChunks(tenantId, r.command_id);
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.artefact_upload_deleted', targetType: 'agent_command', targetId: r.command_id,
        payload: { deviceId: r.device_id, state: r.state, reason: r.state === 'abandoned' ? 'incomplete after 24 hours' : 'rejected upload' },
      });
    }
    const expired = returningRows<{ id: string; command_id: string; device_id: string; artefact_id: string; storage_key: string }>(
      await manager.query(SWEEP_EXPIRED_SQL, [tenantId, (await this.options(manager, tenantId)).retentionDays]));
    for (const r of expired) {
      await this.store.deleteBundle(tenantId, r.storage_key);
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.artefact_deleted', targetType: 'agent_artefact', targetId: r.artefact_id,
        payload: { deviceId: r.device_id, commandId: r.command_id, reason: 'retention' },
      });
    }
    return { abandoned: stale.filter((r) => r.state === 'abandoned').length, expired: expired.length };
  }

  /** Every 10 minutes, every tenant (RLS forces the walk). */
  @Cron('30 */10 * * * *')
  async sweepAllTenants(): Promise<void> {
    if (!this.store.configured) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (manager) => {
          await bindTenant(manager, tenant.id);
          await this.sweepTenant(manager, tenant.id);
        });
      } catch (err) {
        this.logger.error(`artefact retention sweep for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }
}
