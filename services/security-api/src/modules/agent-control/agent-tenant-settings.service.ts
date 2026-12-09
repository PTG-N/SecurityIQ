import { BadRequestException, Inject, Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { returningRows, withTenant } from './agent-tenancy';
import {
  LOCK_TENANT_SETTINGS_SQL, ServerCaps, TENANT_SETTINGS_SQL, TenantSettings, UPSERT_TENANT_SETTINGS_SQL,
  effectiveLimits, parseSettingsUpdate, settingsView, toTenantSettings,
} from './wire/tenant-settings';

/**
 * Per-tenant agent-control limits (wire/tenant-settings.ts). Every method
 * takes a tenant-bound manager: the admin controller's (tenancy interceptor)
 * or an agent request's withTenant transaction. RLS is forced on the table.
 */
@Injectable()
export class AgentTenantSettingsService {
  constructor(
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly audit: AuditService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  /** limits() in its own tenant transaction (agent routes outside one). */
  async limitsForTenant(tenantId: string): Promise<ServerCaps> {
    if (!this.dataSource) return this.caps;
    return withTenant(this.dataSource, tenantId, (m) => this.limits(m, tenantId));
  }

  get caps(): ServerCaps {
    return {
      artefactUploadMaxBytes: this.config.artefactUploadMaxBytes,
      softwarePackageMaxBytes: this.config.softwarePackageMaxBytes,
      artefactRetentionDays: this.config.artefactRetentionDays,
    };
  }

  async get(manager: EntityManager, tenantId: string): Promise<TenantSettings | null> {
    const rows = await manager.query(TENANT_SETTINGS_SQL, [tenantId]);
    return toTenantSettings(rows?.[0]);
  }

  /** The limits in force for the tenant (server caps, lowered by its settings). */
  async limits(manager: EntityManager, tenantId: string): Promise<ServerCaps> {
    return effectiveLimits(this.caps, await this.get(manager, tenantId));
  }

  async view(manager: EntityManager, tenantId: string) {
    return settingsView(this.caps, await this.get(manager, tenantId));
  }

  /**
   * Partial update (absent fields keep their value, null clears one). Values
   * above the server cap are refused. Audited with the before and after
   * values in the same transaction.
   */
  async update(manager: EntityManager, tenantId: string, actor: string, body: unknown) {
    const before = toTenantSettings((await manager.query(LOCK_TENANT_SETTINGS_SQL, [tenantId]))?.[0]);
    const parsed = parseSettingsUpdate(body, this.caps, before);
    if ('errors' in parsed) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/agent-tenant-settings', title: 'Invalid agent tenant settings', status: 400,
        detail: parsed.errors.join('; '),
      });
    }
    const s = parsed.settings;
    const rows = returningRows(await manager.query(UPSERT_TENANT_SETTINGS_SQL,
      [tenantId, s.maxArtefactUploadBytes, s.maxSoftwarePackageBytes, s.uploadRetentionDays, actor]));
    const after = toTenantSettings(rows[0]) ?? s;
    const plain = (t: TenantSettings | null) => (t ? {
      maxArtefactUploadBytes: t.maxArtefactUploadBytes, maxSoftwarePackageBytes: t.maxSoftwarePackageBytes,
      uploadRetentionDays: t.uploadRetentionDays,
    } : null);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.tenant_settings_updated', targetType: 'agent_tenant_settings', targetId: tenantId,
      payload: { before: plain(before), after: plain(after), effective: effectiveLimits(this.caps, after) },
    });
    return settingsView(this.caps, after);
  }
}
