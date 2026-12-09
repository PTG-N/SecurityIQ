import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { withTenant } from './agent-tenancy';
import type { PublishedSoftware } from './artifacts/artifact-files';
import { RECORD_SOFTWARE_SQL, SOFTWARE_FOR_PLATFORM_SQL, VISIBLE_SOFTWARE_SQL } from './wire/software-registry-sql';

/**
 * SR-08: which tenant may use which software package. The artefact store
 * is shared; this registry (agent_software_package, forced RLS) is not.
 * A package is usable by a tenant's devices only if that tenant published
 * it, and only the exact bytes it published (SHA-256 computed at upload).
 */
@Injectable()
export class AgentSoftwareCatalogService {
  constructor(@InjectDataSource() private readonly dataSource?: DataSource) {}

  async record(manager: EntityManager, tenantId: string, actor: string, p: PublishedSoftware): Promise<void> {
    const m = p.manifest;
    await manager.query(RECORD_SOFTWARE_SQL, [
      tenantId, m.id, m.platform, m.arch ?? 'any', m.format, m.sha256, m.size, JSON.stringify(m.product ?? {}),
      (m as any).uninstall?.msi_product_code ?? null, actor,
    ]);
  }

  /** Issue time: the tenant published this id for the platform (any arch). */
  async publishedFor(manager: EntityManager, tenantId: string, softwareId: string, platform: string): Promise<boolean> {
    return ((await manager.query(SOFTWARE_FOR_PLATFORM_SQL, [tenantId, softwareId, platform])) ?? []).length > 0;
  }

  /** Serve time: the tenant published exactly this manifest's SHA-256 for this id/platform/arch. */
  async visible(manager: EntityManager, tenantId: string, softwareId: string, platform: string, arch: string, sha256: string): Promise<boolean> {
    const rows: Array<{ sha256: string }> = (await manager.query(VISIBLE_SOFTWARE_SQL, [tenantId, softwareId, platform, arch])) ?? [];
    return rows.some((r) => r.sha256 === sha256);
  }

  /** visible() in its own tenant transaction (agent routes). Fails closed without a database. */
  async visibleToTenant(tenantId: string, softwareId: string, platform: string, arch: string, sha256: string): Promise<boolean> {
    if (!this.dataSource) return false;
    return withTenant(this.dataSource, tenantId, (m) => this.visible(m, tenantId, softwareId, platform, arch, sha256));
  }
}
