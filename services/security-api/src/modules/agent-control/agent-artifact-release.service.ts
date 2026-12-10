import { Injectable, Optional } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import type { Readable } from 'node:stream';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { withTenant } from './agent-tenancy';
import { ReleaseConflict, publishRelease } from './artifacts/artifact-release';
import type { ReleaseRegistry } from './artifacts/artifact-release';
import { ArtifactStore } from './artifacts/artifact-store';
import type { ReleaseRow } from './wire/artifact-version';
import {
  RELEASE_BUILDS_SQL, RELEASE_CONFLICT_SQLSTATE, RELEASE_FOR_DEVICE_SQL, RELEASE_INSERT_SQL, RELEASE_VERSION_SQL,
} from './wire/artifact-release-sql';

const toRow = (r: any): ReleaseRow => ({
  kind: r.kind, version: r.version, platform: r.platform, arch: r.arch, sha256: r.sha256, size: Number(r.size),
});

/**
 * SR-07, server side: the registry of pushed-artefact releases
 * (agent_artifact_release, forced RLS). Versions increase monotonically per
 * tenant and kind (artifacts/artifact-release.ts; the database trigger
 * enforces it under a lock), bytes live under the tenant's own prefix, and
 * a device is served and announced only its own tenant's releases.
 */
@Injectable()
export class AgentArtifactReleaseService {
  constructor(
    private readonly artifacts: ArtifactStore,
    private readonly audit: AuditService,
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  registry(manager: EntityManager): ReleaseRegistry {
    return {
      builds: async (tenant, kind) => ((await manager.query(RELEASE_BUILDS_SQL, [tenant, kind])) ?? []).map(toRow),
      insert: async (tenant, row, actor) => {
        try {
          await manager.query(RELEASE_INSERT_SQL, [tenant, row.kind, row.version, row.platform, row.arch, row.sha256, row.size, actor]);
        } catch (err: any) {
          const code = err?.code ?? err?.driverError?.code;
          if (code === RELEASE_CONFLICT_SQLSTATE || code === '23505') {
            throw new ReleaseConflict(`${row.kind} ${row.version} (${row.platform}-${row.arch}) is not newer than what this tenant already published; publish a higher version.`);
          }
          throw err;
        }
      },
    };
  }

  /** Publish a release in `manager`'s tenant transaction and audit it. PublishError on refusal. */
  async publish(manager: EntityManager, tenantId: string, actor: string, input: {
    kind: string; version: string; platform?: string; arch?: string; body: Readable | AsyncIterable<Buffer>; declaredLength?: number;
  }): Promise<ReleaseRow> {
    const row = await publishRelease(this.artifacts, this.registry(manager), { ...input, tenant: tenantId, actor });
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.artifact_release.published', targetType: 'agent_artifact',
      targetId: `${row.kind}/${row.version}/${row.platform}-${row.arch}`,
      payload: { sha256: row.sha256, size: row.size },
    });
    return row;
  }

  /** The builds of one version, for serving (own tenant transaction). Fails closed without a database. */
  async buildsOfVersion(tenantId: string, kind: string, version: string): Promise<ReleaseRow[]> {
    if (!this.dataSource) return [];
    return withTenant(this.dataSource, tenantId, async (m) => ((await m.query(RELEASE_VERSION_SQL, [tenantId, kind, version])) ?? []).map(toRow));
  }

  /** Per kind, the builds of the highest release a device of `platform` can take. */
  async forDevice(manager: EntityManager, tenantId: string, platform: string): Promise<ReleaseRow[]> {
    return ((await manager.query(RELEASE_FOR_DEVICE_SQL, [tenantId, platform])) ?? []).map(toRow);
  }
}
