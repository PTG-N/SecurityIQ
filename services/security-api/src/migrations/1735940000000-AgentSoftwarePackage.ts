import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * SR-08 (security review 2026-12-10): per-tenant visibility of software
 * packages. The artefact store is shared by every tenant (first come, first
 * served ids); this registry records which tenant published which package
 * version, with the SHA-256 and size the server COMPUTED at upload. A
 * device's tenant can install, uninstall and download a package only when
 * its own tenant has a row for that id/platform/arch whose SHA-256 equals
 * the manifest being served, so another tenant's upload (or a store-side
 * swap of manifest and package) is invisible to it.
 *
 * ADDITIVE ONLY. FORCED row-level security; the app may SELECT and INSERT
 * only (a publication is a record, never rewritten).
 */
export class AgentSoftwarePackage1735940000000 implements MigrationInterface {
  name = 'AgentSoftwarePackage1735940000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_software_package (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        software_id       text NOT NULL,
        platform          text NOT NULL,
        arch              text NOT NULL,
        format            text NOT NULL,
        sha256            text NOT NULL,
        size              bigint NOT NULL,
        product           jsonb NOT NULL DEFAULT '{}'::jsonb,
        msi_product_code  text,
        published_by      text NOT NULL,
        published_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_software_package_uk UNIQUE (tenant_id, software_id, platform, arch),
        CONSTRAINT agent_software_package_id_ck CHECK (software_id ~ '^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$'),
        CONSTRAINT agent_software_package_platform_ck CHECK (platform IN ('windows','darwin','linux')),
        CONSTRAINT agent_software_package_arch_ck CHECK (arch IN ('amd64','arm64','any')),
        CONSTRAINT agent_software_package_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_software_package_size_ck CHECK (size > 0)
      )`);
    await q.query(`ALTER TABLE agent_software_package ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_software_package FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_software_package_tenant_isolation ON agent_software_package
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT ON agent_software_package TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE ON agent_software_package FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_software_package`);
  }
}
