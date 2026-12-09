import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Per-tenant agent-control limits (modules/agent-control/wire/tenant-settings.ts).
 * The product has no tenant-settings mechanism, so this is one table for the
 * agent control plane only: at most one row per tenant, every value NULL
 * ("use the server value") or a positive number that can only LOWER the
 * server-wide cap (the application refuses higher values; the effective
 * limit is min(server cap, value) regardless).
 *
 * ADDITIVE ONLY: one new table; nothing existing is touched. The CHECKs
 * bound values to the largest server caps the config accepts.
 *
 * FORCED row-level security and grants to securityiq_app, exactly as
 * migration 001 established. No DELETE for the app: clearing a value is an
 * UPDATE to NULL, and every change is audited (agent.tenant_settings_updated).
 */
export class AgentTenantSettings1735920000000 implements MigrationInterface {
  name = 'AgentTenantSettings1735920000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_tenant_settings (
        tenant_id                   uuid PRIMARY KEY REFERENCES tenant(id),
        max_artefact_upload_bytes   bigint,
        max_software_package_bytes  bigint,
        upload_retention_days       int,
        updated_by                  text NOT NULL,
        created_at                  timestamptz NOT NULL DEFAULT now(),
        updated_at                  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_tenant_settings_upload_ck CHECK (max_artefact_upload_bytes IS NULL
          OR (max_artefact_upload_bytes > 0 AND max_artefact_upload_bytes <= 2147483648)),
        CONSTRAINT agent_tenant_settings_package_ck CHECK (max_software_package_bytes IS NULL
          OR (max_software_package_bytes > 0 AND max_software_package_bytes <= 17179869184)),
        CONSTRAINT agent_tenant_settings_retention_ck CHECK (upload_retention_days IS NULL
          OR upload_retention_days BETWEEN 1 AND 3650)
      )`);
    await q.query(`ALTER TABLE agent_tenant_settings ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_tenant_settings FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_tenant_settings_tenant_isolation ON agent_tenant_settings
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON agent_tenant_settings TO securityiq_app`);
    await q.query(`REVOKE DELETE ON agent_tenant_settings FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_tenant_settings`);
  }
}
