import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 9: fleet (reusable) enrolment tokens.
 * docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md
 *
 * ADDITIVE ONLY. `agent_enrolment_token` gains columns with defaults that
 * keep every existing row a single-use token exactly as before, plus CHECKs
 * that every existing row already satisfies (tokens were capped at 30 days).
 * A new append-only table records every use of a token with the device id.
 *
 * The database itself refuses the things the decision forbids, so a bug in
 * the application cannot:
 *  - a token living longer than 90 days (expires_at - created_at);
 *  - more devices than max_devices (use_count <= max_devices);
 *  - a single-use token with a device limit other than 1, or reused;
 *  - a token use row being changed or deleted.
 */
export class AgentFleetEnrolmentTokens1735880000000 implements MigrationInterface {
  name = 'AgentFleetEnrolmentTokens1735880000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      ALTER TABLE agent_enrolment_token
        ADD COLUMN kind          text NOT NULL DEFAULT 'single_use',
        ADD COLUMN device_group  text,
        ADD COLUMN max_devices   integer,
        ADD COLUMN use_count     integer NOT NULL DEFAULT 0,
        ADD COLUMN last_used_at  timestamptz,
        ADD COLUMN revoked_by    text`);
    // Existing used single-use tokens have consumed their one device.
    await q.query(`UPDATE agent_enrolment_token SET use_count = 1, last_used_at = used_at WHERE used_at IS NOT NULL`);
    await q.query(`
      ALTER TABLE agent_enrolment_token
        ADD CONSTRAINT agent_enrolment_token_kind_ck CHECK (kind IN ('single_use','reusable')),
        ADD CONSTRAINT agent_enrolment_token_group_ck
          CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        ADD CONSTRAINT agent_enrolment_token_max_ck
          CHECK (max_devices IS NULL OR (max_devices BETWEEN 1 AND 100000)),
        ADD CONSTRAINT agent_enrolment_token_single_ck
          CHECK (kind = 'reusable' OR (max_devices IS NULL OR max_devices = 1)),
        ADD CONSTRAINT agent_enrolment_token_single_used_ck CHECK (kind = 'single_use' OR used_at IS NULL),
        ADD CONSTRAINT agent_enrolment_token_count_ck
          CHECK (use_count >= 0 AND (max_devices IS NULL OR use_count <= max_devices)
                 AND (kind = 'reusable' OR use_count <= 1)),
        -- Mandatory expiry, at most 90 days (decision 9).
        ADD CONSTRAINT agent_enrolment_token_ttl_ck
          CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
        ADD CONSTRAINT agent_enrolment_token_revoked_ck CHECK (revoked_by IS NULL OR revoked_at IS NOT NULL)`);
    await q.query(`CREATE INDEX agent_enrolment_token_active_idx ON agent_enrolment_token(tenant_id, expires_at)
                     WHERE revoked_at IS NULL AND used_at IS NULL`);

    await q.query(`
      CREATE TABLE agent_enrolment_token_use (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        token_id            uuid NOT NULL REFERENCES agent_enrolment_token(id),
        device_id           text NOT NULL,
        device_group        text,
        hostname            text,
        platform            text,
        -- The device was already enrolled with this token (re-install): it did
        -- not take another slot of max_devices.
        reenrolment         boolean NOT NULL DEFAULT false,
        -- SHA-256 of the command_public_key the device received and pinned,
        -- so devices still on a retired key can be listed.
        command_key_sha256  text,
        used_at             timestamptz NOT NULL DEFAULT now(),
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_enrolment_token_use_device_ck CHECK (device_id ~ '^DEV-[0-9A-F]{16}$'),
        CONSTRAINT agent_enrolment_token_use_key_ck
          CHECK (command_key_sha256 IS NULL OR command_key_sha256 ~ '^[a-f0-9]{64}$')
      )`);
    await q.query(`CREATE INDEX agent_enrolment_token_use_token_idx ON agent_enrolment_token_use(tenant_id, token_id, device_id)`);
    await q.query(`CREATE INDEX agent_enrolment_token_use_device_idx ON agent_enrolment_token_use(tenant_id, device_id, used_at)`);

    // Tenancy exactly as migration 001 established it.
    await q.query(`ALTER TABLE agent_enrolment_token_use ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_enrolment_token_use FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_enrolment_token_use_tenant_isolation ON agent_enrolment_token_use
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    // Evidence of who enrolled with which token: append-only.
    await q.query(`GRANT SELECT, INSERT ON agent_enrolment_token_use TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE ON agent_enrolment_token_use FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_enrolment_token_use`);
    await q.query(`DROP INDEX IF EXISTS agent_enrolment_token_active_idx`);
    await q.query(`
      ALTER TABLE agent_enrolment_token
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_revoked_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_ttl_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_count_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_single_used_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_single_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_max_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_group_ck,
        DROP CONSTRAINT IF EXISTS agent_enrolment_token_kind_ck,
        DROP COLUMN IF EXISTS revoked_by,
        DROP COLUMN IF EXISTS last_used_at,
        DROP COLUMN IF EXISTS use_count,
        DROP COLUMN IF EXISTS max_devices,
        DROP COLUMN IF EXISTS device_group,
        DROP COLUMN IF EXISTS kind`);
  }
}
