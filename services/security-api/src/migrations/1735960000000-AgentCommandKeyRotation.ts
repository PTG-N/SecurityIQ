import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * SR-22 (security review): command-key rotation.
 *
 * - `agent_command_key_rotation`: one row per tenant-wide rotation, with the
 *   OLD and NEW key references (opaque provider refs: a versioned Key Vault
 *   key id or a dev-file ref, never key material), their SHA-256, the new
 *   public key (sent to agents in `key_rotation`), not_before and the end of
 *   the 24-hour grace period. At most ONE active rotation per tenant (partial
 *   unique index); a completed rotation is immutable (trigger), and only
 *   state / completed_at / devices_flagged may ever be updated (column
 *   grant).
 * - `agent_device_command_key`: per device, the key hash it last reported
 *   (`command_key_sha256`), the cached signed notice, and the re-enrolment
 *   flag set when the grace period ended without the device reporting the
 *   new key.
 *
 * ADDITIVE ONLY: two new tables and one trigger function. FORCED row-level
 * security on both; no DELETE for the app.
 */
export class AgentCommandKeyRotation1735960000000 implements MigrationInterface {
  name = 'AgentCommandKeyRotation1735960000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_command_key_rotation (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        state            text NOT NULL,
        provider         text NOT NULL,
        old_key_ref      text NOT NULL,
        old_key_sha256   text NOT NULL,
        new_key_ref      text NOT NULL,
        new_key_sha256   text NOT NULL,
        new_public_key   bytea NOT NULL,
        not_before       timestamptz NOT NULL,
        grace_ends_at    timestamptz NOT NULL,
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        completed_at     timestamptz,
        devices_flagged  integer,
        CONSTRAINT agent_command_key_rotation_state_ck CHECK (state IN ('active', 'completed')),
        CONSTRAINT agent_command_key_rotation_completed_ck CHECK ((state = 'completed') = (completed_at IS NOT NULL)),
        CONSTRAINT agent_command_key_rotation_old_sha_ck CHECK (old_key_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_command_key_rotation_new_sha_ck CHECK (new_key_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_command_key_rotation_distinct_ck CHECK (old_key_sha256 <> new_key_sha256 AND old_key_ref <> new_key_ref),
        CONSTRAINT agent_command_key_rotation_new_key_ck CHECK (
          new_key_sha256 = encode(sha256(new_public_key), 'hex') AND octet_length(new_public_key) IN (32, 91)),
        CONSTRAINT agent_command_key_rotation_ref_ck CHECK (
          length(old_key_ref) BETWEEN 1 AND 512 AND length(new_key_ref) BETWEEN 1 AND 512),
        CONSTRAINT agent_command_key_rotation_whole_seconds_ck CHECK (date_trunc('second', not_before) = not_before),
        CONSTRAINT agent_command_key_rotation_grace_ck CHECK (grace_ends_at = not_before + interval '24 hours'),
        CONSTRAINT agent_command_key_rotation_flagged_ck CHECK (devices_flagged IS NULL OR devices_flagged >= 0)
      )`);
    await q.query(`
      CREATE UNIQUE INDEX agent_command_key_rotation_one_active_ux
        ON agent_command_key_rotation (tenant_id) WHERE state = 'active'`);
    await q.query(`CREATE INDEX agent_command_key_rotation_tenant_ix ON agent_command_key_rotation (tenant_id, created_at DESC)`);
    await q.query(`
      CREATE FUNCTION agent_command_key_rotation_guard() RETURNS trigger LANGUAGE plpgsql AS $fn$
      BEGIN
        IF OLD.state = 'completed' THEN
          RAISE EXCEPTION 'agent_command_key_rotation: a completed rotation is immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.tenant_id <> OLD.tenant_id OR NEW.old_key_ref <> OLD.old_key_ref OR NEW.new_key_ref <> OLD.new_key_ref
          OR NEW.old_key_sha256 <> OLD.old_key_sha256 OR NEW.new_key_sha256 <> OLD.new_key_sha256
          OR NEW.new_public_key <> OLD.new_public_key OR NEW.not_before <> OLD.not_before
          OR NEW.grace_ends_at <> OLD.grace_ends_at OR NEW.provider <> OLD.provider THEN
          RAISE EXCEPTION 'agent_command_key_rotation: only state, completed_at and devices_flagged change' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
      END
      $fn$`);
    await q.query(`
      CREATE TRIGGER agent_command_key_rotation_guard BEFORE UPDATE ON agent_command_key_rotation
        FOR EACH ROW EXECUTE FUNCTION agent_command_key_rotation_guard()`);

    await q.query(`
      CREATE TABLE agent_device_command_key (
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        device_id            text NOT NULL,
        reported_sha256      text,
        reported_at          timestamptz,
        rotation_id          uuid REFERENCES agent_command_key_rotation(id),
        rotation_signature   text,
        rotation_sent_at     timestamptz,
        needs_reenrolment    boolean NOT NULL DEFAULT false,
        flagged_at           timestamptz,
        flagged_rotation_id  uuid REFERENCES agent_command_key_rotation(id),
        updated_at           timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, device_id),
        CONSTRAINT agent_device_command_key_sha_ck CHECK (reported_sha256 IS NULL OR reported_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_device_command_key_flag_ck CHECK (NOT needs_reenrolment OR flagged_at IS NOT NULL),
        CONSTRAINT agent_device_command_key_notice_ck CHECK ((rotation_id IS NULL) = (rotation_signature IS NULL)),
        CONSTRAINT agent_device_command_key_sig_ck CHECK (rotation_signature IS NULL OR length(rotation_signature) <= 256)
      )`);

    for (const table of ['agent_command_key_rotation', 'agent_device_command_key']) {
      await q.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${table}_tenant_isolation ON ${table}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      `);
    }
    await q.query(`GRANT SELECT, INSERT ON agent_command_key_rotation TO securityiq_app`);
    await q.query(`GRANT UPDATE (state, completed_at, devices_flagged) ON agent_command_key_rotation TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON agent_command_key_rotation FROM securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON agent_device_command_key TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON agent_device_command_key FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_device_command_key`);
    await q.query(`DROP TABLE IF EXISTS agent_command_key_rotation`);
    await q.query(`DROP FUNCTION IF EXISTS agent_command_key_rotation_guard()`);
  }
}
