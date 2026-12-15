import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F3): configuration enforcement.
 * docs/agent/CONFIG-ENFORCEMENT.md section 6.
 *
 * - config_baseline: a named, versioned set of remediation items (id, mode,
 *   bounded integer parameters) with the SHA-256 digest of its canonical form.
 * - config_assignment: one baseline per device group. A rollout to more
 *   devices than CONFIG_ROLLOUT_APPROVAL_THRESHOLD needs a second person's
 *   approval of the baseline digest; the CHECK makes self-approval impossible.
 * - Per-device results and drift are security_event rows (config_change,
 *   config_drift), indexed below.
 *
 * ADDITIVE ONLY: two new tables with FORCED row-level security and one
 * partial index.
 */
export class ConfigEnforcement1736063000000 implements MigrationInterface {
  name = 'ConfigEnforcement1736063000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE config_baseline (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        baseline_key  text NOT NULL,
        name          text NOT NULL,
        description   text NOT NULL DEFAULT '',
        version       integer NOT NULL DEFAULT 1,
        items         jsonb NOT NULL,
        digest        text NOT NULL,
        created_by    text NOT NULL,
        updated_by    text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        updated_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT config_baseline_key_uk UNIQUE (tenant_id, baseline_key),
        CONSTRAINT config_baseline_key_ck CHECK (baseline_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT config_baseline_items_ck CHECK (jsonb_typeof(items) = 'array' AND jsonb_array_length(items) BETWEEN 1 AND 192),
        CONSTRAINT config_baseline_digest_ck CHECK (digest ~ '^[0-9a-f]{64}$'),
        CONSTRAINT config_baseline_text_ck CHECK (length(name) <= 200 AND length(description) <= 2000 AND version >= 1)
      )`);
    await q.query(`
      CREATE TABLE config_assignment (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        device_group     text NOT NULL,
        baseline_key     text NOT NULL,
        requested_by     text NOT NULL,
        requested_at     timestamptz NOT NULL DEFAULT now(),
        approved_by      text,
        approved_at      timestamptz,
        approved_digest  text,
        approved_version integer,
        CONSTRAINT config_assignment_group_uk UNIQUE (tenant_id, device_group),
        CONSTRAINT config_assignment_baseline_fk FOREIGN KEY (tenant_id, baseline_key)
          REFERENCES config_baseline (tenant_id, baseline_key) ON UPDATE CASCADE,
        CONSTRAINT config_assignment_group_ck CHECK (length(device_group) BETWEEN 1 AND 128),
        CONSTRAINT config_assignment_sod_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        CONSTRAINT config_assignment_approval_ck CHECK ((approved_by IS NULL) = (approved_at IS NULL)
          AND (approved_by IS NULL) = (approved_digest IS NULL)
          AND (approved_digest IS NULL OR approved_digest ~ '^[0-9a-f]{64}$'))
      )`);
    for (const t of ['config_baseline', 'config_assignment']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON config_baseline, config_assignment TO securityiq_app`);
    await q.query(`REVOKE TRUNCATE ON config_baseline, config_assignment FROM securityiq_app`);
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_config_ix ON security_event (tenant_id, device_id, event_type, occurred_at DESC)
                     WHERE event_type IN ('config_change', 'config_drift')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_config_ix`);
    await q.query(`DROP TABLE IF EXISTS config_assignment`);
    await q.query(`DROP TABLE IF EXISTS config_baseline`);
  }
}
