import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F1): device control (docs/agent/DEVICE-CONTROL.md).
 *
 * - device_control_policy: the tenant's base `devicecontrol` policy (scope
 *   '') and per-device-group overrides (scope = group). The control plane
 *   composes them into each group's signed agent policy on publish.
 * - security_event index for the device events the console reads (devices
 *   seen, blocks).
 *
 * ADDITIVE ONLY: one new table with FORCED row-level security, one index.
 */
export class DeviceControl1736050000000 implements MigrationInterface {
  name = 'DeviceControl1736050000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE device_control_policy (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        scope       text NOT NULL DEFAULT '',
        policy      jsonb NOT NULL DEFAULT '{}',
        updated_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT device_control_policy_scope_uk UNIQUE (tenant_id, scope),
        CONSTRAINT device_control_policy_scope_ck CHECK (scope = '' OR scope ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
        CONSTRAINT device_control_policy_object_ck CHECK (jsonb_typeof(policy) = 'object'),
        CONSTRAINT device_control_policy_size_ck CHECK (octet_length(policy::text) <= 262144)
      )`);
    await q.query(`ALTER TABLE device_control_policy ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE device_control_policy FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY device_control_policy_tenant_isolation ON device_control_policy
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON device_control_policy TO securityiq_app`);
    await q.query(`REVOKE TRUNCATE ON device_control_policy FROM securityiq_app`);
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_device_control_ix ON security_event (tenant_id, event_type, occurred_at DESC)
                     WHERE event_type IN ('device_connect', 'device_blocked', 'device_disconnect')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_device_control_ix`);
    await q.query(`DROP TABLE IF EXISTS device_control_policy`);
  }
}
