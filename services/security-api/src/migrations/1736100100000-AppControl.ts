import { MigrationInterface, QueryRunner } from 'typeorm';

/** Every kill-switch feature known when this migration was written (guard-core.ts FEATURES). */
const KILL_SWITCH_FEATURES = ['process_block', 'quarantine', 'isolation', 'firewall', 'device_control', 'dlp_block', 'config_enforce',
  'web_filter', 'software_changes', 'app_control'];

/**
 * Decision 17, SME EPP-01 (docs/agent/APP-CONTROL.md section 6): Windows App
 * Control managed from the console.
 *
 * - app_control_policy: typed rules (document), the compiled base and
 *   supplemental XML, and the exact `appcontrol` section text whose SHA-256
 *   APPLY_APP_CONTROL_POLICY names. config:write edits it.
 * - app_control_rollout: apply (audit or enforce) or remove for a device
 *   group. Enforce, or more than five devices, is dispatched only after a
 *   DIFFERENT person approved it: enforced here by CHECKs, not only in code.
 * - app_control_compile_seq: monotonic VersionEx source.
 * - the agent-guard kill-switch feature CHECK gains `app_control`.
 *
 * ADDITIVE ONLY: two new tables with FORCED row-level security, one
 * sequence, one partial index on security_event, one WIDENED CHECK.
 */
export class AppControl1736100100000 implements MigrationInterface {
  name = 'AppControl1736100100000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`CREATE SEQUENCE app_control_compile_seq START 1`);
    await q.query(`GRANT USAGE, SELECT ON SEQUENCE app_control_compile_seq TO securityiq_app`);
    await q.query(`
      CREATE TABLE app_control_policy (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        policy_key       text NOT NULL,
        name             text NOT NULL,
        description      text NOT NULL DEFAULT '',
        mode             text NOT NULL,
        document         jsonb NOT NULL,
        policy_version   text NOT NULL,
        base_xml         text NOT NULL,
        supplemental_xml text NOT NULL DEFAULT '',
        section_text     text NOT NULL,
        section_sha256   text NOT NULL,
        version          integer NOT NULL DEFAULT 1,
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        updated_by       text NOT NULL,
        updated_at       timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT app_control_policy_key_uk UNIQUE (tenant_id, policy_key),
        CONSTRAINT app_control_policy_key_ck CHECK (policy_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT app_control_policy_mode_ck CHECK (mode IN ('audit', 'enforce')),
        CONSTRAINT app_control_policy_sha_ck CHECK (section_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT app_control_policy_version_ck CHECK (policy_version ~ '^[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}$'),
        CONSTRAINT app_control_policy_size_ck CHECK (length(section_text) <= 204800 AND length(name) <= 200
          AND length(description) <= 2000 AND version >= 1)
      )`);
    await q.query(`
      CREATE TABLE app_control_rollout (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        action                text NOT NULL,
        mode                  text,
        policy_key            text,
        policy_version        integer,
        device_group          text,
        section_text          text,
        section_sha256        text,
        target_devices        integer NOT NULL,
        status                text NOT NULL,
        reason                text NOT NULL DEFAULT '',
        requested_by          text NOT NULL,
        requested_at          timestamptz NOT NULL DEFAULT now(),
        approved_by           text,
        decided_by            text,
        decided_at            timestamptz,
        decision_note         text,
        agent_policy_version  text,
        dispatched_at         timestamptz,
        dispatch_summary      jsonb,
        CONSTRAINT app_control_rollout_action_ck CHECK (action IN ('apply', 'remove')),
        CONSTRAINT app_control_rollout_status_ck CHECK (status IN ('pending_approval', 'rejected', 'dispatched')),
        CONSTRAINT app_control_rollout_apply_ck CHECK ((action = 'apply') = (section_sha256 IS NOT NULL AND section_text IS NOT NULL
          AND policy_key IS NOT NULL AND mode IN ('audit', 'enforce'))),
        CONSTRAINT app_control_rollout_mode_ck CHECK (mode IS NULL OR mode IN ('audit', 'enforce')),
        CONSTRAINT app_control_rollout_sha_ck CHECK (section_sha256 IS NULL OR section_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT app_control_rollout_group_ck CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        -- Separation of duties: the approver is never the requester ...
        CONSTRAINT app_control_rollout_sod_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        -- ... and enforce mode, or more than five devices, is never dispatched without one.
        CONSTRAINT app_control_rollout_two_person_ck CHECK (status <> 'dispatched' OR approved_by IS NOT NULL
          OR (target_devices <= 5 AND coalesce(mode, '') <> 'enforce')),
        CONSTRAINT app_control_rollout_size_ck CHECK (target_devices >= 0 AND length(reason) <= 2000
          AND coalesce(length(decision_note), 0) <= 2000 AND coalesce(length(section_text), 0) <= 204800)
      )`);
    await q.query(`CREATE INDEX app_control_rollout_group_ix ON app_control_rollout (tenant_id, device_group, requested_at DESC)`);
    for (const t of ['app_control_policy', 'app_control_rollout']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_app_control_ix ON security_event (tenant_id, event_type, device_id, occurred_at DESC)
                     WHERE event_type IN ('app_control_event', 'app_control_status')`);
    // Kill switch feature: widen from the constraint's current values.
    const rows = await q.query(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = to_regclass('public.agent_guard_kill_switch') AND conname = 'agent_guard_kill_switch_feature_ck'`);
    if (rows?.length) {
      const current = [...String(rows[0].def).matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
      const values = [...new Set([...current, ...KILL_SWITCH_FEATURES])];
      for (const v of values) if (!/^[a-z_]+$/.test(v)) throw new Error(`bad feature ${v}`);
      await q.query(`ALTER TABLE agent_guard_kill_switch DROP CONSTRAINT agent_guard_kill_switch_feature_ck`);
      await q.query(`ALTER TABLE agent_guard_kill_switch ADD CONSTRAINT agent_guard_kill_switch_feature_ck CHECK (feature IN (${
        values.map((v) => `'${v}'`).join(', ')}))`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_app_control_ix`);
    await q.query(`DROP TABLE IF EXISTS app_control_rollout`);
    await q.query(`DROP TABLE IF EXISTS app_control_policy`);
    await q.query(`DROP SEQUENCE IF EXISTS app_control_compile_seq`);
  }
}
