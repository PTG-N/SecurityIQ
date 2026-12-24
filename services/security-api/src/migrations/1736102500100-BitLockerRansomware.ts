import { MigrationInterface, QueryRunner } from 'typeorm';

/** Every kill-switch feature known when this migration was written (guard-core.ts FEATURES). */
const KILL_SWITCH_FEATURES = ['process_block', 'quarantine', 'isolation', 'firewall', 'device_control', 'dlp_block', 'config_enforce',
  'web_filter', 'software_changes', 'app_control', 'ransomware_guard'];

/**
 * Decision 17, SME MGT-02.1 and EPP-04 (docs/agent/BITLOCKER-RANSOMWARE.md).
 *
 * - bitlocker_recovery_key: escrowed recovery passwords, ENVELOPE ENCRYPTED
 *   (ciphertext, IV, tag, the wrapped data key and the key-encryption key
 *   reference); never plain text. One live row per (device, protector);
 *   a newer escrow supersedes the old row, which is kept.
 * - bitlocker_recovery_request: a request to view one key, its approval by
 *   a DIFFERENT person (CHECK), and the single reveal.
 * - bitlocker_settings: per tenant, auto-escrow and rotate-after-view.
 * - the agent-guard kill-switch feature CHECK gains `ransomware_guard`.
 * - a partial index on security_event for bitlocker_* events and the
 *   guard's detections.
 *
 * ADDITIVE ONLY: three new tables with FORCED row-level security, one
 * index, one WIDENED CHECK.
 */
export class BitLockerRansomware1736102500100 implements MigrationInterface {
  name = 'BitLockerRansomware1736102500100';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE bitlocker_recovery_key (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        device_id      text NOT NULL,
        volume         text NOT NULL,
        protector_id   text NOT NULL,
        ciphertext     bytea NOT NULL,
        iv             bytea NOT NULL,
        tag            bytea NOT NULL,
        wrapped_key    bytea NOT NULL,
        kek_ref        text NOT NULL,
        provider       text NOT NULL,
        escrow_key_id  text NOT NULL,
        command_id     text NOT NULL,
        escrowed_at    timestamptz NOT NULL DEFAULT now(),
        superseded_at  timestamptz,
        view_count     integer NOT NULL DEFAULT 0,
        last_viewed_at timestamptz,
        CONSTRAINT bitlocker_key_volume_ck CHECK (volume ~ '^[A-Z]:$'),
        CONSTRAINT bitlocker_key_protector_ck CHECK (protector_id ~ '^\\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\\}$'),
        CONSTRAINT bitlocker_key_provider_ck CHECK (provider IN ('local', 'keyvault')),
        CONSTRAINT bitlocker_key_sizes_ck CHECK (length(iv) = 12 AND length(tag) = 16 AND length(ciphertext) BETWEEN 1 AND 256
          AND length(wrapped_key) BETWEEN 16 AND 1024 AND view_count >= 0)
      )`);
    await q.query(`CREATE UNIQUE INDEX bitlocker_key_live_uk ON bitlocker_recovery_key (tenant_id, device_id, protector_id) WHERE superseded_at IS NULL`);
    await q.query(`CREATE INDEX bitlocker_key_device_ix ON bitlocker_recovery_key (tenant_id, device_id, escrowed_at DESC)`);
    await q.query(`
      CREATE TABLE bitlocker_recovery_request (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        device_id      text NOT NULL,
        volume         text NOT NULL,
        protector_id   text NOT NULL,
        key_id         uuid NOT NULL REFERENCES bitlocker_recovery_key(id),
        reason         text NOT NULL,
        ticket         text,
        status         text NOT NULL DEFAULT 'pending_approval',
        requested_by   text NOT NULL,
        requested_at   timestamptz NOT NULL DEFAULT now(),
        approved_by    text,
        decided_at     timestamptz,
        decision_note  text,
        revealed_at    timestamptz,
        reveal_ip      text,
        rotate_command_id text,
        CONSTRAINT bitlocker_req_status_ck CHECK (status IN ('pending_approval', 'approved', 'rejected', 'revealed', 'expired')),
        CONSTRAINT bitlocker_req_reason_ck CHECK (length(reason) BETWEEN 10 AND 2000),
        CONSTRAINT bitlocker_req_ticket_ck CHECK (ticket IS NULL OR ticket ~ '^[A-Za-z0-9._#-]{1,64}$'),
        CONSTRAINT bitlocker_req_two_people_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        CONSTRAINT bitlocker_req_reveal_ck CHECK (status <> 'revealed' OR (approved_by IS NOT NULL AND revealed_at IS NOT NULL))
      )`);
    await q.query(`CREATE INDEX bitlocker_req_ix ON bitlocker_recovery_request (tenant_id, requested_at DESC)`);
    await q.query(`
      CREATE TABLE bitlocker_settings (
        tenant_id         uuid PRIMARY KEY REFERENCES tenant(id),
        auto_escrow       boolean NOT NULL DEFAULT true,
        rotate_after_view boolean NOT NULL DEFAULT true,
        updated_by        text NOT NULL,
        updated_at        timestamptz NOT NULL DEFAULT now()
      )`);
    for (const t of ['bitlocker_recovery_key', 'bitlocker_recovery_request', 'bitlocker_settings']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_bitransom_ix ON security_event (tenant_id, event_type, device_id, occurred_at DESC)
                     WHERE event_type IN ('bitlocker_status', 'bitlocker_escrow') OR rule_id LIKE 'ransomguard.%'`);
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
    await q.query(`DROP INDEX IF EXISTS security_event_bitransom_ix`);
    await q.query(`DROP TABLE IF EXISTS bitlocker_recovery_request`);
    await q.query(`DROP TABLE IF EXISTS bitlocker_recovery_key`);
    await q.query(`DROP TABLE IF EXISTS bitlocker_settings`);
  }
}
