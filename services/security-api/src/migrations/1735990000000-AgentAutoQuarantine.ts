import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 10: automatic quarantine on detection.
 *
 * The agent quarantines a detected file by itself (policy
 * `prevent.auto_quarantine`) and reports it as a `response_action` event
 * with `automatic: true` and `command_id` `auto-<quarantine id>`
 * (docs/agent/CONTRACTS.md "Automatic response actions"). The event is
 * stored in `security_event` like every other; this table keeps one row per
 * automatic action as well, so the console can list "auto-quarantined" files
 * per device (file, hash, detection) and RESTORE_FILE can be issued against
 * the quarantine id the device reported.
 *
 * - `outcome`: `quarantined` (with its `quarantine_id`) or `failed` (the
 *   agent refused; `error` says why, nothing was moved).
 * - Unique per (tenant, event_key): the spool re-sends at least once. Unique
 *   per (tenant, device, quarantine_id): one row per quarantined item.
 * - Whether the item was restored is NOT stored here: it is the RESTORE_FILE
 *   command for that quarantineId (agent_command), so the table is
 *   insert-only for the app.
 *
 * ADDITIVE ONLY: one new table. FORCED row-level security; SELECT and INSERT
 * only for the app (no UPDATE, DELETE or TRUNCATE).
 */
export class AgentAutoQuarantine1735990000000 implements MigrationInterface {
  name = 'AgentAutoQuarantine1735990000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_auto_quarantine (
        id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        device_id            text NOT NULL,
        event_key            text NOT NULL,
        outcome              text NOT NULL,
        quarantine_id        text,
        file_path            text,
        file_hash            text,
        file_size            bigint,
        detection            text,
        detection_severity   text,
        detected_by          text,
        detection_event_key  text,
        error                text,
        hostname             text,
        occurred_at          timestamptz NOT NULL,
        received_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_auto_quarantine_event_uk UNIQUE (tenant_id, event_key),
        CONSTRAINT agent_auto_quarantine_item_uk UNIQUE (tenant_id, device_id, quarantine_id),
        CONSTRAINT agent_auto_quarantine_outcome_ck CHECK (outcome IN ('quarantined', 'failed')),
        CONSTRAINT agent_auto_quarantine_id_ck CHECK (
          (outcome = 'quarantined') = (quarantine_id IS NOT NULL)
          AND (quarantine_id IS NULL OR quarantine_id ~ '^[a-z0-9][a-z0-9._-]{0,127}$')),
        CONSTRAINT agent_auto_quarantine_hash_ck CHECK (file_hash IS NULL OR file_hash ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_auto_quarantine_severity_ck CHECK (
          detection_severity IS NULL OR detection_severity IN ('critical', 'high', 'medium', 'low', 'info')),
        CONSTRAINT agent_auto_quarantine_size_ck CHECK (file_size IS NULL OR file_size >= 0),
        CONSTRAINT agent_auto_quarantine_text_ck CHECK (
          length(device_id) <= 256 AND length(event_key) <= 256 AND coalesce(length(file_path), 0) <= 32768
          AND coalesce(length(detection), 0) <= 256 AND coalesce(length(detected_by), 0) <= 64
          AND coalesce(length(detection_event_key), 0) <= 256 AND coalesce(length(error), 0) <= 4096
          AND coalesce(length(hostname), 0) <= 256)
      )`);
    await q.query(`CREATE INDEX agent_auto_quarantine_device_ix ON agent_auto_quarantine (tenant_id, device_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX agent_auto_quarantine_tenant_ix ON agent_auto_quarantine (tenant_id, occurred_at DESC)`);
    // The restore state is read from agent_command by quarantineId.
    await q.query(`
      CREATE INDEX agent_command_restore_file_ix ON agent_command (tenant_id, device_id, (params ->> 'quarantineId'))
        WHERE type = 'RESTORE_FILE'`);

    await q.query(`ALTER TABLE agent_auto_quarantine ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_auto_quarantine FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_auto_quarantine_tenant_isolation ON agent_auto_quarantine
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT ON agent_auto_quarantine TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE, TRUNCATE ON agent_auto_quarantine FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS agent_command_restore_file_ix`);
    await q.query(`DROP TABLE IF EXISTS agent_auto_quarantine`);
  }
}
