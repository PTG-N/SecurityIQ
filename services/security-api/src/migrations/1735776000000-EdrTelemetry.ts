import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * EDR telemetry and detection tables (P0).
 *
 * Adds D2 behaviour storage (processes, sessions) and the detection record.
 * Follows the same rules as migration 001: RLS forced, non-owner app role,
 * and no hard delete where evidence is involved.
 */
export class EdrTelemetry1735776000000 implements MigrationInterface {
  name = 'EdrTelemetry1735776000000';

  private readonly tables = ['process_event', 'session_event', 'detection'];

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE process_event (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        device_id         text NOT NULL,
        pid               int  NOT NULL,
        ppid              int,
        name              text NOT NULL,
        path              text,
        cmdline           text,
        cmdline_hash      text,
        parent_name       text,
        parent_path       text,
        parent_known      boolean NOT NULL DEFAULT true,
        user_name         text,
        uid               int,
        observed_at       timestamptz NOT NULL,
        first_observed_at timestamptz NOT NULL,
        last_observed_at  timestamptz NOT NULL,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        -- One row per (device, pid, first-seen). Re-observing a long-lived
        -- process updates last_observed_at rather than inserting a duplicate,
        -- which is what keeps a 700-process laptop from writing 700 rows an hour.
        CONSTRAINT process_event_identity_uk UNIQUE (tenant_id, device_id, pid, first_observed_at)
      )`);
    await q.query(`CREATE INDEX process_event_device_idx ON process_event(tenant_id, device_id, observed_at DESC)`);
    await q.query(`CREATE INDEX process_event_pid_idx ON process_event(tenant_id, device_id, pid)`);
    await q.query(`CREATE INDEX process_event_parent_idx ON process_event(tenant_id, device_id, ppid)`);

    await q.query(`
      CREATE TABLE session_event (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        device_id         text NOT NULL,
        user_name         text NOT NULL,
        tty               text,
        session_type      text NOT NULL DEFAULT 'local',
        remote_host       text,
        observed_at       timestamptz NOT NULL,
        first_observed_at timestamptz NOT NULL,
        last_observed_at  timestamptz NOT NULL,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT session_event_identity_uk UNIQUE (tenant_id, device_id, user_name, tty, first_observed_at)
      )`);
    await q.query(`CREATE INDEX session_event_device_idx ON session_event(tenant_id, device_id, observed_at DESC)`);

    await q.query(`
      CREATE TABLE detection (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        detection_key  text NOT NULL,
        rule_id        text NOT NULL,
        rule_version   text NOT NULL,
        name           text NOT NULL,
        device_id      text NOT NULL,
        severity       text NOT NULL,
        technique      text NOT NULL,
        mitre_technique text,
        mitre_tactic   text,
        confidence     numeric(4,3) NOT NULL,
        explanation    text NOT NULL,
        evidence       jsonb NOT NULL DEFAULT '[]',
        process_chain  jsonb,
        actionable     boolean NOT NULL DEFAULT false,
        status         text NOT NULL DEFAULT 'new',
        detected_at    timestamptz NOT NULL,
        risk_case_key  text,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detection_key_uk UNIQUE (tenant_id, detection_key),
        CONSTRAINT detection_severity_ck CHECK (severity IN ('critical','high','medium','low')),
        -- Confidence is a match strength, not a probability of compromise.
        CONSTRAINT detection_confidence_ck CHECK (confidence >= 0 AND confidence <= 1),
        -- An unexplained detection is not actionable by a human, so it is
        -- not storable either.
        CONSTRAINT detection_explained_ck CHECK (length(explanation) > 0)
      )`);
    await q.query(`CREATE INDEX detection_device_idx ON detection(tenant_id, device_id, detected_at DESC)`);
    await q.query(`CREATE INDEX detection_rule_idx ON detection(tenant_id, rule_id)`);
    await q.query(`CREATE INDEX detection_open_idx ON detection(tenant_id, status) WHERE status IN ('new','triaged','investigating')`);

    for (const table of this.tables) {
      await q.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${table}_tenant_isolation ON ${table}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      `);
      await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${table} TO securityiq_app`);
    }

    // Detections are evidence of what was observed. Retention expiry may
    // change their status; it must not erase them.
    await q.query(`REVOKE DELETE ON detection FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const table of ['detection', 'session_event', 'process_event']) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }
  }
}
