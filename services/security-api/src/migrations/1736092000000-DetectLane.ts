import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 15, detect lane (docs/agent/scope/detect.md): on-demand AV scans,
 * the approved scan-location list, server-side upload scans, versioned
 * telemetry profiles and their activations, and live-query runs.
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security, and
 * agent_command.status widened with `cancelled` (a queued command withdrawn
 * before delivery; delivery takes only `queued` rows). Every value valid
 * before stays valid. Requests, profiles and activations are records: no
 * DELETE is granted on them (scan locations may be removed).
 */
export class DetectLane1736092000000 implements MigrationInterface {
  name = 'DetectLane1736092000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE detect_scan_location (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        location_id  text NOT NULL,
        label        text NOT NULL,
        platform     text NOT NULL,
        path         text NOT NULL,
        created_by   text NOT NULL,
        created_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_scan_location_uk UNIQUE (tenant_id, location_id),
        CONSTRAINT detect_scan_location_ck CHECK (location_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'
          AND platform IN ('windows', 'linux', 'darwin') AND length(label) BETWEEN 1 AND 128 AND length(path) BETWEEN 1 AND 1024)
      )`);
    await q.query(`
      CREATE TABLE detect_av_scan (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        scan_key      text NOT NULL,
        device_id     text NOT NULL,
        kind          text NOT NULL,
        location_ids  text[] NOT NULL DEFAULT '{}',
        command_ids   uuid[] NOT NULL DEFAULT '{}',
        requested_by  text NOT NULL,
        reason        text NOT NULL,
        source        text NOT NULL DEFAULT 'av',
        cancelled_at  timestamptz,
        cancelled_by  text,
        created_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_av_scan_uk UNIQUE (tenant_id, scan_key),
        CONSTRAINT detect_av_scan_ck CHECK (kind IN ('quick', 'full', 'custom') AND source IN ('av', 'malware', 'agent_job')
          AND length(reason) BETWEEN 1 AND 500)
      )`);
    await q.query(`CREATE INDEX detect_av_scan_device_ix ON detect_av_scan (tenant_id, device_id, created_at DESC)`);
    await q.query(`
      CREATE TABLE detect_upload_scan (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        run_key       text NOT NULL,
        status        text NOT NULL,
        reason        text,
        versions      text[] NOT NULL DEFAULT '{}',
        files         jsonb NOT NULL DEFAULT '[]',
        requested_by  text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_upload_scan_uk UNIQUE (tenant_id, run_key),
        CONSTRAINT detect_upload_scan_ck CHECK (status IN ('completed', 'unavailable', 'failed'))
      )`);
    await q.query(`
      CREATE TABLE detect_telemetry_profile (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        version       integer NOT NULL,
        name          text NOT NULL,
        description   text,
        document      jsonb NOT NULL,
        sha256        text NOT NULL,
        signature     text NOT NULL,
        created_by    text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_telemetry_profile_uk UNIQUE (tenant_id, version),
        CONSTRAINT detect_telemetry_profile_ck CHECK (version > 0 AND sha256 ~ '^[0-9a-f]{64}$' AND length(name) BETWEEN 1 AND 128)
      )`);
    await q.query(`
      CREATE TABLE detect_telemetry_activation (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        profile_version integer NOT NULL,
        device_group    text,
        policy_version  bigint NOT NULL,
        reason          text NOT NULL,
        activated_by    text NOT NULL,
        refresh_commands integer NOT NULL DEFAULT 0,
        activated_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_telemetry_activation_profile_fk FOREIGN KEY (tenant_id, profile_version)
          REFERENCES detect_telemetry_profile (tenant_id, version)
      )`);
    await q.query(`CREATE INDEX detect_telemetry_activation_ix ON detect_telemetry_activation (tenant_id, device_group, activated_at DESC)`);
    await q.query(`
      CREATE TABLE detect_live_query_run (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        run_key       text NOT NULL,
        device_id     text NOT NULL,
        query_id      text NOT NULL,
        filters       jsonb NOT NULL DEFAULT '{}',
        command_id    uuid NOT NULL,
        requested_by  text NOT NULL,
        reason        text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detect_live_query_run_uk UNIQUE (tenant_id, run_key),
        CONSTRAINT detect_live_query_run_ck CHECK (query_id ~ '^[a-z][a-z0-9_]{0,63}$' AND length(reason) BETWEEN 1 AND 500)
      )`);
    await q.query(`CREATE INDEX detect_live_query_run_ix ON detect_live_query_run (tenant_id, created_at DESC)`);

    const records = ['detect_av_scan', 'detect_upload_scan', 'detect_telemetry_profile', 'detect_telemetry_activation', 'detect_live_query_run'];
    for (const t of [...records, 'detect_scan_location']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    for (const t of records) {
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON detect_scan_location TO securityiq_app`);

    // A queued command may be withdrawn before delivery (cancel).
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_status_ck`);
    await q.query(`ALTER TABLE agent_command ADD CONSTRAINT agent_command_status_ck CHECK (status IN
      ('queued','delivered','accepted','succeeded','failed','rejected','unsupported','expired','cancelled'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_status_ck`);
    await q.query(`ALTER TABLE agent_command ADD CONSTRAINT agent_command_status_ck CHECK (status IN
      ('queued','delivered','accepted','succeeded','failed','rejected','unsupported','expired'))`);
    for (const t of ['detect_live_query_run', 'detect_telemetry_activation', 'detect_telemetry_profile', 'detect_upload_scan',
      'detect_av_scan', 'detect_scan_location']) await q.query(`DROP TABLE IF EXISTS ${t}`);
  }
}
