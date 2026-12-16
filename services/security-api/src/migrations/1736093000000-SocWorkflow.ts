import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 15, soc lane (docs/agent/scope/soc.md): alert workflow,
 * incidents, threat intelligence, IOC matching.
 *
 * ADDITIVE ONLY: new tables, every one tenant-scoped with FORCED row-level
 * security. The incident trail (`incident_event`) and IOC matches are
 * evidence: the app role may insert and read them, never update or delete.
 */
const TABLES: Array<[string, string]> = [
  ['soc_pipeline_cursor', 'SELECT, INSERT, UPDATE'],
  ['soc_alert_generation', 'SELECT, INSERT, UPDATE'],
  ['soc_alert_suppressed', 'SELECT, INSERT, UPDATE'],
  ['soc_vuln_alert_policy', 'SELECT, INSERT, UPDATE'],
  ['incident', 'SELECT, INSERT, UPDATE'],
  ['incident_alert', 'SELECT, INSERT, UPDATE'],
  ['incident_note', 'SELECT, INSERT'],
  ['incident_event', 'SELECT, INSERT'],
  ['ti_feed', 'SELECT, INSERT, UPDATE'],
  ['ti_feed_import', 'SELECT, INSERT, UPDATE'],
  ['ti_bundle_key', 'SELECT, INSERT, UPDATE'],
  ['ti_threat_actor', 'SELECT, INSERT, UPDATE'],
  ['ti_campaign', 'SELECT, INSERT, UPDATE'],
  ['ti_indicator', 'SELECT, INSERT, UPDATE'],
  ['ti_tlp_clearance', 'SELECT, INSERT, UPDATE'],
  ['ti_match', 'SELECT, INSERT'],
  ['ti_retro_hunt', 'SELECT, INSERT, UPDATE'],
];

export class SocWorkflow1736093000000 implements MigrationInterface {
  name = 'SocWorkflow1736093000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE soc_pipeline_cursor (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        pipeline    text NOT NULL,
        cursor_at   timestamptz NOT NULL,
        last_run_at timestamptz NOT NULL DEFAULT now(),
        last_error  text,
        processed   bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, pipeline),
        CONSTRAINT soc_pipeline_cursor_ck CHECK (pipeline IN ('events', 'vuln'))
      )`);

    await q.query(`
      CREATE TABLE soc_alert_generation (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        scope       text NOT NULL,
        scope_key   text NOT NULL DEFAULT '',
        enabled     boolean NOT NULL,
        reason      text NOT NULL,
        changed_by  text NOT NULL,
        changed_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, scope, scope_key),
        CONSTRAINT soc_alert_generation_scope_ck CHECK (scope IN ('all', 'rule')),
        CONSTRAINT soc_alert_generation_key_ck CHECK ((scope = 'all' AND scope_key = '') OR (scope = 'rule' AND length(scope_key) BETWEEN 1 AND 200)),
        CONSTRAINT soc_alert_generation_reason_ck CHECK (length(reason) BETWEEN 10 AND 500)
      )`);

    await q.query(`
      CREATE TABLE soc_alert_suppressed (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        alert_key     text NOT NULL,
        title         text NOT NULL,
        severity      text NOT NULL,
        rule_id       text,
        device_id     text,
        suppressed_by text NOT NULL,
        first_seen_at timestamptz NOT NULL,
        last_seen_at  timestamptz NOT NULL,
        occurrences   integer NOT NULL DEFAULT 1,
        CONSTRAINT soc_alert_suppressed_uk UNIQUE (tenant_id, alert_key)
      )`);
    await q.query(`CREATE INDEX soc_alert_suppressed_time_ix ON soc_alert_suppressed (tenant_id, last_seen_at DESC)`);

    await q.query(`
      CREATE TABLE soc_vuln_alert_policy (
        tenant_id    uuid PRIMARY KEY REFERENCES tenant(id),
        enabled      boolean NOT NULL DEFAULT false,
        min_severity text NOT NULL DEFAULT 'critical',
        kev_always   boolean NOT NULL DEFAULT true,
        min_cvss     numeric(3,1),
        version      integer NOT NULL DEFAULT 1,
        updated_by   text NOT NULL,
        updated_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT soc_vuln_alert_policy_sev_ck CHECK (min_severity IN ('critical', 'high', 'medium', 'low')),
        CONSTRAINT soc_vuln_alert_policy_cvss_ck CHECK (min_cvss IS NULL OR (min_cvss >= 0 AND min_cvss <= 10))
      )`);

    await q.query(`
      CREATE TABLE incident (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        incident_key    text NOT NULL,
        title           text NOT NULL,
        description     text,
        severity        text NOT NULL,
        status          text NOT NULL DEFAULT 'new',
        assigned_to     text,
        tags            text[] NOT NULL DEFAULT '{}',
        created_by      text NOT NULL,
        first_alert_at  timestamptz,
        acknowledged_at timestamptz,
        contained_at    timestamptz,
        resolved_at     timestamptz,
        closed_at       timestamptz,
        resolution      text,
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT incident_key_uk UNIQUE (tenant_id, incident_key),
        CONSTRAINT incident_key_ck CHECK (incident_key ~ '^INC-[0-9]{8}-[0-9A-F]{6}$'),
        CONSTRAINT incident_severity_ck CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        CONSTRAINT incident_status_ck CHECK (status IN ('new', 'investigating', 'contained', 'resolved', 'closed')),
        CONSTRAINT incident_size_ck CHECK (length(title) BETWEEN 3 AND 200 AND coalesce(length(description), 0) <= 4000
          AND cardinality(tags) <= 20)
      )`);
    await q.query(`CREATE INDEX incident_status_ix ON incident (tenant_id, status, created_at DESC)`);

    await q.query(`
      CREATE TABLE incident_alert (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        incident_id uuid NOT NULL REFERENCES incident(id),
        alert_id    uuid NOT NULL REFERENCES alert(id),
        added_by    text NOT NULL,
        added_at    timestamptz NOT NULL DEFAULT now(),
        removed_by  text,
        removed_at  timestamptz,
        PRIMARY KEY (incident_id, alert_id)
      )`);
    await q.query(`CREATE INDEX incident_alert_alert_ix ON incident_alert (tenant_id, alert_id)`);

    await q.query(`
      CREATE TABLE incident_note (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        incident_id uuid NOT NULL REFERENCES incident(id),
        author      text NOT NULL,
        body        text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT incident_note_body_ck CHECK (length(body) BETWEEN 1 AND 8000)
      )`);
    await q.query(`CREATE INDEX incident_note_ix ON incident_note (tenant_id, incident_id, created_at)`);

    await q.query(`
      CREATE TABLE incident_event (
        id          bigserial PRIMARY KEY,
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        incident_id uuid NOT NULL REFERENCES incident(id),
        actor       text NOT NULL,
        action      text NOT NULL,
        detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
        at          timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX incident_event_ix ON incident_event (tenant_id, incident_id, id)`);

    // ── Threat intelligence ──────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE ti_feed (
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        feed_id           text NOT NULL,
        name              text NOT NULL,
        kind              text NOT NULL,
        format            text,
        url               text,
        interval_hours    integer,
        last_attempt_at   timestamptz,
        last_success_at   timestamptz,
        last_status       text,
        last_error        text,
        last_import_id    bigint,
        PRIMARY KEY (tenant_id, feed_id),
        CONSTRAINT ti_feed_id_ck CHECK (feed_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT ti_feed_kind_ck CHECK (kind IN ('online', 'bundle', 'manual')),
        CONSTRAINT ti_feed_format_ck CHECK (format IS NULL OR format IN ('csv', 'plain', 'stix2'))
      )`);

    await q.query(`
      CREATE TABLE ti_feed_import (
        id           bigserial PRIMARY KEY,
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        feed_id      text NOT NULL,
        mode         text NOT NULL,
        source       text NOT NULL,
        status       text NOT NULL,
        triggered_by text NOT NULL,
        started_at   timestamptz NOT NULL DEFAULT now(),
        finished_at  timestamptz,
        files        jsonb NOT NULL DEFAULT '[]'::jsonb,
        records      integer NOT NULL DEFAULT 0,
        added        integer NOT NULL DEFAULT 0,
        updated      integer NOT NULL DEFAULT 0,
        expired      integer NOT NULL DEFAULT 0,
        rejected     integer NOT NULL DEFAULT 0,
        error        text,
        CONSTRAINT ti_feed_import_mode_ck CHECK (mode IN ('online', 'bundle')),
        CONSTRAINT ti_feed_import_status_ck CHECK (status IN ('running', 'succeeded', 'failed'))
      )`);
    await q.query(`CREATE INDEX ti_feed_import_ix ON ti_feed_import (tenant_id, feed_id, id DESC)`);

    await q.query(`
      CREATE TABLE ti_bundle_key (
        tenant_id  uuid NOT NULL REFERENCES tenant(id),
        key_id     text NOT NULL,
        public_key text NOT NULL,
        label      text NOT NULL,
        added_by   text NOT NULL,
        added_at   timestamptz NOT NULL DEFAULT now(),
        revoked_at timestamptz,
        PRIMARY KEY (tenant_id, key_id),
        CONSTRAINT ti_bundle_key_id_ck CHECK (key_id ~ '^[0-9a-f]{16}$')
      )`);

    await q.query(`
      CREATE TABLE ti_threat_actor (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        name        text NOT NULL,
        aliases     text[] NOT NULL DEFAULT '{}',
        description text,
        motivation  text,
        sophistication text,
        tlp         text NOT NULL DEFAULT 'amber',
        source      text NOT NULL,
        external_id text,
        provenance  jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_by  text NOT NULL,
        first_seen  timestamptz,
        last_seen   timestamptz,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_threat_actor_uk UNIQUE (tenant_id, source, name),
        CONSTRAINT ti_threat_actor_tlp_ck CHECK (tlp IN ('clear', 'green', 'amber', 'amber+strict', 'red')),
        CONSTRAINT ti_threat_actor_size_ck CHECK (length(name) BETWEEN 2 AND 200 AND coalesce(length(description), 0) <= 4000)
      )`);

    await q.query(`
      CREATE TABLE ti_campaign (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        name        text NOT NULL,
        aliases     text[] NOT NULL DEFAULT '{}',
        description text,
        objective   text,
        actor_id    uuid REFERENCES ti_threat_actor(id),
        tlp         text NOT NULL DEFAULT 'amber',
        source      text NOT NULL,
        external_id text,
        provenance  jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_by  text NOT NULL,
        first_seen  timestamptz,
        last_seen   timestamptz,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_campaign_uk UNIQUE (tenant_id, source, name),
        CONSTRAINT ti_campaign_tlp_ck CHECK (tlp IN ('clear', 'green', 'amber', 'amber+strict', 'red')),
        CONSTRAINT ti_campaign_size_ck CHECK (length(name) BETWEEN 2 AND 200 AND coalesce(length(description), 0) <= 4000)
      )`);

    await q.query(`
      CREATE TABLE ti_indicator (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        type        text NOT NULL,
        value       text NOT NULL,
        confidence  integer NOT NULL,
        severity    text NOT NULL,
        tlp         text NOT NULL,
        source      text NOT NULL,
        source_ref  text,
        description text,
        tags        text[] NOT NULL DEFAULT '{}',
        campaign_id uuid REFERENCES ti_campaign(id),
        actor_id    uuid REFERENCES ti_threat_actor(id),
        provenance  jsonb NOT NULL DEFAULT '{}'::jsonb,
        first_seen  timestamptz NOT NULL DEFAULT now(),
        last_seen   timestamptz NOT NULL DEFAULT now(),
        valid_until timestamptz,
        active      boolean NOT NULL DEFAULT true,
        revoked_at  timestamptz,
        revoked_by  text,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_indicator_uk UNIQUE (tenant_id, type, value, source),
        CONSTRAINT ti_indicator_type_ck CHECK (type IN ('sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url')),
        CONSTRAINT ti_indicator_conf_ck CHECK (confidence BETWEEN 0 AND 100),
        CONSTRAINT ti_indicator_sev_ck CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        CONSTRAINT ti_indicator_tlp_ck CHECK (tlp IN ('clear', 'green', 'amber', 'amber+strict', 'red')),
        CONSTRAINT ti_indicator_size_ck CHECK (length(value) BETWEEN 1 AND 2048 AND coalesce(length(description), 0) <= 2000
          AND cardinality(tags) <= 20)
      )`);
    await q.query(`CREATE INDEX ti_indicator_match_ix ON ti_indicator (tenant_id, type, value) WHERE active`);
    await q.query(`CREATE INDEX ti_indicator_source_ix ON ti_indicator (tenant_id, source, active)`);

    await q.query(`
      CREATE TABLE ti_tlp_clearance (
        tenant_id  uuid PRIMARY KEY REFERENCES tenant(id),
        max_tlp    text NOT NULL,
        reason     text NOT NULL,
        updated_by text NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_tlp_clearance_ck CHECK (max_tlp IN ('clear', 'green', 'amber', 'amber+strict', 'red'))
      )`);

    await q.query(`
      CREATE TABLE ti_retro_hunt (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        requested_by text NOT NULL,
        requested_at timestamptz NOT NULL DEFAULT now(),
        finished_at  timestamptz,
        status       text NOT NULL,
        lookback_days integer NOT NULL,
        hashes       integer NOT NULL,
        events_matched integer NOT NULL DEFAULT 0,
        devices      integer NOT NULL DEFAULT 0,
        new_matches  integer NOT NULL DEFAULT 0,
        error        text,
        params       jsonb NOT NULL DEFAULT '{}'::jsonb,
        CONSTRAINT ti_retro_hunt_status_ck CHECK (status IN ('running', 'succeeded', 'failed')),
        CONSTRAINT ti_retro_hunt_days_ck CHECK (lookback_days BETWEEN 1 AND 90)
      )`);
    await q.query(`CREATE INDEX ti_retro_hunt_ix ON ti_retro_hunt (tenant_id, requested_at DESC)`);

    await q.query(`
      CREATE TABLE ti_match (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        indicator_id  uuid NOT NULL REFERENCES ti_indicator(id),
        event_id      uuid NOT NULL,
        event_key     text NOT NULL,
        event_type    text NOT NULL,
        device_id     text,
        matched_field text NOT NULL,
        matched_value text NOT NULL,
        occurred_at   timestamptz NOT NULL,
        matched_at    timestamptz NOT NULL DEFAULT now(),
        mode          text NOT NULL,
        hunt_id       uuid REFERENCES ti_retro_hunt(id),
        detection_key text,
        CONSTRAINT ti_match_uk UNIQUE (tenant_id, indicator_id, event_id),
        CONSTRAINT ti_match_mode_ck CHECK (mode IN ('live', 'retro')),
        CONSTRAINT ti_match_field_ck CHECK (matched_field IN ('file_hash', 'destination_ip', 'source_ip', 'domain', 'url'))
      )`);
    await q.query(`CREATE INDEX ti_match_time_ix ON ti_match (tenant_id, matched_at DESC)`);
    await q.query(`CREATE INDEX ti_match_device_ix ON ti_match (tenant_id, device_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX ti_match_indicator_ix ON ti_match (tenant_id, indicator_id)`);

    // Supports retro-hunts and reputation sightings over agent file hashes.
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_file_hash_ix ON security_event (tenant_id, file_hash) WHERE file_hash IS NOT NULL`);
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_received_ix ON security_event (tenant_id, received_at)`);

    for (const [t, grants] of TABLES) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT ${grants} ON ${t} TO securityiq_app`);
      await q.query(`REVOKE TRUNCATE ON ${t} FROM securityiq_app`);
    }
    for (const s of ['incident_event_id_seq', 'ti_feed_import_id_seq']) {
      await q.query(`GRANT USAGE, SELECT ON SEQUENCE ${s} TO securityiq_app`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const [t] of [...TABLES].reverse()) await q.query(`DROP TABLE IF EXISTS ${t} CASCADE`);
    await q.query(`DROP INDEX IF EXISTS security_event_file_hash_ix`);
    await q.query(`DROP INDEX IF EXISTS security_event_received_ix`);
  }
}
