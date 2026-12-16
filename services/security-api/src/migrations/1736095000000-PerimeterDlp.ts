import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 15 (docs/agent/scope/netdata.md): perimeter and data-protection
 * configuration that compiles into signed agent policy sections.
 *
 * - perimeter_rule: web-gateway and DNS-security rules (domain, host-only
 *   URL, category; allow or block) -> the `webfilter` section's lists.
 * - perimeter_fw_rule: ordered network-security rules -> a `firewall`
 *   section, applied through the existing host-firewall rollout.
 * - dlp_detector: typed DLP detectors (builtin, keywords, bounded regex).
 * - dlp_settings: one row per tenant: watched folders, limits, removable
 *   media action.
 * - dlp_rollout: APPLY_DLP_POLICY / REMOVE_DLP_POLICY for a device group;
 *   more than one device is dispatched only after a DIFFERENT person
 *   approved it (CHECKs, as firewall_rollout).
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security. DELETE is
 * granted on the three rule tables (configuration, audited in audit_log);
 * never on dlp_settings or dlp_rollout. An index for the dlp_match and
 * netdetect detection queries.
 */
export class PerimeterDlp1736095000000 implements MigrationInterface {
  name = 'PerimeterDlp1736095000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE perimeter_rule (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        surface     text NOT NULL,
        rule_key    text NOT NULL,
        kind        text NOT NULL,
        value       text NOT NULL,
        action      text NOT NULL,
        enabled     boolean NOT NULL DEFAULT true,
        note        text NOT NULL DEFAULT '',
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_by  text NOT NULL,
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT perimeter_rule_key_uk UNIQUE (tenant_id, surface, rule_key),
        CONSTRAINT perimeter_rule_surface_ck CHECK (surface IN ('web', 'dns')),
        CONSTRAINT perimeter_rule_kind_ck CHECK (kind IN ('domain', 'url', 'category') AND (surface = 'web' OR kind <> 'url')),
        CONSTRAINT perimeter_rule_action_ck CHECK (action IN ('allow', 'block') AND (kind <> 'category' OR action = 'block')),
        CONSTRAINT perimeter_rule_key_ck CHECK (rule_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT perimeter_rule_size_ck CHECK (length(value) BETWEEN 1 AND 253 AND length(note) <= 500)
      )`);
    await q.query(`
      CREATE TABLE perimeter_fw_rule (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        rule_key         text NOT NULL,
        name             text NOT NULL DEFAULT '',
        position         integer NOT NULL DEFAULT 1000,
        direction        text NOT NULL,
        action           text NOT NULL,
        protocol         text NOT NULL DEFAULT 'any',
        local_ports      text[] NOT NULL DEFAULT '{}',
        remote_ports     text[] NOT NULL DEFAULT '{}',
        remote_addresses text[] NOT NULL DEFAULT '{}',
        enabled          boolean NOT NULL DEFAULT true,
        note             text NOT NULL DEFAULT '',
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        updated_by       text NOT NULL,
        updated_at       timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT perimeter_fw_rule_key_uk UNIQUE (tenant_id, rule_key),
        CONSTRAINT perimeter_fw_rule_key_ck CHECK (rule_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$' AND rule_key <> 'default_inbound'),
        CONSTRAINT perimeter_fw_rule_dir_ck CHECK (direction IN ('inbound', 'outbound') AND action IN ('allow', 'block')
          AND protocol IN ('any', 'tcp', 'udp', 'icmp', 'icmpv6')),
        CONSTRAINT perimeter_fw_rule_size_ck CHECK (position BETWEEN 0 AND 100000 AND length(name) <= 128 AND length(note) <= 500
          AND cardinality(local_ports) <= 32 AND cardinality(remote_ports) <= 32 AND cardinality(remote_addresses) <= 256)
      )`);
    await q.query(`
      CREATE TABLE dlp_detector (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        detector_key   text NOT NULL,
        name           text NOT NULL DEFAULT '',
        kind           text NOT NULL,
        builtin        text,
        keywords       text[],
        pattern        text,
        case_sensitive boolean NOT NULL DEFAULT false,
        min_matches    integer NOT NULL DEFAULT 1,
        severity       text NOT NULL DEFAULT 'medium',
        enabled        boolean NOT NULL DEFAULT true,
        created_by     text NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_by     text NOT NULL,
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT dlp_detector_key_uk UNIQUE (tenant_id, detector_key),
        CONSTRAINT dlp_detector_key_ck CHECK (detector_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT dlp_detector_kind_ck CHECK (
          (kind = 'builtin' AND builtin IN ('card_number', 'aadhaar', 'pan_india', 'iban', 'email', 'secret_key') AND keywords IS NULL AND pattern IS NULL)
          OR (kind = 'keywords' AND builtin IS NULL AND pattern IS NULL AND cardinality(keywords) BETWEEN 1 AND 256)
          OR (kind = 'regex' AND builtin IS NULL AND keywords IS NULL AND length(pattern) BETWEEN 1 AND 512)),
        CONSTRAINT dlp_detector_values_ck CHECK (min_matches BETWEEN 1 AND 1000 AND severity IN ('low', 'medium', 'high', 'critical')
          AND length(name) <= 128)
      )`);
    await q.query(`
      CREATE TABLE dlp_settings (
        tenant_id             uuid PRIMARY KEY REFERENCES tenant(id),
        enabled               boolean NOT NULL DEFAULT false,
        watched_folders       text[] NOT NULL DEFAULT '{}',
        extensions            text[] NOT NULL DEFAULT '{}',
        max_file_bytes        integer NOT NULL DEFAULT 10485760,
        max_files_per_minute  integer NOT NULL DEFAULT 120,
        removable_enabled     boolean NOT NULL DEFAULT true,
        removable_action      text NOT NULL DEFAULT 'audit',
        updated_by            text NOT NULL,
        updated_at            timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT dlp_settings_values_ck CHECK (removable_action IN ('audit', 'block') AND max_file_bytes BETWEEN 1024 AND 52428800
          AND max_files_per_minute BETWEEN 1 AND 1200 AND cardinality(watched_folders) <= 32 AND cardinality(extensions) <= 64)
      )`);
    await q.query(`
      CREATE TABLE dlp_rollout (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        action                text NOT NULL,
        device_group          text,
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
        dispatched_at         timestamptz,
        dispatch_summary      jsonb,
        CONSTRAINT dlp_rollout_action_ck CHECK (action IN ('apply', 'remove')),
        CONSTRAINT dlp_rollout_status_ck CHECK (status IN ('pending_approval', 'rejected', 'dispatched')),
        CONSTRAINT dlp_rollout_apply_ck CHECK ((action = 'apply') = (section_sha256 IS NOT NULL)),
        CONSTRAINT dlp_rollout_sha_ck CHECK (section_sha256 IS NULL OR section_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT dlp_rollout_group_ck CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT dlp_rollout_sod_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        CONSTRAINT dlp_rollout_two_person_ck CHECK (status <> 'dispatched' OR target_devices <= 1 OR approved_by IS NOT NULL),
        CONSTRAINT dlp_rollout_size_ck CHECK (target_devices >= 0 AND length(reason) <= 2000 AND coalesce(length(decision_note), 0) <= 2000)
      )`);
    for (const t of ['perimeter_rule', 'perimeter_fw_rule', 'dlp_detector', 'dlp_settings', 'dlp_rollout']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      const del = ['perimeter_rule', 'perimeter_fw_rule', 'dlp_detector'].includes(t);
      await q.query(`GRANT SELECT, INSERT, UPDATE${del ? ', DELETE' : ''} ON ${t} TO securityiq_app`);
      if (!del) await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_netdata_ix ON security_event (tenant_id, event_type, occurred_at DESC)
                     WHERE event_type IN ('dlp_match', 'detection', 'web_block', 'dns_query', 'access_connection')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_netdata_ix`);
    for (const t of ['dlp_rollout', 'dlp_settings', 'dlp_detector', 'perimeter_fw_rule', 'perimeter_rule']) await q.query(`DROP TABLE IF EXISTS ${t}`);
  }
}
