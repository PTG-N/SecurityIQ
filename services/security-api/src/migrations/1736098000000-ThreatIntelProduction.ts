import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane ti (docs/agent/THREAT-INTEL.md 7): production threat intelligence.
 *
 * - ti_indicator: score, false-positive mark, listed_at (when its source
 *   last listed it), sighting_devices; type `cidr` allowed.
 * - ti_feed: format `builtin` (a built-in feed's own parser).
 * - ti_feed_import: `capped` rows over the feed's row cap.
 * - ti_feed_setting: per-tenant switch and confidence of built-in feeds.
 * - ti_allow: allow list (known-good hashes, domains, addresses).
 * - ti_protection: per-tenant device-layer switches.
 * - ti_device_set: published indicator-set versions (evidence: insert only).
 *
 * ADDITIVE ONLY: new columns with defaults, widened CHECKs, new tables with
 * FORCED row-level security. No DELETE is granted anywhere.
 */
const TABLES: Array<[string, string]> = [
  ['ti_feed_setting', 'SELECT, INSERT, UPDATE'],
  ['ti_allow', 'SELECT, INSERT, UPDATE'],
  ['ti_protection', 'SELECT, INSERT, UPDATE'],
  ['ti_device_set', 'SELECT, INSERT'],
];

export class ThreatIntelProduction1736098000000 implements MigrationInterface {
  name = 'ThreatIntelProduction1736098000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN score integer`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN false_positive boolean NOT NULL DEFAULT false`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN fp_reason text`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN fp_by text`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN fp_at timestamptz`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN listed_at timestamptz NOT NULL DEFAULT now()`);
    await q.query(`ALTER TABLE ti_indicator ADD COLUMN sighting_devices integer NOT NULL DEFAULT 0`);
    await q.query(`ALTER TABLE ti_indicator ADD CONSTRAINT ti_indicator_score_ck CHECK (score IS NULL OR score BETWEEN 0 AND 100)`);
    await q.query(`ALTER TABLE ti_indicator DROP CONSTRAINT ti_indicator_type_ck`);
    await q.query(`ALTER TABLE ti_indicator ADD CONSTRAINT ti_indicator_type_ck CHECK (type IN ('sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url', 'cidr'))`);
    await q.query(`CREATE INDEX ti_indicator_live_ix ON ti_indicator (tenant_id, type, score DESC) WHERE active AND NOT false_positive`);

    await q.query(`ALTER TABLE ti_feed DROP CONSTRAINT ti_feed_format_ck`);
    await q.query(`ALTER TABLE ti_feed ADD CONSTRAINT ti_feed_format_ck CHECK (format IS NULL OR format IN ('csv', 'plain', 'stix2', 'builtin'))`);
    await q.query(`ALTER TABLE ti_feed_import ADD COLUMN capped integer NOT NULL DEFAULT 0`);

    await q.query(`
      CREATE TABLE ti_feed_setting (
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        feed_id        text NOT NULL,
        enabled        boolean NOT NULL,
        confidence     integer,
        licence_ack_by text,
        licence_ack_at timestamptz,
        updated_by     text NOT NULL,
        updated_at     timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, feed_id),
        CONSTRAINT ti_feed_setting_id_ck CHECK (feed_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT ti_feed_setting_conf_ck CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 100)
      )`);
    await q.query(`
      CREATE TABLE ti_allow (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        type        text NOT NULL,
        value       text NOT NULL,
        reason      text NOT NULL,
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        expires_at  timestamptz,
        removed_at  timestamptz,
        removed_by  text,
        CONSTRAINT ti_allow_type_ck CHECK (type IN ('sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'cidr')),
        CONSTRAINT ti_allow_size_ck CHECK (length(value) BETWEEN 1 AND 253 AND length(reason) BETWEEN 10 AND 500)
      )`);
    await q.query(`CREATE UNIQUE INDEX ti_allow_live_uk ON ti_allow (tenant_id, type, value) WHERE removed_at IS NULL`);
    await q.query(`
      CREATE TABLE ti_protection (
        tenant_id    uuid PRIMARY KEY REFERENCES tenant(id),
        hash_mode    text NOT NULL,
        hash_min     integer NOT NULL,
        domain_mode  text NOT NULL,
        domain_min   integer NOT NULL,
        ip_mode      text NOT NULL,
        ip_min       integer NOT NULL,
        max_hashes   integer NOT NULL,
        max_domains  integer NOT NULL,
        max_ips      integer NOT NULL,
        auto_publish boolean NOT NULL DEFAULT true,
        reason       text NOT NULL,
        updated_by   text NOT NULL,
        updated_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_protection_mode_ck CHECK (hash_mode IN ('off', 'audit', 'block') AND domain_mode IN ('off', 'audit', 'block') AND ip_mode IN ('off', 'audit', 'block')),
        CONSTRAINT ti_protection_min_ck CHECK (hash_min BETWEEN 0 AND 100 AND domain_min BETWEEN 0 AND 100 AND ip_min BETWEEN 0 AND 100),
        CONSTRAINT ti_protection_cap_ck CHECK (max_hashes BETWEEN 0 AND 500000 AND max_domains BETWEEN 0 AND 200000 AND max_ips BETWEEN 0 AND 100000)
      )`);
    await q.query(`
      CREATE TABLE ti_device_set (
        id             bigserial PRIMARY KEY,
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        version        text NOT NULL,
        content_sha256 text NOT NULL,
        size           integer NOT NULL,
        counts         jsonb NOT NULL,
        layers         jsonb NOT NULL,
        trigger        text NOT NULL,
        published_by   text NOT NULL,
        published_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ti_device_set_uk UNIQUE (tenant_id, version)
      )`);
    await q.query(`CREATE INDEX ti_device_set_ix ON ti_device_set (tenant_id, id DESC)`);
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
    await q.query(`GRANT USAGE, SELECT ON SEQUENCE ti_device_set_id_seq TO securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const [t] of [...TABLES].reverse()) await q.query(`DROP TABLE IF EXISTS ${t}`);
    await q.query(`ALTER TABLE ti_feed_import DROP COLUMN IF EXISTS capped`);
    await q.query(`ALTER TABLE ti_feed DROP CONSTRAINT ti_feed_format_ck`);
    await q.query(`ALTER TABLE ti_feed ADD CONSTRAINT ti_feed_format_ck CHECK (format IS NULL OR format IN ('csv', 'plain', 'stix2'))`);
    await q.query(`DROP INDEX IF EXISTS ti_indicator_live_ix`);
    await q.query(`ALTER TABLE ti_indicator DROP CONSTRAINT ti_indicator_type_ck`);
    await q.query(`ALTER TABLE ti_indicator ADD CONSTRAINT ti_indicator_type_ck CHECK (type IN ('sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url'))`);
    await q.query(`ALTER TABLE ti_indicator DROP CONSTRAINT ti_indicator_score_ck`);
    for (const c of ['score', 'false_positive', 'fp_reason', 'fp_by', 'fp_at', 'listed_at', 'sighting_devices']) {
      await q.query(`ALTER TABLE ti_indicator DROP COLUMN IF EXISTS ${c}`);
    }
  }
}
