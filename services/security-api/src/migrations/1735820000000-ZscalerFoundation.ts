import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Zscaler integration foundation (Zscaler Part 1).
 *
 * Three new canonical tables and a set of extensions. What is NOT here matters
 * as much as what is:
 *
 *   No zscaler_* tables. §6 forbids duplicate concepts, and a Zscaler web event
 *   is a security event — it belongs in `security_event` with `source
 *   = 'ZSCALER'` and a `source_product`, not in a parallel table that a second
 *   query would have to union in forever.
 *
 *   No twelve event tables. §12 lists twelve event kinds (web, DNS, firewall,
 *   IPS, threat, DLP, CASB, sandbox, access, private-app, device, experience).
 *   They differ in which optional columns they populate, not in structure, so
 *   they are `event_type` values over one canonical row shape.
 *
 * `external_org` rather than `tenant`: SecurityIQ already uses `tenant_id` for
 * the SecurityIQ customer. A column called `tenant` sitting beside it, meaning
 * the Zscaler customer org, is a bug waiting to be written.
 */
export class ZscalerFoundation1735820000000 implements MigrationInterface {
  name = 'ZscalerFoundation1735820000000';

  private readonly tenantTables = ['location', 'application', 'identity_principal'];

  public async up(q: QueryRunner): Promise<void> {
    // ── Integration: product / cloud / org (§3) ──────────────────────────────
    await q.query(`
      ALTER TABLE integration
        ADD COLUMN IF NOT EXISTS product       text,
        ADD COLUMN IF NOT EXISTS cloud         text,
        ADD COLUMN IF NOT EXISTS external_org  text,
        ADD COLUMN IF NOT EXISTS api_version   text,
        ADD COLUMN IF NOT EXISTS last_latency_ms int,
        ADD COLUMN IF NOT EXISTS last_success_at timestamptz`);
    await q.query(`CREATE INDEX IF NOT EXISTS integration_product_idx ON integration(tenant_id, provider, product)`);

    // §16 adds AUTH_FAILED, which the existing four-state health cannot express.
    // Credentials being wrong and a host being down need different responses.
    await q.query(`ALTER TABLE integration DROP CONSTRAINT IF EXISTS integration_health_ck`);
    await q.query(`
      ALTER TABLE integration
        ADD CONSTRAINT integration_health_ck
          CHECK (health IN ('healthy','degraded','unreachable','not_configured','auth_failed'))`);

    // ── Location (§9) ───────────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE location (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        location_key        text NOT NULL,
        source              text NOT NULL,
        source_product      text,
        source_id           text,
        name                text NOT NULL,
        location_type       text,
        parent_location_id  uuid REFERENCES location(id),
        ip_ranges           text[] NOT NULL DEFAULT '{}',
        country             text,
        region              text,
        timezone            text,
        status              text NOT NULL DEFAULT 'unknown',
        metadata            jsonb NOT NULL DEFAULT '{}',
        first_seen_at       timestamptz NOT NULL DEFAULT now(),
        last_seen_at        timestamptz NOT NULL DEFAULT now(),
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT location_key_uk UNIQUE (tenant_id, location_key),
        CONSTRAINT location_status_ck CHECK (status IN ('active','inactive','unknown'))
      )`);
    await q.query(`CREATE INDEX location_source_idx ON location(tenant_id, source, source_id)`);

    // ── Application (§10) ───────────────────────────────────────────────────
    // One table for internet / SaaS / network / private applications. They share
    // an identity and differ by `app_type`; four tables would fragment every
    // "which applications does this user touch" query.
    await q.query(`
      CREATE TABLE application (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        application_key     text NOT NULL,
        source              text NOT NULL,
        source_product      text,
        source_id           text,
        name                text NOT NULL,
        app_type            text NOT NULL DEFAULT 'internet',
        category            text,
        vendor              text,
        domains             text[] NOT NULL DEFAULT '{}',
        risk_rating         text,
        sanctioned          boolean,
        segment_group       text,
        metadata            jsonb NOT NULL DEFAULT '{}',
        first_seen_at       timestamptz NOT NULL DEFAULT now(),
        last_seen_at        timestamptz NOT NULL DEFAULT now(),
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT application_key_uk UNIQUE (tenant_id, application_key),
        CONSTRAINT application_type_ck
          CHECK (app_type IN ('internet','saas','network','private')),
        CONSTRAINT application_risk_ck
          CHECK (risk_rating IS NULL OR risk_rating IN ('critical','high','medium','low','unknown'))
      )`);
    await q.query(`CREATE INDEX application_type_idx ON application(tenant_id, app_type)`);
    await q.query(`CREATE INDEX application_source_idx ON application(tenant_id, source, source_id)`);

    // ── Identity principal (§7) ─────────────────────────────────────────────
    // Users AND groups from an external directory. Named `identity_principal`
    // rather than `user` because `app_user` already means "someone who signs
    // in to SecurityIQ" — a very different population from "people Zscaler
    // enforces policy on".
    await q.query(`
      CREATE TABLE identity_principal (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        principal_key       text NOT NULL,
        source              text NOT NULL,
        source_product      text,
        source_id           text,
        principal_type      text NOT NULL DEFAULT 'user',
        display_name        text NOT NULL,
        email               text,
        department          text,
        groups              text[] NOT NULL DEFAULT '{}',
        status              text NOT NULL DEFAULT 'unknown',
        metadata            jsonb NOT NULL DEFAULT '{}',
        first_seen_at       timestamptz NOT NULL DEFAULT now(),
        last_seen_at        timestamptz NOT NULL DEFAULT now(),
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT identity_principal_key_uk UNIQUE (tenant_id, principal_key),
        CONSTRAINT identity_principal_type_ck
          CHECK (principal_type IN ('user','group','department','service')),
        CONSTRAINT identity_principal_status_ck
          CHECK (status IN ('active','disabled','deleted','unknown'))
      )`);
    await q.query(`CREATE INDEX identity_principal_email_idx ON identity_principal(tenant_id, email)`);
    await q.query(`CREATE INDEX identity_principal_type_idx ON identity_principal(tenant_id, principal_type)`);

    // ── Extend the source vocabulary to admit ZSCALER ────────────────────────
    const SOURCES = `('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL','ZSCALER')`;
    for (const [table, constraint] of [
      ['security_event', 'security_event_source_ck'],
      ['alert', 'alert_source_ck'],
      ['ioc', 'ioc_source_ck'],
    ]) {
      await q.query(`ALTER TABLE ${table} DROP CONSTRAINT IF EXISTS ${constraint}`);
      await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (source IN ${SOURCES})`);
    }

    // ── Event and alert enrichment (§12, §13) ────────────────────────────────
    // `source_product` distinguishes ZIA from ZPA from ZDX under one source.
    await q.query(`
      ALTER TABLE security_event
        ADD COLUMN IF NOT EXISTS source_product text,
        ADD COLUMN IF NOT EXISTS application_id uuid REFERENCES application(id),
        ADD COLUMN IF NOT EXISTS location_id    uuid REFERENCES location(id),
        ADD COLUMN IF NOT EXISTS principal_id   uuid REFERENCES identity_principal(id),
        ADD COLUMN IF NOT EXISTS action         text,
        ADD COLUMN IF NOT EXISTS url            text,
        ADD COLUMN IF NOT EXISTS policy_ref     text`);
    await q.query(`CREATE INDEX security_event_product_idx ON security_event(tenant_id, source_product, occurred_at DESC)`);

    await q.query(`
      ALTER TABLE alert
        ADD COLUMN IF NOT EXISTS source_product text,
        ADD COLUMN IF NOT EXISTS category       text,
        ADD COLUMN IF NOT EXISTS application_id uuid REFERENCES application(id),
        ADD COLUMN IF NOT EXISTS location_id    uuid REFERENCES location(id),
        ADD COLUMN IF NOT EXISTS principal_id   uuid REFERENCES identity_principal(id),
        ADD COLUMN IF NOT EXISTS policy_ref     text`);

    // ── RLS ─────────────────────────────────────────────────────────────────
    for (const table of this.tenantTables) {
      await q.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${table}_tenant_isolation ON ${table}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      `);
      await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${table} TO securityiq_app`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE alert
      DROP COLUMN IF EXISTS source_product, DROP COLUMN IF EXISTS category,
      DROP COLUMN IF EXISTS application_id, DROP COLUMN IF EXISTS location_id,
      DROP COLUMN IF EXISTS principal_id, DROP COLUMN IF EXISTS policy_ref`);
    await q.query(`ALTER TABLE security_event
      DROP COLUMN IF EXISTS source_product, DROP COLUMN IF EXISTS application_id,
      DROP COLUMN IF EXISTS location_id, DROP COLUMN IF EXISTS principal_id,
      DROP COLUMN IF EXISTS action, DROP COLUMN IF EXISTS url,
      DROP COLUMN IF EXISTS policy_ref`);

    const SOURCES = `('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL')`;
    for (const [table, constraint] of [
      ['security_event', 'security_event_source_ck'],
      ['alert', 'alert_source_ck'],
      ['ioc', 'ioc_source_ck'],
    ]) {
      await q.query(`ALTER TABLE ${table} DROP CONSTRAINT IF EXISTS ${constraint}`);
      await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (source IN ${SOURCES})`);
    }

    for (const table of ['identity_principal', 'application', 'location']) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }

    await q.query(`ALTER TABLE integration DROP CONSTRAINT IF EXISTS integration_health_ck`);
    await q.query(`
      ALTER TABLE integration
        ADD CONSTRAINT integration_health_ck
          CHECK (health IN ('healthy','degraded','unreachable','not_configured'))`);
    await q.query(`ALTER TABLE integration
      DROP COLUMN IF EXISTS product, DROP COLUMN IF EXISTS cloud,
      DROP COLUMN IF EXISTS external_org, DROP COLUMN IF EXISTS api_version,
      DROP COLUMN IF EXISTS last_latency_ms, DROP COLUMN IF EXISTS last_success_at`);
  }
}
