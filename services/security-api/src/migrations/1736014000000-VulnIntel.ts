import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14, batch V1: agent-based CVE matching (Falcon Spotlight
 * replacement). See src/modules/vuln-intel/README.md.
 *
 * GLOBAL feed data (no tenant column, no RLS: public vulnerability data is
 * the same for every tenant). The app role reads and writes it because the
 * importer runs inside the API (scheduled job and admin action):
 *
 * - `vuln_feed_import`: one row per import attempt (feed, online or
 *   offline bundle, source, files with their SHA-256 and how each was
 *   verified, record counts, status, error).
 * - `vuln_cve`: NVD CVE 2.0 records (description, CVSS v3.x and v4.0).
 * - `vuln_cpe_match`: NVD configuration criteria that are vulnerable
 *   (CPE vendor/product/version and version ranges), application CPEs only.
 * - `vuln_osv_affected`: OSV affected ranges per ecosystem and package
 *   (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, ...).
 * - `vuln_msrc_fix`: Microsoft Security Update Guide (CVRF) remediations:
 *   CVE x product -> KB and fixed build.
 * - `vuln_kev`: CISA Known Exploited Vulnerabilities.
 *
 * TENANT-SCOPED, FORCED row-level security:
 *
 * - `vuln_inventory_part`: parts of an agent `inventory_snapshot` until all
 *   parts of a snapshot arrived (SELECT, INSERT, DELETE).
 * - `vuln_device_inventory`: the latest complete software inventory per
 *   device, plus the matcher's bookkeeping (SELECT, INSERT, UPDATE).
 * - `vuln_finding`: one row per device x vulnerability x component, with
 *   state open | fixed | accepted, evidence and first/last seen
 *   (SELECT, INSERT, UPDATE; never deleted by the app).
 *
 * Plus a partial index on security_event for the latest patch assessment.
 *
 * ADDITIVE ONLY: new tables and one new index.
 */
export class VulnIntel1736014000000 implements MigrationInterface {
  name = 'VulnIntel1736014000000';

  public async up(q: QueryRunner): Promise<void> {
    // ── Global feed data ───────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE vuln_feed_import (
        id            bigserial PRIMARY KEY,
        feed          text NOT NULL,
        mode          text NOT NULL,
        source        text NOT NULL,
        status        text NOT NULL DEFAULT 'running',
        started_at    timestamptz NOT NULL DEFAULT now(),
        finished_at   timestamptz,
        files         jsonb NOT NULL DEFAULT '[]'::jsonb,
        records       integer NOT NULL DEFAULT 0,
        error         text,
        triggered_by  text NOT NULL,
        CONSTRAINT vuln_feed_import_feed_ck CHECK (feed IN ('osv', 'nvd', 'msrc', 'kev')),
        CONSTRAINT vuln_feed_import_mode_ck CHECK (mode IN ('online', 'bundle')),
        CONSTRAINT vuln_feed_import_status_ck CHECK (status IN ('running', 'succeeded', 'failed')),
        CONSTRAINT vuln_feed_import_text_ck CHECK (length(source) <= 2048 AND coalesce(length(error), 0) <= 8192
          AND length(triggered_by) <= 256)
      )`);
    await q.query(`CREATE INDEX vuln_feed_import_feed_ix ON vuln_feed_import (feed, started_at DESC)`);

    await q.query(`
      CREATE TABLE vuln_cve (
        cve_id             text PRIMARY KEY,
        published_at       timestamptz,
        modified_at        timestamptz,
        status             text,
        description        text,
        cvss_v3_score      numeric(3,1),
        cvss_v3_vector     text,
        cvss_v3_severity   text,
        cvss_v4_score      numeric(3,1),
        cvss_v4_vector     text,
        cvss_v4_severity   text,
        import_id          bigint REFERENCES vuln_feed_import(id),
        updated_at         timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT vuln_cve_id_ck CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')
      )`);

    await q.query(`
      CREATE TABLE vuln_cpe_match (
        id                  bigserial PRIMARY KEY,
        cve_id              text NOT NULL,
        part                text NOT NULL,
        vendor              text NOT NULL,
        product             text NOT NULL,
        version             text NOT NULL DEFAULT '*',
        update_field        text NOT NULL DEFAULT '*',
        target_sw           text NOT NULL DEFAULT '*',
        start_including     text,
        start_excluding     text,
        end_including       text,
        end_excluding       text,
        criteria            text NOT NULL,
        import_id           bigint REFERENCES vuln_feed_import(id)
      )`);
    await q.query(`CREATE INDEX vuln_cpe_match_product_ix ON vuln_cpe_match (product, vendor)`);
    await q.query(`CREATE INDEX vuln_cpe_match_cve_ix ON vuln_cpe_match (cve_id)`);

    await q.query(`
      CREATE TABLE vuln_osv_affected (
        id                 bigserial PRIMARY KEY,
        osv_id             text NOT NULL,
        feed_file          text NOT NULL,
        ecosystem          text NOT NULL,
        package            text NOT NULL,
        introduced         text,
        fixed              text,
        last_affected      text,
        versions           text[],
        cve_ids            text[] NOT NULL DEFAULT '{}',
        summary            text,
        severity_label     text,
        cvss_v3_vector     text,
        cvss_v3_score      numeric(3,1),
        cvss_v4_vector     text,
        modified_at        timestamptz,
        published_at       timestamptz,
        import_id          bigint REFERENCES vuln_feed_import(id)
      )`);
    await q.query(`CREATE INDEX vuln_osv_affected_pkg_ix ON vuln_osv_affected (package, ecosystem)`);
    await q.query(`CREATE INDEX vuln_osv_affected_id_ix ON vuln_osv_affected (osv_id)`);
    await q.query(`CREATE INDEX vuln_osv_affected_file_ix ON vuln_osv_affected (feed_file)`);

    await q.query(`
      CREATE TABLE vuln_msrc_fix (
        id              bigserial PRIMARY KEY,
        release_id      text NOT NULL,
        cve_id          text NOT NULL,
        title           text,
        product_id      text NOT NULL,
        product_name    text NOT NULL,
        kb              text,
        fixed_build     text,
        supersedes      text,
        severity        text,
        cvss_score      numeric(3,1),
        cvss_vector     text,
        import_id       bigint REFERENCES vuln_feed_import(id),
        CONSTRAINT vuln_msrc_fix_kb_ck CHECK (kb IS NULL OR kb ~ '^KB[0-9]{4,10}$')
      )`);
    await q.query(`CREATE INDEX vuln_msrc_fix_build_ix ON vuln_msrc_fix (fixed_build text_pattern_ops)`);
    await q.query(`CREATE INDEX vuln_msrc_fix_kb_ix ON vuln_msrc_fix (kb)`);
    await q.query(`CREATE INDEX vuln_msrc_fix_release_ix ON vuln_msrc_fix (release_id)`);

    await q.query(`
      CREATE TABLE vuln_kev (
        cve_id              text PRIMARY KEY,
        vendor              text,
        product             text,
        name                text,
        date_added          date,
        due_date            date,
        ransomware          text,
        required_action     text,
        import_id           bigint REFERENCES vuln_feed_import(id)
      )`);

    for (const t of ['vuln_feed_import', 'vuln_cve', 'vuln_cpe_match', 'vuln_osv_affected', 'vuln_msrc_fix', 'vuln_kev']) {
      await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${t} TO securityiq_app`);
    }
    for (const s of ['vuln_feed_import_id_seq', 'vuln_cpe_match_id_seq', 'vuln_osv_affected_id_seq', 'vuln_msrc_fix_id_seq']) {
      await q.query(`GRANT USAGE, SELECT ON SEQUENCE ${s} TO securityiq_app`);
    }

    // ── Tenant-scoped (forced RLS) ─────────────────────────────────────────
    await q.query(`
      CREATE TABLE vuln_inventory_part (
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        device_id     text NOT NULL,
        snapshot_id   text NOT NULL,
        part          integer NOT NULL,
        parts         integer NOT NULL,
        collected_at  timestamptz NOT NULL,
        received_at   timestamptz NOT NULL DEFAULT now(),
        hostname      text,
        agent_version text,
        body          jsonb NOT NULL,
        PRIMARY KEY (tenant_id, device_id, snapshot_id, part),
        CONSTRAINT vuln_inventory_part_ck CHECK (part >= 1 AND parts >= 1 AND part <= parts AND parts <= 1000),
        CONSTRAINT vuln_inventory_part_text_ck CHECK (length(device_id) <= 256 AND length(snapshot_id) <= 128)
      )`);

    await q.query(`
      CREATE TABLE vuln_device_inventory (
        tenant_id                uuid NOT NULL REFERENCES tenant(id),
        device_id                text NOT NULL,
        hostname                 text,
        agent_version            text,
        snapshot_id              text NOT NULL,
        collected_at             timestamptz NOT NULL,
        received_at              timestamptz NOT NULL DEFAULT now(),
        platform                 text,
        os                       jsonb NOT NULL DEFAULT '{}'::jsonb,
        rows                     jsonb NOT NULL DEFAULT '[]'::jsonb,
        row_count                integer NOT NULL DEFAULT 0,
        digest                   text,
        complete                 boolean NOT NULL DEFAULT true,
        errors                   jsonb NOT NULL DEFAULT '[]'::jsonb,
        matched_at               timestamptz,
        matched_snapshot_id      text,
        matched_feed_generation  bigint,
        matched_patch_at         timestamptz,
        match_error              text,
        PRIMARY KEY (tenant_id, device_id),
        CONSTRAINT vuln_device_inventory_text_ck CHECK (length(device_id) <= 256)
      )`);

    await q.query(`
      CREATE TABLE vuln_finding (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        hostname            text,
        match_key           text NOT NULL,
        vuln_id             text NOT NULL,
        cve_id              text,
        advisory_id         text,
        component_key       text NOT NULL,
        component           text NOT NULL,
        component_source    text NOT NULL,
        installed_version   text,
        fixed_version       text,
        fixed_kb            text,
        match_source        text NOT NULL,
        confidence          text NOT NULL,
        severity            text NOT NULL,
        cvss_score          numeric(3,1),
        cvss_version        text,
        cvss_vector         text,
        kev                 boolean NOT NULL DEFAULT false,
        kev_due_date        date,
        summary             text,
        evidence            jsonb NOT NULL DEFAULT '{}'::jsonb,
        state               text NOT NULL DEFAULT 'open',
        first_seen_at       timestamptz NOT NULL DEFAULT now(),
        last_seen_at        timestamptz NOT NULL DEFAULT now(),
        last_snapshot_id    text,
        fixed_at            timestamptz,
        fixed_evidence      jsonb,
        reopened_at         timestamptz,
        unmatched_since     timestamptz,
        accepted_at         timestamptz,
        accepted_by         text,
        accepted_reason     text,
        accepted_until      timestamptz,
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT vuln_finding_uk UNIQUE (tenant_id, device_id, match_key),
        CONSTRAINT vuln_finding_state_ck CHECK (state IN ('open', 'fixed', 'accepted')),
        CONSTRAINT vuln_finding_confidence_ck CHECK (confidence IN ('high', 'medium', 'low')),
        CONSTRAINT vuln_finding_severity_ck CHECK (severity IN ('critical', 'high', 'medium', 'low', 'none', 'unknown')),
        CONSTRAINT vuln_finding_source_ck CHECK (match_source IN ('osv', 'msrc_build', 'msrc_kb', 'nvd_cpe')),
        CONSTRAINT vuln_finding_fixed_ck CHECK ((state = 'fixed') = (fixed_at IS NOT NULL)),
        CONSTRAINT vuln_finding_accepted_ck CHECK (state <> 'accepted' OR (accepted_by IS NOT NULL AND accepted_reason IS NOT NULL)),
        CONSTRAINT vuln_finding_text_ck CHECK (length(device_id) <= 256 AND length(match_key) <= 512
          AND length(component) <= 1024 AND coalesce(length(accepted_reason), 0) <= 2048)
      )`);
    await q.query(`CREATE INDEX vuln_finding_tenant_state_ix ON vuln_finding (tenant_id, state, severity)`);
    await q.query(`CREATE INDEX vuln_finding_device_ix ON vuln_finding (tenant_id, device_id, state)`);
    await q.query(`CREATE INDEX vuln_finding_vuln_ix ON vuln_finding (tenant_id, vuln_id)`);

    for (const t of ['vuln_inventory_part', 'vuln_device_inventory', 'vuln_finding']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT, DELETE ON vuln_inventory_part TO securityiq_app`);
    await q.query(`REVOKE UPDATE, TRUNCATE ON vuln_inventory_part FROM securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON vuln_device_inventory TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON vuln_device_inventory FROM securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON vuln_finding TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON vuln_finding FROM securityiq_app`);

    // The matcher reads each device's latest patch assessment.
    await q.query(`
      CREATE INDEX security_event_patch_status_ix ON security_event (tenant_id, device_id, occurred_at DESC)
        WHERE event_type = 'patch_status'`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_patch_status_ix`);
    for (const t of ['vuln_finding', 'vuln_device_inventory', 'vuln_inventory_part', 'vuln_kev', 'vuln_msrc_fix',
      'vuln_osv_affected', 'vuln_cpe_match', 'vuln_cve', 'vuln_feed_import']) {
      await q.query(`DROP TABLE IF EXISTS ${t}`);
    }
  }
}
