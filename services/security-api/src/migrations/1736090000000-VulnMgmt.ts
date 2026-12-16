import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 15, lane vulnmgmt (docs/agent/scope/vulnmgmt.md).
 *
 * WIDENED closed sets (every row valid before stays valid):
 * - network_scan_schedule.status: + paused, deleted (pause/resume, soft delete);
 * - network_scan_schedule.profile and network_scan_job.profile: + web
 *   (non-destructive HTTP(S) checks, docs/agent/SCANNER.md);
 * - vuln_feed_import.feed: + epss.
 *
 * NEW global feed table (no tenant, no RLS, like the other feed tables):
 * - vuln_epss: FIRST EPSS score and percentile per CVE.
 *
 * NEW columns on vuln_finding (nullable): epss_score, risk_score, risk_band,
 * risk_reasons, so agent CVE findings carry the same explainable risk as
 * scanner findings.
 *
 * NEW tenant tables, FORCED row-level security:
 * - vuln_disposition: insert-only history of finding dispositions;
 * - vuln_observation: insert-only history of every time a finding was seen,
 *   or changed state, written by triggers on vulnerability and vuln_finding
 *   (the triggers only write when the writer's transaction is bound to the
 *   row's tenant, so no existing writer can fail because of them);
 * - vuln_validation_sla: remediation-validation SLA per tenant;
 * - container_scan, container_image_part, container_image: agent container
 *   image inventories (COLLECT_CONTAINER_IMAGES, event container_inventory).
 *
 * ADDITIVE ONLY.
 */
export class VulnMgmt1736090000000 implements MigrationInterface {
  name = 'VulnMgmt1736090000000';

  private readonly tenantTables = ['vuln_disposition', 'vuln_observation', 'vuln_validation_sla', 'container_scan', 'container_image_part', 'container_image'];

  private async widen(q: QueryRunner, table: string, constraint: string, column: string, add: string[]): Promise<void> {
    const rows = await q.query(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = $1::regclass AND conname = $2`, [table, constraint]);
    if (!rows?.length) throw new Error(`${constraint} not found on ${table}`);
    const current = [...String(rows[0].def).matchAll(/'([a-z_-]+)'/g)].map((m) => m[1]);
    if (!current.length) throw new Error(`unexpected ${constraint}: ${rows[0].def}`);
    const values = [...current, ...add.filter((v) => !current.includes(v))];
    for (const v of values) if (!/^[a-z_-]+$/.test(v)) throw new Error(`bad value ${v}`);
    await q.query(`ALTER TABLE ${table} DROP CONSTRAINT ${constraint}`);
    await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (${column} IN (${values.map((v) => `'${v}'`).join(', ')}))`);
  }

  public async up(q: QueryRunner): Promise<void> {
    await this.widen(q, 'network_scan_schedule', 'network_scan_schedule_status_ck', 'status', ['paused', 'deleted']);
    await this.widen(q, 'network_scan_schedule', 'network_scan_schedule_profile_ck', 'profile', ['web']);
    await this.widen(q, 'network_scan_job', 'network_scan_job_profile_ck', 'profile', ['web']);
    await this.widen(q, 'vuln_feed_import', 'vuln_feed_import_feed_ck', 'feed', ['epss']);
    await q.query(`ALTER TABLE network_scan_schedule ADD COLUMN IF NOT EXISTS deleted_at timestamptz`);
    await q.query(`ALTER TABLE network_scan_schedule ADD COLUMN IF NOT EXISTS deleted_by text`);
    await q.query(`ALTER TABLE network_scan_schedule ADD COLUMN IF NOT EXISTS paused_at timestamptz`);

    // ── EPSS (global feed data) ───────────────────────────────────────────
    await q.query(`
      CREATE TABLE vuln_epss (
        cve_id      text PRIMARY KEY,
        epss        numeric(6,5) NOT NULL,
        percentile  numeric(6,5) NOT NULL,
        score_date  date,
        import_id   bigint REFERENCES vuln_feed_import(id),
        CONSTRAINT vuln_epss_id_ck CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
        CONSTRAINT vuln_epss_range_ck CHECK (epss >= 0 AND epss <= 1 AND percentile >= 0 AND percentile <= 1)
      )`);
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_epss TO securityiq_app`);

    // ── Explainable risk on agent CVE findings ────────────────────────────
    await q.query(`ALTER TABLE vuln_finding ADD COLUMN IF NOT EXISTS epss_score numeric(6,5)`);
    await q.query(`ALTER TABLE vuln_finding ADD COLUMN IF NOT EXISTS risk_score numeric(5,2)`);
    await q.query(`ALTER TABLE vuln_finding ADD COLUMN IF NOT EXISTS risk_band text`);
    await q.query(`ALTER TABLE vuln_finding ADD COLUMN IF NOT EXISTS risk_reasons jsonb`);

    // ── Dispositions and observations ─────────────────────────────────────
    await q.query(`
      CREATE TABLE vuln_disposition (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        store            text NOT NULL,
        finding_ref      text NOT NULL,
        device_id        text,
        disposition      text NOT NULL,
        reason           text NOT NULL,
        expires_at       timestamptz,
        previous_state   text,
        new_state        text NOT NULL,
        severity         text,
        set_by           text NOT NULL,
        set_at           timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT vuln_disposition_store_ck CHECK (store IN ('agent_cve', 'scanner')),
        CONSTRAINT vuln_disposition_value_ck CHECK (disposition IN ('accepted_risk', 'false_positive', 'fixed', 'open')),
        CONSTRAINT vuln_disposition_text_ck CHECK (length(finding_ref) <= 512 AND length(reason) BETWEEN 5 AND 2048)
      )`);
    await q.query(`CREATE INDEX vuln_disposition_ref_ix ON vuln_disposition (tenant_id, store, finding_ref, set_at DESC)`);
    await q.query(`CREATE INDEX vuln_disposition_fixed_ix ON vuln_disposition (tenant_id, set_at DESC) WHERE disposition = 'fixed'`);

    await q.query(`
      CREATE TABLE vuln_observation (
        id             bigserial PRIMARY KEY,
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        store          text NOT NULL,
        finding_ref    text NOT NULL,
        event          text NOT NULL,
        state_before   text,
        state_after    text,
        source_ref     text,
        source_system  text,
        observed_at    timestamptz NOT NULL,
        recorded_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT vuln_observation_store_ck CHECK (store IN ('agent_cve', 'scanner')),
        CONSTRAINT vuln_observation_event_ck CHECK (event IN ('first_seen', 'seen', 'state_changed'))
      )`);
    await q.query(`CREATE INDEX vuln_observation_ref_ix ON vuln_observation (tenant_id, store, finding_ref, observed_at DESC)`);

    await q.query(`
      CREATE FUNCTION vuln_observe_scanner() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF coalesce(current_setting('app.tenant_id', true), '') <> NEW.tenant_id::text THEN RETURN NEW; END IF;
        IF TG_OP = 'INSERT' THEN
          INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_after, source_ref, source_system, observed_at)
          VALUES (NEW.tenant_id, 'scanner', NEW.finding_key, 'first_seen', NEW.status, NEW.scan_report_id, NEW.source_system, NEW.first_seen_at);
        ELSE
          IF NEW.status IS DISTINCT FROM OLD.status THEN
            INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_before, state_after, source_ref, source_system, observed_at)
            VALUES (NEW.tenant_id, 'scanner', NEW.finding_key, 'state_changed', OLD.status, NEW.status,
                    coalesce(NEW.validation_report_id, NEW.scan_report_id), NEW.source_system, now());
          END IF;
          IF NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at THEN
            INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_after, source_ref, source_system, observed_at)
            VALUES (NEW.tenant_id, 'scanner', NEW.finding_key, 'seen', NEW.status, NEW.scan_report_id, NEW.source_system, NEW.last_seen_at);
          END IF;
        END IF;
        RETURN NEW;
      END $$`);
    await q.query(`
      CREATE TRIGGER vulnerability_observe AFTER INSERT OR UPDATE ON vulnerability
        FOR EACH ROW EXECUTE FUNCTION vuln_observe_scanner()`);

    await q.query(`
      CREATE FUNCTION vuln_observe_agent() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF coalesce(current_setting('app.tenant_id', true), '') <> NEW.tenant_id::text THEN RETURN NEW; END IF;
        IF TG_OP = 'INSERT' THEN
          INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_after, source_ref, source_system, observed_at)
          VALUES (NEW.tenant_id, 'agent_cve', NEW.id::text, 'first_seen', NEW.state, NEW.last_snapshot_id, 'securityiq-agent-cve', NEW.first_seen_at);
        ELSE
          IF NEW.state IS DISTINCT FROM OLD.state THEN
            INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_before, state_after, source_ref, source_system, observed_at)
            VALUES (NEW.tenant_id, 'agent_cve', NEW.id::text, 'state_changed', OLD.state, NEW.state, NEW.last_snapshot_id, 'securityiq-agent-cve', now());
          END IF;
          IF NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at THEN
            INSERT INTO vuln_observation (tenant_id, store, finding_ref, event, state_after, source_ref, source_system, observed_at)
            VALUES (NEW.tenant_id, 'agent_cve', NEW.id::text, 'seen', NEW.state, NEW.last_snapshot_id, 'securityiq-agent-cve', NEW.last_seen_at);
          END IF;
        END IF;
        RETURN NEW;
      END $$`);
    await q.query(`
      CREATE TRIGGER vuln_finding_observe AFTER INSERT OR UPDATE ON vuln_finding
        FOR EACH ROW EXECUTE FUNCTION vuln_observe_agent()`);

    // ── Validation SLA ────────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE vuln_validation_sla (
        tenant_id       uuid PRIMARY KEY REFERENCES tenant(id),
        critical_hours  int NOT NULL,
        high_hours      int NOT NULL,
        medium_hours    int NOT NULL,
        low_hours       int NOT NULL,
        updated_by      text NOT NULL,
        updated_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT vuln_validation_sla_hours_ck CHECK (critical_hours BETWEEN 1 AND 8760 AND high_hours BETWEEN 1 AND 8760
          AND medium_hours BETWEEN 1 AND 8760 AND low_hours BETWEEN 1 AND 8760)
      )`);

    // ── Container images ──────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE container_scan (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        scan_key        text NOT NULL,
        device_id       text NOT NULL,
        command_id      text,
        status          text NOT NULL DEFAULT 'queued',
        reason          text,
        requested_by    text NOT NULL,
        created_at      timestamptz NOT NULL DEFAULT now(),
        finished_at     timestamptz,
        cancelled_by    text,
        detail          text,
        images_found    int NOT NULL DEFAULT 0,
        images_scanned  int NOT NULL DEFAULT 0,
        findings_count  int NOT NULL DEFAULT 0,
        summary         jsonb,
        updated_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT container_scan_key_uk UNIQUE (tenant_id, scan_key),
        CONSTRAINT container_scan_key_ck CHECK (scan_key ~ '^cis-[0-9a-f]{24}$'),
        CONSTRAINT container_scan_status_ck CHECK (status IN ('queued', 'collecting', 'completed', 'partial', 'failed', 'cancelled', 'expired')),
        CONSTRAINT container_scan_text_ck CHECK (length(device_id) <= 256 AND coalesce(length(reason), 0) <= 500
          AND coalesce(length(detail), 0) <= 2000)
      )`);
    await q.query(`CREATE INDEX container_scan_recent_ix ON container_scan (tenant_id, created_at DESC)`);

    await q.query(`
      CREATE TABLE container_image_part (
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        scan_key      text NOT NULL,
        device_id     text NOT NULL,
        image_id      text NOT NULL,
        part          int NOT NULL,
        parts         int NOT NULL,
        body          jsonb NOT NULL,
        received_at   timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, scan_key, image_id, part),
        CONSTRAINT container_image_part_ck CHECK (part >= 1 AND parts >= 1 AND part <= parts AND parts <= 200)
      )`);

    await q.query(`
      CREATE TABLE container_image (
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        image_id            text NOT NULL,
        repo_tags           text[] NOT NULL DEFAULT '{}',
        store               text NOT NULL,
        created             timestamptz,
        os                  jsonb NOT NULL DEFAULT '{}'::jsonb,
        package_db          text,
        packages_available  boolean NOT NULL DEFAULT false,
        unavailable_reason  text,
        packages            jsonb NOT NULL DEFAULT '[]'::jsonb,
        package_count       int NOT NULL DEFAULT 0,
        scan_key            text NOT NULL,
        collected_at        timestamptz NOT NULL,
        present             boolean NOT NULL DEFAULT true,
        matched_at          timestamptz,
        open_findings       int NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, device_id, image_id),
        CONSTRAINT container_image_id_ck CHECK (image_id ~ '^[0-9a-f]{64}$'),
        CONSTRAINT container_image_store_ck CHECK (store IN ('docker', 'containers-storage'))
      )`);

    for (const t of this.tenantTables) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT ON vuln_disposition, vuln_observation TO securityiq_app`);
    await q.query(`GRANT USAGE, SELECT ON SEQUENCE vuln_observation_id_seq TO securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON vuln_validation_sla, container_scan, container_image TO securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, DELETE ON container_image_part TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE, TRUNCATE ON vuln_disposition, vuln_observation FROM securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON vuln_validation_sla, container_scan, container_image FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TRIGGER IF EXISTS vuln_finding_observe ON vuln_finding`);
    await q.query(`DROP TRIGGER IF EXISTS vulnerability_observe ON vulnerability`);
    await q.query(`DROP FUNCTION IF EXISTS vuln_observe_agent()`);
    await q.query(`DROP FUNCTION IF EXISTS vuln_observe_scanner()`);
    for (const t of [...this.tenantTables].reverse()) await q.query(`DROP TABLE IF EXISTS ${t}`);
    await q.query(`DROP TABLE IF EXISTS vuln_epss`);
    // Widened CHECKs and added columns stay (rows may use them).
  }
}
