import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Endpoint security — live query, malware scanning and event-model extensions.
 *
 * ── WHAT THIS MIGRATION DELIBERATELY DOES NOT DO ─────────────────────────────
 * It does not create a second event model. `security_event` is already the
 * canonical shape and it already carries device, user, process, command line,
 * file path, file hash, source/destination address and port, rule and MITRE
 * technique/tactic. Three columns were genuinely absent — registry key, registry
 * value and the response status — and they are ADDED to the existing table
 * rather than duplicated into a competing `endpoint_security_event`.
 *
 * Two new tables are created, both for things with a real lifecycle that
 * `evidence` cannot represent honestly:
 *
 *   live_query_run   an asynchronous question asked of an endpoint, which has a
 *                    pending state, a partial state and a failed state. Writing
 *                    a pending collection into `evidence` would assert a fact
 *                    that has not been established yet.
 *   malware_scan     a scanner verdict, which must distinguish `error` from
 *                    `clean` — a scan that could not run has proven nothing.
 *
 * Follows migration 001's rules throughout: RLS enabled AND forced, the
 * non-owner `securityiq_app` role, and no hard delete where evidence is involved.
 */
export class EndpointSecurity1735830000000 implements MigrationInterface {
  name = 'EndpointSecurity1735830000000';

  private readonly tables = ['live_query_run', 'malware_scan'];

  /** The source vocabulary, widened for the endpoint-security tools. */
  private readonly SOURCES =
    `('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL','ZSCALER',`
    + `'VELOCIRAPTOR','OSQUERY','CLAMAV')`;

  private readonly PRIOR_SOURCES =
    `('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL','ZSCALER')`;

  public async up(q: QueryRunner): Promise<void> {
    // ── Extend the canonical event, do not replace it ─────────────────────────
    await q.query(`
      ALTER TABLE security_event
        ADD COLUMN IF NOT EXISTS registry_key    text,
        ADD COLUMN IF NOT EXISTS registry_value  text,
        ADD COLUMN IF NOT EXISTS response_status text
    `);
    await q.query(`
      ALTER TABLE security_event DROP CONSTRAINT IF EXISTS security_event_response_status_ck`);
    await q.query(`
      ALTER TABLE security_event
        ADD CONSTRAINT security_event_response_status_ck
        CHECK (response_status IS NULL OR response_status IN
          ('none','detected','blocked','quarantined','isolated','allowed','failed'))`);

    // Admit the three new sources everywhere `source` is constrained.
    for (const [table, constraint] of [
      ['security_event', 'security_event_source_ck'],
      ['alert', 'alert_source_ck'],
      ['ioc', 'ioc_source_ck'],
    ]) {
      await q.query(`ALTER TABLE ${table} DROP CONSTRAINT IF EXISTS ${constraint}`);
      await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (source IN ${this.SOURCES})`);
    }

    // ── Live endpoint queries ─────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE live_query_run (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        run_key        text NOT NULL,
        device_id      text NOT NULL,
        hostname       text,
        -- Which backend answered. Not interchangeable: osquery gives live
        -- endpoint state, Velociraptor gives forensic artefacts, and Wazuh
        -- gives cached inventory. An analyst must know which they are reading.
        backend        text NOT NULL,
        query_key      text NOT NULL,
        query_title    text NOT NULL,
        parameters     jsonb NOT NULL DEFAULT '{}',
        status         text NOT NULL DEFAULT 'pending',
        -- Non-null only once rows have actually been returned. NULL means
        -- "we do not know yet", which is not the same as zero rows.
        row_count      int,
        rows           jsonb,
        error          text,
        -- The forensic-collection case: Velociraptor answers asynchronously.
        external_ref   text,
        requested_by   text NOT NULL,
        reason         text,
        correlation_id text,
        requested_at   timestamptz NOT NULL DEFAULT now(),
        completed_at   timestamptz,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT live_query_run_key_uk UNIQUE (tenant_id, run_key),
        CONSTRAINT live_query_run_backend_ck
          CHECK (backend IN ('osquery','velociraptor','wazuh')),
        CONSTRAINT live_query_run_status_ck
          CHECK (status IN ('pending','running','completed','partial','failed','unavailable')),
        -- A completed run must say how many rows it produced; a run that
        -- cannot answer that is not completed.
        CONSTRAINT live_query_run_completed_ck
          CHECK (status <> 'completed' OR row_count IS NOT NULL),
        -- A failed or unavailable run must say why. Silent failure is how an
        -- analyst concludes "nothing found" from "nothing ran".
        CONSTRAINT live_query_run_error_ck
          CHECK (status NOT IN ('failed','unavailable') OR error IS NOT NULL)
      )`);
    await q.query(`CREATE INDEX live_query_run_device_idx ON live_query_run(tenant_id, device_id, requested_at DESC)`);
    await q.query(`CREATE INDEX live_query_run_time_idx ON live_query_run(tenant_id, requested_at DESC)`);
    await q.query(`CREATE INDEX live_query_run_open_idx ON live_query_run(tenant_id, status) WHERE status IN ('pending','running')`);

    // ── Malware scan verdicts ─────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE malware_scan (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        scan_key       text NOT NULL,
        device_id      text,
        hostname       text,
        -- clamav | wazuh (endpoint ClamAV/VirusTotal/YARA rules) | defender
        -- (native Windows AV, read via Wazuh) | manual
        scanner        text NOT NULL,
        scanner_version text,
        file_path      text,
        sha256         text,
        file_size      bigint,
        verdict        text NOT NULL,
        malware_name   text,
        -- What was actually done about it, which is NOT implied by the verdict.
        action         text NOT NULL DEFAULT 'DETECTED',
        detail         text,
        raw            jsonb,
        scanned_at     timestamptz NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT malware_scan_key_uk UNIQUE (tenant_id, scan_key),
        CONSTRAINT malware_scan_scanner_ck
          CHECK (scanner IN ('clamav','wazuh','defender','manual')),
        -- 'error' is a first-class verdict. A scanner that could not run has
        -- NOT established that a file is clean, and collapsing the two is the
        -- single most dangerous simplification available here.
        CONSTRAINT malware_scan_verdict_ck
          CHECK (verdict IN ('clean','infected','suspicious','error')),
        CONSTRAINT malware_scan_action_ck
          CHECK (action IN ('DETECTED','QUARANTINED','BLOCKED','ALLOWED','FAILED')),
        -- An infected verdict without a malware name is unactionable.
        CONSTRAINT malware_scan_named_ck
          CHECK (verdict <> 'infected' OR malware_name IS NOT NULL),
        CONSTRAINT malware_scan_sha256_ck
          CHECK (sha256 IS NULL OR sha256 ~ '^[a-f0-9]{64}$')
      )`);
    await q.query(`CREATE INDEX malware_scan_device_idx ON malware_scan(tenant_id, device_id, scanned_at DESC)`);
    await q.query(`CREATE INDEX malware_scan_hash_idx ON malware_scan(tenant_id, sha256)`);
    await q.query(`CREATE INDEX malware_scan_infected_idx ON malware_scan(tenant_id, scanned_at DESC) WHERE verdict = 'infected'`);

    // ── Tenancy, exactly as migration 001 established it ──────────────────────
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

    // A scan verdict is evidence of what a scanner concluded at a point in
    // time. Retention may expire it; the application must not erase it.
    await q.query(`REVOKE UPDATE, DELETE ON malware_scan FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const table of ['malware_scan', 'live_query_run']) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }

    for (const [table, constraint] of [
      ['security_event', 'security_event_source_ck'],
      ['alert', 'alert_source_ck'],
      ['ioc', 'ioc_source_ck'],
    ]) {
      await q.query(`ALTER TABLE ${table} DROP CONSTRAINT IF EXISTS ${constraint}`);
      await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (source IN ${this.PRIOR_SOURCES})`);
    }

    await q.query(`ALTER TABLE security_event DROP CONSTRAINT IF EXISTS security_event_response_status_ck`);
    await q.query(`
      ALTER TABLE security_event
        DROP COLUMN IF EXISTS registry_key,
        DROP COLUMN IF EXISTS registry_value,
        DROP COLUMN IF EXISTS response_status`);
  }
}
