import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (1b): the in-house network scanner (docs/agent/SCANNER.md).
 *
 * - network_scan_range: CIDR ranges a tenant has approved for scanning
 *   (admin, audited). A job may only name targets inside an active range.
 * - network_scanner_token: which agent enrolment tokens were issued for a
 *   scanner. A device enrolled with one of them may register as a scanner;
 *   no other device can.
 * - network_scanner: the scanner nodes (a device identity of type scanner),
 *   their own --allow list and health.
 * - network_scan_schedule: recurring scans; approved once.
 * - network_scan_job: one scan, its approval, its signed dispatch and its
 *   outcome. Ad-hoc jobs need an approval by another person; jobs of an
 *   approved schedule carry the schedule as their approval.
 * - network_scan_host: what each job saw per live host (open ports and
 *   services), insert-only.
 * - vulnerability (shared findings store, additive columns only):
 *   finding_type (vulnerability | exposure | misconfiguration), cpe and
 *   host_address, so network findings and agent CVE matches live in one
 *   table.
 *
 * ADDITIVE ONLY. FORCED row-level security on every new table.
 */
export class NetworkScan1736010000000 implements MigrationInterface {
  name = 'NetworkScan1736010000000';

  private readonly tables = [
    'network_scan_range', 'network_scanner_token', 'network_scanner', 'network_scan_schedule', 'network_scan_job', 'network_scan_host',
  ];

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE network_scan_range (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        cidr         text NOT NULL,
        label        text NOT NULL,
        status       text NOT NULL DEFAULT 'active',
        created_by   text NOT NULL,
        created_at   timestamptz NOT NULL DEFAULT now(),
        retired_by   text,
        retired_at   timestamptz,
        retire_reason text,
        CONSTRAINT network_scan_range_status_ck CHECK (status IN ('active', 'retired')),
        CONSTRAINT network_scan_range_text_ck CHECK (length(cidr) <= 64 AND length(label) BETWEEN 1 AND 200
          AND coalesce(length(retire_reason), 0) <= 500)
      )`);
    await q.query(`CREATE UNIQUE INDEX network_scan_range_active_uk ON network_scan_range (tenant_id, cidr) WHERE status = 'active'`);

    await q.query(`
      CREATE TABLE network_scanner_token (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        token_id     uuid NOT NULL REFERENCES agent_enrolment_token(id),
        name         text NOT NULL,
        created_by   text NOT NULL,
        created_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT network_scanner_token_uk UNIQUE (tenant_id, token_id),
        CONSTRAINT network_scanner_token_name_ck CHECK (length(name) BETWEEN 1 AND 100)
      )`);

    await q.query(`
      CREATE TABLE network_scanner (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        device_id      text NOT NULL,
        name           text NOT NULL,
        hostname       text,
        version        text,
        status         text NOT NULL DEFAULT 'active',
        state          text NOT NULL DEFAULT 'idle',
        current_job    text,
        allow_ranges   text[] NOT NULL DEFAULT '{}',
        profiles       text[] NOT NULL DEFAULT '{}',
        icmp           boolean NOT NULL DEFAULT false,
        registered_at  timestamptz NOT NULL DEFAULT now(),
        last_seen_at   timestamptz,
        revoked_at     timestamptz,
        revoked_by     text,
        CONSTRAINT network_scanner_uk UNIQUE (tenant_id, device_id),
        CONSTRAINT network_scanner_device_ck CHECK (device_id ~ '^DEV-[0-9A-F]{16}$'),
        CONSTRAINT network_scanner_status_ck CHECK (status IN ('active', 'revoked')),
        CONSTRAINT network_scanner_state_ck CHECK (state IN ('idle', 'running')),
        CONSTRAINT network_scanner_text_ck CHECK (length(name) <= 100 AND coalesce(length(hostname), 0) <= 253
          AND coalesce(length(version), 0) <= 64 AND coalesce(length(current_job), 0) <= 64)
      )`);

    await q.query(`
      CREATE TABLE network_scan_schedule (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        name                text NOT NULL,
        scanner_device_id   text NOT NULL,
        targets             text[] NOT NULL,
        profile             text NOT NULL,
        max_probes_per_second          int NOT NULL,
        max_probes_per_host_per_second int NOT NULL,
        max_concurrency     int NOT NULL,
        top_ports           int NOT NULL,
        allow_anonymous_ftp boolean NOT NULL DEFAULT false,
        interval_hours      int NOT NULL,
        window_minutes      int NOT NULL,
        status              text NOT NULL DEFAULT 'pending_approval',
        reason              text,
        created_by          text NOT NULL,
        created_at          timestamptz NOT NULL DEFAULT now(),
        approved_by         text,
        approved_at         timestamptz,
        decided_note        text,
        next_run_at         timestamptz,
        last_run_at         timestamptz,
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT network_scan_schedule_status_ck CHECK (status IN ('pending_approval', 'active', 'rejected', 'disabled')),
        CONSTRAINT network_scan_schedule_profile_ck CHECK (profile IN ('discovery', 'standard', 'tls-only')),
        CONSTRAINT network_scan_schedule_interval_ck CHECK (interval_hours BETWEEN 1 AND 2160 AND window_minutes BETWEEN 15 AND 1440),
        CONSTRAINT network_scan_schedule_sod_ck CHECK (approved_by IS NULL OR approved_by <> created_by)
      )`);

    await q.query(`
      CREATE TABLE network_scan_job (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        job_key             text NOT NULL,
        scanner_device_id   text NOT NULL,
        schedule_id         uuid REFERENCES network_scan_schedule(id),
        profile             text NOT NULL,
        targets             text[] NOT NULL,
        approved_ranges     text[] NOT NULL,
        max_probes_per_second          int NOT NULL,
        max_probes_per_host_per_second int NOT NULL,
        max_concurrency     int NOT NULL,
        top_ports           int NOT NULL,
        allow_anonymous_ftp boolean NOT NULL DEFAULT false,
        not_before          timestamptz NOT NULL,
        not_after           timestamptz NOT NULL,
        issued_at           timestamptz,
        expires_at          timestamptz,
        status              text NOT NULL,
        reason              text,
        requested_by        text NOT NULL,
        approved_by         text,
        approved_at         timestamptz,
        approval_ref        text,
        decided_note        text,
        dispatched_at       timestamptz,
        acknowledged_at     timestamptz,
        finished_at         timestamptz,
        refusal_reason      text,
        hosts_up            int NOT NULL DEFAULT 0,
        findings_count      int NOT NULL DEFAULT 0,
        probe_count         int NOT NULL DEFAULT 0,
        probe_log_sha256    text,
        result_summary      jsonb,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT network_scan_job_key_uk UNIQUE (tenant_id, job_key),
        CONSTRAINT network_scan_job_key_ck CHECK (job_key ~ '^nsj-[0-9a-f]{24}$'),
        CONSTRAINT network_scan_job_status_ck CHECK (status IN ('pending_approval', 'approved', 'rejected', 'dispatched', 'running',
          'completed', 'partial', 'failed', 'refused', 'expired', 'cancelled')),
        CONSTRAINT network_scan_job_profile_ck CHECK (profile IN ('discovery', 'standard', 'tls-only')),
        CONSTRAINT network_scan_job_window_ck CHECK (not_after > not_before AND not_after - not_before <= interval '24 hours'),
        CONSTRAINT network_scan_job_sod_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        -- Nothing is dispatched without an approval reference.
        CONSTRAINT network_scan_job_approval_ck CHECK (status IN ('pending_approval', 'rejected', 'cancelled') OR approval_ref IS NOT NULL),
        CONSTRAINT network_scan_job_sha_ck CHECK (probe_log_sha256 IS NULL OR probe_log_sha256 ~ '^[0-9a-f]{64}$')
      )`);
    await q.query(`CREATE INDEX network_scan_job_dispatch_ix ON network_scan_job (tenant_id, scanner_device_id, status, not_before)`);
    await q.query(`CREATE INDEX network_scan_job_recent_ix ON network_scan_job (tenant_id, created_at DESC)`);

    await q.query(`
      CREATE TABLE network_scan_host (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        job_id       uuid NOT NULL REFERENCES network_scan_job(id),
        address      text NOT NULL,
        name         text,
        device_id    text,
        method       text,
        ports        jsonb NOT NULL DEFAULT '[]',
        observed_at  timestamptz NOT NULL,
        CONSTRAINT network_scan_host_uk UNIQUE (tenant_id, job_id, address)
      )`);
    await q.query(`CREATE INDEX network_scan_host_addr_ix ON network_scan_host (tenant_id, address, observed_at DESC)`);

    // Shared findings store: additive columns (IF NOT EXISTS, so the agent
    // CVE-matching lane may add the same ones).
    await q.query(`ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS finding_type text`);
    await q.query(`ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS cpe text`);
    await q.query(`ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS host_address text`);
    await q.query(`
      DO $$ BEGIN
        ALTER TABLE vulnerability ADD CONSTRAINT vulnerability_finding_type_ck
          CHECK (finding_type IS NULL OR finding_type IN ('vulnerability', 'exposure', 'misconfiguration'));
      EXCEPTION WHEN duplicate_object THEN NULL; END $$`);
    await q.query(`CREATE INDEX IF NOT EXISTS vulnerability_host_address_ix ON vulnerability (tenant_id, host_address) WHERE host_address IS NOT NULL`);

    for (const t of this.tables) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT, UPDATE ON network_scan_range, network_scanner, network_scan_schedule, network_scan_job TO securityiq_app`);
    await q.query(`GRANT SELECT, INSERT ON network_scanner_token, network_scan_host TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON ${this.tables.join(', ')} FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS vulnerability_host_address_ix`);
    await q.query(`ALTER TABLE vulnerability DROP CONSTRAINT IF EXISTS vulnerability_finding_type_ck`);
    for (const t of [...this.tables].reverse()) await q.query(`DROP TABLE IF EXISTS ${t}`);
    // The vulnerability columns stay: other writers may use them.
  }
}
