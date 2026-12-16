import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 15, scope lane itops (docs/agent/scope/itops.md): the IT
 * operations records behind the Endpoint Central replacement endpoints.
 *
 * - itops_patch_catalogue: patches added by hand, and the required-baseline
 *   flag (patches the agents report come from patch_status events).
 * - itops_patch_rollout: staged patch rollouts (waves of devices; each
 *   device's install is an ordinary INSTALL_PATCHES response action).
 * - itops_maintenance_window: two-person maintenance windows, published into
 *   the signed `patch` policy section when approved.
 * - itops_eol_product, itops_eol_sync: software end-of-life data imported
 *   from a document or bundle, and the import history.
 * - itops_software_policy: software declared approved or unauthorized.
 * - itops_software_catalog: deployable entries over signed software packages.
 * - itops_sensor_rollout: tracked agent install requests (no remote execution).
 * - itops_agent_job: read-only agent jobs, each bound to one signed command.
 * - itops_assessment: IT hygiene assessment runs.
 *
 * ADDITIVE ONLY: new tables, each with FORCED row-level security. No existing
 * table, constraint or decision gate is touched. No column holds a script,
 * query string or command line.
 */
const TABLES = [
  'itops_patch_catalogue', 'itops_patch_rollout', 'itops_maintenance_window', 'itops_eol_product',
  'itops_eol_sync', 'itops_software_policy', 'itops_software_catalog', 'itops_sensor_rollout',
  'itops_agent_job', 'itops_assessment',
];

export class ItOps1736091400000 implements MigrationInterface {
  name = 'ItOps1736091400000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE itops_patch_catalogue (
        id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id          uuid NOT NULL REFERENCES tenant(id),
        patch_id           text NOT NULL,
        title              text NOT NULL DEFAULT '',
        classification     text NOT NULL DEFAULT 'other',
        severity           text NOT NULL DEFAULT 'low',
        platform           text,
        source             text NOT NULL DEFAULT 'manual',
        required_baseline  boolean NOT NULL DEFAULT false,
        required_set_by    text,
        required_set_at    timestamptz,
        created_by         text NOT NULL,
        created_at         timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT itops_patch_catalogue_uk UNIQUE (tenant_id, patch_id),
        CONSTRAINT itops_patch_catalogue_id_ck CHECK (patch_id ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
        CONSTRAINT itops_patch_catalogue_class_ck CHECK (classification IN
          ('security','critical','definition','rollup','update','feature','driver','upgrade','tool','other')),
        CONSTRAINT itops_patch_catalogue_sev_ck CHECK (severity IN ('info','low','medium','high','critical')),
        CONSTRAINT itops_patch_catalogue_platform_ck CHECK (platform IS NULL OR platform IN ('windows','linux','darwin')),
        CONSTRAINT itops_patch_catalogue_source_ck CHECK (source IN ('manual','assessment')),
        CONSTRAINT itops_patch_catalogue_title_ck CHECK (length(title) <= 300)
      )`);

    await q.query(`
      CREATE TABLE itops_patch_rollout (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        rollout_key      text NOT NULL,
        patch_ids        text[] NOT NULL,
        waves            jsonb NOT NULL,
        current_wave     integer NOT NULL DEFAULT 1,
        state            text NOT NULL DEFAULT 'running',
        max_failures     integer NOT NULL DEFAULT 0,
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        halted_by        text,
        halted_at        timestamptz,
        halt_reason      text,
        CONSTRAINT itops_patch_rollout_uk UNIQUE (tenant_id, rollout_key),
        CONSTRAINT itops_patch_rollout_state_ck CHECK (state IN ('running','halted','completed')),
        CONSTRAINT itops_patch_rollout_waves_ck CHECK (jsonb_typeof(waves) = 'array'),
        CONSTRAINT itops_patch_rollout_fail_ck CHECK (max_failures >= 0),
        CONSTRAINT itops_patch_rollout_halt_ck CHECK ((state = 'halted') = (halted_at IS NOT NULL))
      )`);

    await q.query(`
      CREATE TABLE itops_maintenance_window (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        name            text NOT NULL,
        device_group    text,
        days            text[] NOT NULL,
        start_time      text NOT NULL,
        end_time        text NOT NULL,
        timezone        text NOT NULL,
        state           text NOT NULL DEFAULT 'proposed',
        reason          text NOT NULL DEFAULT '',
        proposed_by     text NOT NULL,
        proposed_at     timestamptz NOT NULL DEFAULT now(),
        approved_by     text,
        approved_at     timestamptz,
        revoked_by      text,
        revoked_at      timestamptz,
        policy_version  text,
        CONSTRAINT itops_mw_state_ck CHECK (state IN ('proposed','approved','revoked')),
        CONSTRAINT itops_mw_time_ck CHECK (start_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'
          AND end_time ~ '^(([01][0-9]|2[0-3]):[0-5][0-9]|24:00)$' AND start_time <> end_time),
        CONSTRAINT itops_mw_two_person_ck CHECK (approved_by IS NULL OR approved_by <> proposed_by),
        CONSTRAINT itops_mw_approved_ck CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
        CONSTRAINT itops_mw_size_ck CHECK (length(name) BETWEEN 1 AND 120 AND length(reason) <= 500
          AND cardinality(days) BETWEEN 1 AND 7 AND length(timezone) <= 64)
      )`);

    await q.query(`
      CREATE TABLE itops_eol_product (
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        product_key   text NOT NULL,
        name          text NOT NULL,
        match_names   text[] NOT NULL,
        cycles        jsonb NOT NULL,
        source        text NOT NULL,
        imported_at   timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, product_key),
        CONSTRAINT itops_eol_product_key_ck CHECK (product_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT itops_eol_product_cycles_ck CHECK (jsonb_typeof(cycles) = 'array')
      )`);
    await q.query(`
      CREATE TABLE itops_eol_sync (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        source           text NOT NULL,
        status           text NOT NULL,
        version          text,
        document_sha256  text,
        products         integer NOT NULL DEFAULT 0,
        error            text,
        started_by       text NOT NULL,
        started_at       timestamptz NOT NULL DEFAULT now(),
        finished_at      timestamptz,
        CONSTRAINT itops_eol_sync_status_ck CHECK (status IN ('succeeded','failed'))
      )`);
    await q.query(`CREATE INDEX itops_eol_sync_time_ix ON itops_eol_sync (tenant_id, started_at DESC)`);

    await q.query(`
      CREATE TABLE itops_software_policy (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        name_glob        text NOT NULL,
        publisher_glob   text,
        verdict          text NOT NULL,
        reason           text NOT NULL DEFAULT '',
        origin           text NOT NULL DEFAULT 'manual',
        active           boolean NOT NULL DEFAULT true,
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        deactivated_by   text,
        deactivated_at   timestamptz,
        CONSTRAINT itops_sw_policy_verdict_ck CHECK (verdict IN ('approved','unauthorized')),
        CONSTRAINT itops_sw_policy_glob_ck CHECK (length(name_glob) BETWEEN 1 AND 256 AND coalesce(length(publisher_glob), 0) <= 256),
        CONSTRAINT itops_sw_policy_active_ck CHECK (active = (deactivated_at IS NULL))
      )`);
    await q.query(`CREATE UNIQUE INDEX itops_sw_policy_active_uk ON itops_software_policy (tenant_id, lower(name_glob), verdict) WHERE active`);

    await q.query(`
      CREATE TABLE itops_software_catalog (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        software_id      text NOT NULL,
        name             text NOT NULL,
        publisher        text NOT NULL DEFAULT '',
        version          text NOT NULL DEFAULT '',
        category         text NOT NULL DEFAULT 'application',
        description      text NOT NULL DEFAULT '',
        active           boolean NOT NULL DEFAULT true,
        created_by       text NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now(),
        deactivated_by   text,
        deactivated_at   timestamptz,
        CONSTRAINT itops_sw_catalog_id_ck CHECK (software_id ~ '^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$'),
        CONSTRAINT itops_sw_catalog_size_ck CHECK (length(name) BETWEEN 1 AND 200 AND length(publisher) <= 200
          AND length(version) <= 64 AND length(category) <= 64 AND length(description) <= 2000),
        CONSTRAINT itops_sw_catalog_active_ck CHECK (active = (deactivated_at IS NULL))
      )`);
    await q.query(`CREATE UNIQUE INDEX itops_sw_catalog_active_uk ON itops_software_catalog (tenant_id, software_id) WHERE active`);

    await q.query(`
      CREATE TABLE itops_sensor_rollout (
        id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        candidate_key        text NOT NULL,
        hostname             text,
        address              text,
        source               text NOT NULL,
        method               text NOT NULL,
        state                text NOT NULL DEFAULT 'requested',
        note                 text NOT NULL DEFAULT '',
        attempts             integer NOT NULL DEFAULT 1,
        requested_by         text NOT NULL,
        requested_at         timestamptz NOT NULL DEFAULT now(),
        deadline_at          timestamptz NOT NULL,
        installed_device_id  text,
        installed_at         timestamptz,
        CONSTRAINT itops_sensor_rollout_uk UNIQUE (tenant_id, candidate_key),
        CONSTRAINT itops_sensor_rollout_state_ck CHECK (state IN ('requested','installed','failed')),
        CONSTRAINT itops_sensor_rollout_method_ck CHECK (method IN ('ticket','software_distribution')),
        CONSTRAINT itops_sensor_rollout_source_ck CHECK (source IN ('network_scan','directory')),
        CONSTRAINT itops_sensor_rollout_size_ck CHECK (length(candidate_key) <= 256 AND length(note) <= 500)
      )`);

    await q.query(`
      CREATE TABLE itops_agent_job (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        job_key        text NOT NULL,
        device_id      text NOT NULL,
        job_id         text NOT NULL,
        command_id     uuid,
        state          text NOT NULL DEFAULT 'issued',
        requested_by   text NOT NULL,
        requested_at   timestamptz NOT NULL DEFAULT now(),
        cancelled_by   text,
        cancelled_at   timestamptz,
        CONSTRAINT itops_agent_job_uk UNIQUE (tenant_id, job_key),
        CONSTRAINT itops_agent_job_id_ck CHECK (job_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT itops_agent_job_state_ck CHECK (state IN ('issued','cancelled'))
      )`);
    await q.query(`CREATE INDEX itops_agent_job_device_ix ON itops_agent_job (tenant_id, device_id, requested_at DESC)`);

    await q.query(`
      CREATE TABLE itops_assessment (
        id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id  uuid NOT NULL REFERENCES tenant(id),
        run_by     text NOT NULL,
        run_at     timestamptz NOT NULL DEFAULT now(),
        summary    jsonb NOT NULL
      )`);
    await q.query(`CREATE INDEX itops_assessment_time_ix ON itops_assessment (tenant_id, run_at DESC)`);

    for (const t of TABLES) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      // Records, not evidence of an attack: updates are needed (state
      // transitions); DELETE only where an import replaces its rows.
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`GRANT DELETE ON itops_eol_product TO securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const t of [...TABLES].reverse()) await q.query(`DROP TABLE IF EXISTS ${t}`);
  }
}
