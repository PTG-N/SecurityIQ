import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch D1): digital experience monitoring.
 * docs/agent/EXPERIENCE.md sections 5 to 7.
 *
 * - experience_sample: one row per experience_sample event (the device's
 *   own aggregate of one report interval). Kept 7 days.
 * - experience_probe_result: one row per target per probe round. 7 days.
 * - experience_device_hour, experience_probe_hour, experience_app_hour:
 *   hourly rollups (sums, counts, maxima) per device, per device group and
 *   target, and per device group and application name. 90 days.
 * - experience_alert: probe and score degradation per device group.
 *
 * Experience data is not security telemetry: none of it goes to
 * security_event. No user name, path, URL path or window title has a
 * column here (the agent never sends one).
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security. Unlike the
 * evidence tables, DELETE is granted on these: retention purges them
 * (ExperienceService.retention); they are rollups, not evidence.
 */
export class Experience1736082000000 implements MigrationInterface {
  name = 'Experience1736082000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE experience_sample (
        id               bigserial PRIMARY KEY,
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        device_id        text NOT NULL,
        event_key        text NOT NULL,
        device_group     text,
        window_start     timestamptz NOT NULL,
        window_end       timestamptz NOT NULL,
        platform         text,
        os_build         text,
        cpu_avg_pct      real,
        cpu_max_pct      real,
        mem_avg_pct      real,
        mem_max_pct      real,
        disk_used_pct    real,
        disk_queue_avg   real,
        battery_health_pct real,
        boot_ms          real,
        logon_ms         real,
        crashes          integer NOT NULL DEFAULT 0,
        hangs            integer NOT NULL DEFAULT 0,
        network_kind     text,
        gateway_subnet   text,
        gateway_rtt_ms   real,
        gateway_loss_pct real,
        dns_ms           real,
        dns_ok           boolean,
        wifi_signal_pct  real,
        metrics          jsonb NOT NULL,
        received_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT experience_sample_event_uk UNIQUE (tenant_id, event_key),
        CONSTRAINT experience_sample_window_ck CHECK (window_end >= window_start),
        CONSTRAINT experience_sample_size_ck CHECK (length(device_id) <= 128 AND coalesce(length(os_build), 0) <= 128
          AND coalesce(length(gateway_subnet), 0) <= 32 AND crashes >= 0 AND hangs >= 0)
      )`);
    await q.query(`CREATE INDEX experience_sample_device_ix ON experience_sample (tenant_id, device_id, window_end DESC)`);
    await q.query(`CREATE INDEX experience_sample_time_ix ON experience_sample (tenant_id, window_end DESC)`);

    await q.query(`
      CREATE TABLE experience_probe_result (
        id               bigserial PRIMARY KEY,
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        device_id        text NOT NULL,
        event_key        text NOT NULL,
        device_group     text,
        target_id        text NOT NULL,
        host             text NOT NULL,
        via              text NOT NULL,
        ok               boolean NOT NULL,
        status           integer NOT NULL DEFAULT 0,
        dns_ms           real,
        connect_ms       real,
        tls_ms           real,
        ttfb_ms          real,
        total_ms         real,
        slow             boolean NOT NULL DEFAULT false,
        error            text,
        observed_at      timestamptz NOT NULL,
        received_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT experience_probe_result_uk UNIQUE (tenant_id, event_key, target_id),
        CONSTRAINT experience_probe_target_ck CHECK (target_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT experience_probe_via_ck CHECK (via IN ('direct', 'access_gateway')),
        CONSTRAINT experience_probe_error_ck CHECK (error IS NULL OR error IN
          ('dns', 'connect', 'tls', 'timeout', 'proxy', 'redirect_off_host', 'status', 'budget', 'other')),
        CONSTRAINT experience_probe_size_ck CHECK (length(host) <= 253 AND status BETWEEN 0 AND 999)
      )`);
    await q.query(`CREATE INDEX experience_probe_target_ix ON experience_probe_result (tenant_id, target_id, observed_at DESC)`);
    await q.query(`CREATE INDEX experience_probe_device_ix ON experience_probe_result (tenant_id, device_id, observed_at DESC)`);

    await q.query(`
      CREATE TABLE experience_device_hour (
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        device_id        text NOT NULL,
        hour             timestamptz NOT NULL,
        device_group     text,
        os_build         text,
        gateway_subnet   text,
        samples          integer NOT NULL DEFAULT 0,
        cpu_sum          double precision NOT NULL DEFAULT 0,
        cpu_n            integer NOT NULL DEFAULT 0,
        cpu_max          real,
        mem_sum          double precision NOT NULL DEFAULT 0,
        mem_n            integer NOT NULL DEFAULT 0,
        mem_max          real,
        queue_sum        double precision NOT NULL DEFAULT 0,
        queue_n          integer NOT NULL DEFAULT 0,
        gw_sum           double precision NOT NULL DEFAULT 0,
        gw_n             integer NOT NULL DEFAULT 0,
        dns_sum          double precision NOT NULL DEFAULT 0,
        dns_n            integer NOT NULL DEFAULT 0,
        dns_fail         integer NOT NULL DEFAULT 0,
        crashes          integer NOT NULL DEFAULT 0,
        hangs            integer NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, device_id, hour)
      )`);
    await q.query(`CREATE INDEX experience_device_hour_time_ix ON experience_device_hour (tenant_id, hour DESC)`);

    await q.query(`
      CREATE TABLE experience_probe_hour (
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        group_key        text NOT NULL,
        target_id        text NOT NULL,
        hour             timestamptz NOT NULL,
        n                integer NOT NULL DEFAULT 0,
        ok_n             integer NOT NULL DEFAULT 0,
        slow_n           integer NOT NULL DEFAULT 0,
        ttfb_sum         double precision NOT NULL DEFAULT 0,
        ttfb_n           integer NOT NULL DEFAULT 0,
        ttfb_max         real,
        PRIMARY KEY (tenant_id, group_key, target_id, hour)
      )`);

    await q.query(`
      CREATE TABLE experience_app_hour (
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        group_key        text NOT NULL,
        app              text NOT NULL,
        hour             timestamptz NOT NULL,
        crashes          integer NOT NULL DEFAULT 0,
        hangs            integer NOT NULL DEFAULT 0,
        devices          text[] NOT NULL DEFAULT '{}',
        PRIMARY KEY (tenant_id, group_key, app, hour),
        CONSTRAINT experience_app_name_ck CHECK (length(app) BETWEEN 1 AND 64)
      )`);

    await q.query(`
      CREATE TABLE experience_alert (
        id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id          uuid NOT NULL REFERENCES tenant(id),
        kind               text NOT NULL,
        group_key          text NOT NULL,
        subject            text NOT NULL DEFAULT '',
        state              text NOT NULL DEFAULT 'open',
        opened_at          timestamptz NOT NULL DEFAULT now(),
        last_evaluated_at  timestamptz NOT NULL DEFAULT now(),
        resolved_at        timestamptz,
        resolution         text,
        detail             jsonb NOT NULL DEFAULT '{}'::jsonb,
        CONSTRAINT experience_alert_kind_ck CHECK (kind IN ('probe_degraded', 'probe_slow', 'score_degraded')),
        CONSTRAINT experience_alert_state_ck CHECK (state IN ('open', 'resolved')),
        CONSTRAINT experience_alert_resolved_ck CHECK ((state = 'resolved') = (resolved_at IS NOT NULL)),
        CONSTRAINT experience_alert_size_ck CHECK (length(group_key) <= 64 AND length(subject) <= 64)
      )`);
    await q.query(`CREATE UNIQUE INDEX experience_alert_open_uk ON experience_alert (tenant_id, kind, group_key, subject) WHERE state = 'open'`);
    await q.query(`CREATE INDEX experience_alert_time_ix ON experience_alert (tenant_id, opened_at DESC)`);

    for (const t of ['experience_sample', 'experience_probe_result', 'experience_device_hour', 'experience_probe_hour',
      'experience_app_hour', 'experience_alert']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE TRUNCATE ON ${t} FROM securityiq_app`);
    }
    for (const s of ['experience_sample_id_seq', 'experience_probe_result_id_seq']) {
      await q.query(`GRANT USAGE, SELECT ON SEQUENCE ${s} TO securityiq_app`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const t of ['experience_alert', 'experience_app_hour', 'experience_probe_hour', 'experience_device_hour',
      'experience_probe_result', 'experience_sample']) {
      await q.query(`DROP TABLE IF EXISTS ${t}`);
    }
  }
}
