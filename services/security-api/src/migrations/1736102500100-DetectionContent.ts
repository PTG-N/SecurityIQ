import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane detcontent (docs/agent/DETECTION-CONTENT.md 5): Sigma-style detection
 * content, SME EDR-02 and NFR-11.
 *
 * - detection_content_hit: every rule hit from the device (agent detection
 *   events) or the server engine, with its lifecycle and outcome
 *   (raised / shadow / suppressed), anchor event, risk score and latency.
 * - detection_content_exception: typed, expiring, audited suppressions.
 * - detection_content_lifecycle_request: shadow -> active requests, approved
 *   by a DIFFERENT person (CHECK).
 * - detection_content_disposition: analyst verdicts on alerts and shadow
 *   hits (true_positive / benign_positive / false_positive).
 * - detection_content_ruleset: published per-tenant rule sets.
 * - detection_content_simulation: attack-simulation runs, results computed
 *   by the server from the hits.
 * - detection_content_cursor: the engine's read positions.
 *
 * Rule lifecycle state reuses detection_rule (domain 'edr_behaviour').
 * ADDITIVE ONLY: seven new tables with FORCED row-level security.
 */
export class DetectionContent1736102500100 implements MigrationInterface {
  name = 'DetectionContent1736102500100';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE detection_content_hit (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        rule_id           text NOT NULL,
        rule_version      integer NOT NULL,
        device_id         text NOT NULL,
        source            text NOT NULL,
        lifecycle         text NOT NULL,
        outcome           text NOT NULL,
        anchor_event_key  text NOT NULL,
        anchor_event_type text NOT NULL,
        occurred_at       timestamptz NOT NULL,
        recorded_at       timestamptz NOT NULL DEFAULT now(),
        detection_key     text,
        alert_id          uuid,
        exception_id      text,
        latency_ms        integer,
        risk_score        integer,
        criticality       text,
        ruleset_version   text,
        evidence          jsonb NOT NULL DEFAULT '{}',
        CONSTRAINT detection_content_hit_uk UNIQUE (tenant_id, rule_id, device_id, anchor_event_key, source),
        CONSTRAINT detection_content_hit_source_ck CHECK (source IN ('agent', 'server')),
        CONSTRAINT detection_content_hit_lifecycle_ck CHECK (lifecycle IN ('shadow', 'active')),
        CONSTRAINT detection_content_hit_outcome_ck CHECK (outcome IN ('raised', 'shadow', 'suppressed', 'generation_off')),
        CONSTRAINT detection_content_hit_rule_ck CHECK (rule_id ~ '^SIQ-[A-Z0-9-]{5,24}$'),
        CONSTRAINT detection_content_hit_risk_ck CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100))
      )`);
    await q.query(`CREATE INDEX detection_content_hit_rule_ix ON detection_content_hit (tenant_id, rule_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX detection_content_hit_device_ix ON detection_content_hit (tenant_id, device_id, occurred_at DESC)`);
    await q.query(`
      CREATE TABLE detection_content_exception (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        rule_id        text NOT NULL,
        field          text NOT NULL,
        op             text NOT NULL,
        value          text NOT NULL,
        reason         text NOT NULL,
        expires_at     timestamptz NOT NULL,
        created_by     text NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        revoked_by     text,
        revoked_at     timestamptz,
        revoke_reason  text,
        CONSTRAINT detection_content_exception_op_ck CHECK (op IN ('equals', 'contains', 'startswith', 'endswith')),
        CONSTRAINT detection_content_exception_expiry_ck CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
        CONSTRAINT detection_content_exception_size_ck CHECK (length(value) BETWEEN 1 AND 256 AND length(reason) BETWEEN 10 AND 1000)
      )`);
    await q.query(`CREATE INDEX detection_content_exception_rule_ix ON detection_content_exception (tenant_id, rule_id)`);
    await q.query(`
      CREATE TABLE detection_content_lifecycle_request (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        rule_id         text NOT NULL,
        from_status     text NOT NULL,
        to_status       text NOT NULL,
        reason          text NOT NULL,
        requested_by    text NOT NULL,
        requested_at    timestamptz NOT NULL DEFAULT now(),
        status          text NOT NULL DEFAULT 'pending',
        decided_by      text,
        decided_at      timestamptz,
        decision_note   text,
        small_sample    boolean NOT NULL DEFAULT false,
        metrics         jsonb,
        CONSTRAINT detection_content_lr_status_ck CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn')),
        CONSTRAINT detection_content_lr_to_ck CHECK (to_status = 'active' AND from_status = 'shadow'),
        -- Separation of duties: the approver is never the requester.
        CONSTRAINT detection_content_lr_sod_ck CHECK (decided_by IS NULL OR decided_by <> requested_by),
        CONSTRAINT detection_content_lr_size_ck CHECK (length(reason) BETWEEN 10 AND 1000 AND coalesce(length(decision_note), 0) <= 1000)
      )`);
    await q.query(`CREATE UNIQUE INDEX detection_content_lr_pending_uk ON detection_content_lifecycle_request (tenant_id, rule_id) WHERE status = 'pending'`);
    await q.query(`
      CREATE TABLE detection_content_disposition (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        alert_id      uuid,
        hit_id        uuid,
        rule_id       text NOT NULL,
        lifecycle     text NOT NULL,
        occurred_at   timestamptz NOT NULL,
        disposition   text NOT NULL,
        note          text,
        decided_by    text NOT NULL,
        decided_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detection_content_disp_ck CHECK (disposition IN ('true_positive', 'benign_positive', 'false_positive')),
        CONSTRAINT detection_content_disp_target_ck CHECK ((alert_id IS NULL) <> (hit_id IS NULL)),
        CONSTRAINT detection_content_disp_note_ck CHECK (coalesce(length(note), 0) <= 1000)
      )`);
    await q.query(`CREATE UNIQUE INDEX detection_content_disp_alert_uk ON detection_content_disposition (tenant_id, alert_id) WHERE alert_id IS NOT NULL`);
    await q.query(`CREATE UNIQUE INDEX detection_content_disp_hit_uk ON detection_content_disposition (tenant_id, hit_id) WHERE hit_id IS NOT NULL`);
    await q.query(`CREATE INDEX detection_content_disp_rule_ix ON detection_content_disposition (tenant_id, rule_id, occurred_at DESC)`);
    await q.query(`
      CREATE TABLE detection_content_ruleset (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        version         text NOT NULL,
        library_version text NOT NULL,
        content_sha256  text NOT NULL,
        size            integer NOT NULL,
        rules_active    integer NOT NULL,
        rules_shadow    integer NOT NULL,
        exceptions      integer NOT NULL,
        release_sha256  text,
        trigger         text NOT NULL,
        reason          text,
        published_by    text NOT NULL,
        published_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT detection_content_ruleset_uk UNIQUE (tenant_id, version),
        CONSTRAINT detection_content_ruleset_sha_ck CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT detection_content_ruleset_trigger_ck CHECK (trigger IN ('manual', 'auto'))
      )`);
    await q.query(`
      CREATE TABLE detection_content_simulation (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        device_id     text NOT NULL,
        platform      text NOT NULL,
        label         text NOT NULL,
        started_at    timestamptz NOT NULL,
        finished_at   timestamptz NOT NULL,
        scenarios     jsonb NOT NULL,
        results       jsonb NOT NULL DEFAULT '[]',
        detected      integer NOT NULL DEFAULT 0,
        total         integer NOT NULL DEFAULT 0,
        requested_by  text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        evaluated_at  timestamptz,
        CONSTRAINT detection_content_sim_window_ck CHECK (finished_at >= started_at AND finished_at <= started_at + interval '6 hours'),
        CONSTRAINT detection_content_sim_label_ck CHECK (length(label) BETWEEN 1 AND 200)
      )`);
    await q.query(`
      CREATE TABLE detection_content_cursor (
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        pipeline     text NOT NULL,
        cursor_at    timestamptz NOT NULL,
        last_run_at  timestamptz,
        last_error   text,
        processed    bigint NOT NULL DEFAULT 0,
        hits         bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, pipeline),
        CONSTRAINT detection_content_cursor_ck CHECK (pipeline IN ('raw', 'signal'))
      )`);
    for (const t of ['detection_content_hit', 'detection_content_exception', 'detection_content_lifecycle_request',
      'detection_content_disposition', 'detection_content_ruleset', 'detection_content_simulation', 'detection_content_cursor']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const t of ['detection_content_cursor', 'detection_content_simulation', 'detection_content_ruleset', 'detection_content_disposition',
      'detection_content_lifecycle_request', 'detection_content_exception', 'detection_content_hit']) {
      await q.query(`DROP TABLE IF EXISTS ${t}`);
    }
  }
}
