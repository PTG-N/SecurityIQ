import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Initial SecurityIQ schema.
 *
 * ── WHY THIS MIGRATION LOOKS THE WAY IT DOES ─────────────────────────────────
 *
 * 1. NON-OWNER APPLICATION ROLE + FORCE ROW LEVEL SECURITY.
 *    PostgreSQL exempts a table's OWNER from RLS policies unless FORCE ROW
 *    LEVEL SECURITY is set. An application that connects as the role owning its
 *    tables therefore has RLS policies that look correct, pass review, and
 *    enforce nothing. This migration runs as the owner and creates a SEPARATE,
 *    non-owner `securityiq_app` role for the application, then forces RLS.
 *    Connect the API as securityiq_app. Never as the owner.
 *
 * 2. APPEND-ONLY AUDIT. UPDATE and DELETE are revoked on audit_log at the
 *    database level, so "append-only" is a permission, not a convention.
 *
 * 3. NO HARD DELETE ON EVIDENCE. p.29: "preserve audit evidence — do not delete
 *    or alter raw events or artifacts." DELETE is revoked on evidence.
 *
 * 4. RLS IS NOT APPLIED to outbox_event, graph_checkpoint or tenant. These are
 *    infrastructure tables driven by background workers that legitimately run
 *    without a tenant context, and no user-facing endpoint reads them. Access is
 *    restricted by GRANT instead. This is a deliberate, documented exception —
 *    not an oversight.
 */
export class InitialSchema1735689600000 implements MigrationInterface {
  name = 'InitialSchema1735689600000';

  /** Tenant-scoped tables that get RLS. */
  private readonly tenantTables = [
    'app_user', 'endpoint', 'device_agent', 'evidence', 'posture_snapshot',
    'rule_result', 'ai_agent', 'ai_agent_action', 'risk_case', 'response_action',
    'decision_gate_evaluation', 'policy', 'policy_version', 'detection_rule',
    'guardrail', 'exception_record', 'control', 'connection_event', 'change_event',
    'audit_log', 'ai_reasoning_receipt',
  ];

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`CREATE EXTENSION IF NOT EXISTS "pgcrypto"`);

    // ── Application role ─────────────────────────────────────────────────────
    await q.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securityiq_app') THEN
          CREATE ROLE securityiq_app LOGIN PASSWORD 'securityiq_app';
        END IF;
      END $$;
    `);
    await q.query(`GRANT CONNECT ON DATABASE ${await this.currentDb(q)} TO securityiq_app`);
    await q.query(`GRANT USAGE ON SCHEMA public TO securityiq_app`);

    // ── Tables ───────────────────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE tenant (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        slug                  text NOT NULL UNIQUE,
        name                  text NOT NULL,
        residency_region      text NOT NULL DEFAULT 'eu-west',
        enrolment_secret_hash text,
        created_at            timestamptz NOT NULL DEFAULT now()
      )`);

    await q.query(`
      CREATE TABLE app_user (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        email        text NOT NULL,
        display_name text NOT NULL,
        external_id  text,
        roles        text[] NOT NULL DEFAULT '{}',
        active       boolean NOT NULL DEFAULT true,
        created_at   timestamptz NOT NULL DEFAULT now(),
        updated_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT app_user_tenant_email_uk UNIQUE (tenant_id, email)
      )`);

    await q.query(`
      CREATE TABLE endpoint (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        device_id             text NOT NULL,
        hostname              text NOT NULL,
        platform              text NOT NULL,
        os_version            text,
        serial                text,
        primary_owner         text,
        business_unit         text,
        business_criticality  text NOT NULL DEFAULT 'medium',
        data_classification   text NOT NULL DEFAULT 'internal',
        network_zone          text,
        management_system     text,
        device_class          text NOT NULL DEFAULT 'laptop',
        tags                  text[] NOT NULL DEFAULT '{}',
        identity_confidence   numeric(5,2) NOT NULL DEFAULT 0,
        confidence_band       text NOT NULL DEFAULT 'UNRESOLVED',
        confidence_breakdown  jsonb,
        identity_state        text NOT NULL DEFAULT 'discovered',
        first_seen_at         timestamptz,
        last_seen_at          timestamptz,
        compliance_summary    jsonb,
        created_at            timestamptz NOT NULL DEFAULT now(),
        updated_at            timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT endpoint_tenant_device_uk UNIQUE (tenant_id, device_id)
      )`);
    await q.query(`CREATE INDEX endpoint_tenant_idx ON endpoint(tenant_id)`);
    await q.query(`CREATE INDEX endpoint_confidence_idx ON endpoint(tenant_id, confidence_band)`);

    await q.query(`
      CREATE TABLE device_agent (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        public_key          text NOT NULL,
        hostname            text NOT NULL,
        platform            text NOT NULL,
        agent_version       text NOT NULL,
        key_backend         text NOT NULL DEFAULT 'software',
        enrolled_at         timestamptz NOT NULL,
        last_heartbeat_at   timestamptz,
        rule_bundle_version text,
        status              text NOT NULL DEFAULT 'active',
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT device_agent_tenant_device_uk UNIQUE (tenant_id, device_id)
      )`);

    await q.query(`
      CREATE TABLE evidence (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        evidence_type    text NOT NULL,
        subject_type     text NOT NULL,
        subject_id       text NOT NULL,
        source_system    text NOT NULL,
        authority        text NOT NULL DEFAULT 'corroborating',
        body             jsonb NOT NULL,
        sensitivity      text NOT NULL DEFAULT 'internal',
        retention_days   int NOT NULL DEFAULT 365,
        expired_at       timestamptz,
        cold_storage_ref text,
        valid_from       timestamptz NOT NULL,
        valid_to         timestamptz,
        observed_at      timestamptz NOT NULL,
        asserted_at      timestamptz NOT NULL DEFAULT now(),
        source           text NOT NULL,
        confidence       numeric(4,3) NOT NULL DEFAULT 1.0,
        created_at       timestamptz NOT NULL DEFAULT now(),
        updated_at       timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX evidence_subject_idx ON evidence(tenant_id, subject_type, subject_id)`);
    await q.query(`CREATE INDEX evidence_observed_idx ON evidence(tenant_id, observed_at DESC)`);

    await q.query(`
      CREATE TABLE posture_snapshot (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        device_id      text NOT NULL,
        collected_at   timestamptz NOT NULL,
        ingested_at    timestamptz NOT NULL DEFAULT now(),
        agent_version  text NOT NULL,
        schema_version text NOT NULL,
        clock_skew_ms  int NOT NULL DEFAULT 0,
        tables         jsonb NOT NULL,
        quality        jsonb,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX posture_device_idx ON posture_snapshot(tenant_id, device_id, collected_at DESC)`);

    await q.query(`
      CREATE TABLE rule_result (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        device_id    text NOT NULL,
        rule_id      text NOT NULL,
        rule_version text NOT NULL,
        rule_status  text NOT NULL,
        name         text NOT NULL,
        severity     text NOT NULL,
        domain       text NOT NULL,
        state        text NOT NULL,
        reason       text,
        evidence     jsonb NOT NULL DEFAULT '[]',
        actionable   boolean NOT NULL DEFAULT false,
        evaluated_at timestamptz NOT NULL,
        duration_ms  int NOT NULL DEFAULT 0,
        created_at   timestamptz NOT NULL DEFAULT now(),
        updated_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT rule_result_state_ck
          CHECK (state IN ('pass','fail','error','not_applicable'))
      )`);
    await q.query(`CREATE INDEX rule_result_device_idx ON rule_result(tenant_id, device_id, evaluated_at DESC)`);
    await q.query(`CREATE INDEX rule_result_rule_idx ON rule_result(tenant_id, rule_id, state)`);

    await q.query(`
      CREATE TABLE ai_agent (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        agent_key             text NOT NULL,
        name                  text NOT NULL,
        owner                 text,
        declared_purpose      text,
        version               text,
        model                 text,
        runtime               text,
        endpoint_device_id    text,
        declared_capabilities jsonb NOT NULL DEFAULT '{}',
        autonomy_ceiling      int NOT NULL DEFAULT 1,
        inventory_state       text NOT NULL DEFAULT 'shadow',
        agent_risk            numeric(5,2) NOT NULL DEFAULT 0,
        risk_band             text NOT NULL DEFAULT 'NORMAL',
        risk_breakdown        jsonb,
        guardrail_failures_7d int NOT NULL DEFAULT 0,
        last_seen_at          timestamptz,
        created_at            timestamptz NOT NULL DEFAULT now(),
        updated_at            timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ai_agent_tenant_key_uk UNIQUE (tenant_id, agent_key)
      )`);

    await q.query(`
      CREATE TABLE ai_agent_action (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        agent_key             text NOT NULL,
        trace_id              text,
        initiating_actor      text,
        occurred_at           timestamptz NOT NULL,
        action_type           text NOT NULL,
        tool                  text,
        prompt_hash           text,
        input_classification  text,
        output_classification text,
        policy_decision       text NOT NULL,
        guardrail_id          text,
        decision_reason       text,
        latency_ms            int,
        in_scope              boolean NOT NULL DEFAULT true,
        created_at            timestamptz NOT NULL DEFAULT now(),
        updated_at            timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX agent_action_idx ON ai_agent_action(tenant_id, agent_key, occurred_at DESC)`);

    await q.query(`
      CREATE TABLE risk_case (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        case_key            text NOT NULL,
        title               text NOT NULL,
        subject_type        text NOT NULL,
        subject_id          text NOT NULL,
        inherent_score      numeric(5,2) NOT NULL DEFAULT 0,
        identity_confidence numeric(5,2) NOT NULL DEFAULT 0,
        residual_score      numeric(5,2) NOT NULL DEFAULT 0,
        band                text NOT NULL DEFAULT 'LOW',
        priority            text NOT NULL DEFAULT 'P4',
        score_breakdown     jsonb,
        status              text NOT NULL DEFAULT 'open',
        assigned_to         text,
        evidence_ids        text[] NOT NULL DEFAULT '{}',
        opened_at           timestamptz NOT NULL DEFAULT now(),
        acknowledged_at     timestamptz,
        closed_at           timestamptz,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT risk_case_tenant_key_uk UNIQUE (tenant_id, case_key),
        CONSTRAINT risk_case_priority_ck CHECK (priority IN ('P1','P2','P3','P4'))
      )`);
    await q.query(`CREATE INDEX risk_case_priority_idx ON risk_case(tenant_id, priority, status)`);

    await q.query(`
      CREATE TABLE response_action (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        case_id          uuid REFERENCES risk_case(id),
        action_key       text NOT NULL,
        action_type      text NOT NULL,
        target_type      text NOT NULL,
        target_id        text NOT NULL,
        mode             text NOT NULL DEFAULT 'mdm_delegate',
        automation_level text NOT NULL DEFAULT 'recommend_only',
        reversible       boolean NOT NULL DEFAULT true,
        blast_radius     text NOT NULL DEFAULT 'device',
        status           text NOT NULL DEFAULT 'proposed',
        requested_by     text NOT NULL,
        approved_by      text[] NOT NULL DEFAULT '{}',
        executed_at      timestamptz,
        outcome          jsonb,
        parameters       jsonb NOT NULL DEFAULT '{}',
        created_at       timestamptz NOT NULL DEFAULT now(),
        updated_at       timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT response_mode_ck CHECK (mode IN ('mdm_delegate','recommend','script'))
      )`);
    await q.query(`CREATE INDEX response_case_idx ON response_action(tenant_id, case_id)`);

    await q.query(`
      CREATE TABLE decision_gate_evaluation (
        id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id          uuid NOT NULL REFERENCES tenant(id),
        response_action_id uuid NOT NULL REFERENCES response_action(id),
        gate               text NOT NULL,
        passed             boolean NOT NULL,
        detail             text NOT NULL,
        evaluated_at       timestamptz NOT NULL DEFAULT now(),
        created_at         timestamptz NOT NULL DEFAULT now(),
        updated_at         timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX gate_action_idx ON decision_gate_evaluation(tenant_id, response_action_id)`);

    await q.query(`
      CREATE TABLE policy (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        policy_key        text NOT NULL,
        name              text NOT NULL,
        description       text,
        dimension         text NOT NULL,
        status            text NOT NULL DEFAULT 'draft',
        version           text NOT NULL DEFAULT '1.0.0',
        business_owner    text,
        technical_owner   text,
        created_by        text NOT NULL,
        approved_by       text,
        enforcement_mode  text NOT NULL DEFAULT 'monitor',
        severity          text NOT NULL DEFAULT 'medium',
        scope             jsonb NOT NULL DEFAULT '{}',
        normative_content jsonb NOT NULL DEFAULT '{}',
        effective_from    timestamptz,
        next_review_at    timestamptz,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT policy_tenant_key_uk UNIQUE (tenant_id, policy_key),
        -- Separation of duties, enforced in the database as well as the service.
        CONSTRAINT policy_no_self_approval_ck CHECK (approved_by IS NULL OR approved_by <> created_by)
      )`);

    await q.query(`
      CREATE TABLE policy_version (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        policy_key     text NOT NULL,
        version        text NOT NULL,
        parent_version text,
        change_summary text NOT NULL,
        snapshot       jsonb NOT NULL,
        published_at   timestamptz NOT NULL DEFAULT now(),
        published_by   text NOT NULL,
        content_hash   text NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT policy_version_uk UNIQUE (tenant_id, policy_key, version)
      )`);

    await q.query(`
      CREATE TABLE detection_rule (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        rule_key          text NOT NULL,
        name              text NOT NULL,
        version           text NOT NULL,
        status            text NOT NULL DEFAULT 'draft',
        domain            text NOT NULL,
        rule_type         text NOT NULL DEFAULT 'atomic',
        severity          text NOT NULL DEFAULT 'medium',
        platforms         text[] NOT NULL DEFAULT '{}',
        definition        jsonb NOT NULL DEFAULT '{}',
        explanation       text,
        linked_policy_key text,
        created_by        text NOT NULL,
        approved_by       text,
        shadow_fpr        numeric(6,4),
        tests_passing     int NOT NULL DEFAULT 0,
        tests_total       int NOT NULL DEFAULT 0,
        p95_latency_ms    int,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT rule_tenant_key_uk UNIQUE (tenant_id, rule_key),
        CONSTRAINT rule_no_self_approval_ck CHECK (approved_by IS NULL OR approved_by <> created_by),
        -- A rule cannot go active without a user-facing explanation. p.32
        -- requires one, and a verdict nobody can explain is not actionable.
        CONSTRAINT rule_active_needs_explanation_ck
          CHECK (status <> 'active' OR explanation IS NOT NULL)
      )`);

    await q.query(`
      CREATE TABLE guardrail (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        constraint_key    text NOT NULL,
        name              text NOT NULL,
        category          text NOT NULL,
        version           text NOT NULL DEFAULT '1.0',
        status            text NOT NULL DEFAULT 'draft',
        owner             text,
        scope             jsonb NOT NULL DEFAULT '{}',
        boundary          jsonb NOT NULL DEFAULT '{}',
        enforcement_point text NOT NULL,
        failure_behavior  text NOT NULL DEFAULT 'fail_closed',
        timeout_ms        int NOT NULL DEFAULT 500,
        linked_policy_key text,
        created_by        text NOT NULL,
        bypass_attempts   int NOT NULL DEFAULT 0,
        last_enforced_at  timestamptz,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT guardrail_tenant_key_uk UNIQUE (tenant_id, constraint_key),
        CONSTRAINT guardrail_failure_ck
          CHECK (failure_behavior IN ('fail_closed','fail_read_only','fail_open'))
      )`);

    await q.query(`
      CREATE TABLE exception_record (
        id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        exception_key        text NOT NULL,
        target_type          text NOT NULL,
        target_key           text NOT NULL,
        reason               text NOT NULL,
        scope                jsonb NOT NULL DEFAULT '{}',
        requested_by         text NOT NULL,
        approved_by          text,
        compensating_control text,
        status               text NOT NULL DEFAULT 'requested',
        starts_at            timestamptz,
        expires_at           timestamptz NOT NULL,
        revoked_at           timestamptz,
        created_at           timestamptz NOT NULL DEFAULT now(),
        updated_at           timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT exception_tenant_key_uk UNIQUE (tenant_id, exception_key),
        CONSTRAINT exception_no_self_approval_ck
          CHECK (approved_by IS NULL OR approved_by <> requested_by),
        -- p.19: exceptions auto-expire, with no renewal by default. A window
        -- longer than 90 days is a policy change wearing an exception's clothes.
        CONSTRAINT exception_bounded_ck
          CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days')
      )`);
    await q.query(`CREATE INDEX exception_expiry_idx ON exception_record(tenant_id, status, expires_at)`);

    await q.query(`
      CREATE TABLE control (
        id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id        uuid NOT NULL REFERENCES tenant(id),
        control_key      text NOT NULL,
        name             text NOT NULL,
        control_type     text NOT NULL DEFAULT 'preventive',
        risk_reduction   numeric(5,2) NOT NULL DEFAULT 0,
        verified         boolean NOT NULL DEFAULT false,
        last_verified_at timestamptz,
        max_age_hours    int NOT NULL DEFAULT 24,
        assurance        text NOT NULL DEFAULT 'medium',
        applies_to_type  text,
        applies_to_id    text,
        created_at       timestamptz NOT NULL DEFAULT now(),
        updated_at       timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT control_tenant_key_uk UNIQUE (tenant_id, control_key),
        -- A control claiming to be verified must say when. Otherwise the
        -- staleness check on p.29 has nothing to check.
        CONSTRAINT control_verified_needs_date_ck
          CHECK (verified = false OR last_verified_at IS NOT NULL)
      )`);

    await q.query(`
      CREATE TABLE connection_event (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        connection_key    text NOT NULL,
        occurred_at       timestamptz NOT NULL,
        device_id         text,
        process_name      text,
        agent_key         text,
        user_principal    text,
        direction         text NOT NULL,
        destination       text NOT NULL,
        destination_ip    text,
        port              int,
        protocol          text,
        bytes_sent        bigint NOT NULL DEFAULT 0,
        bytes_received    bigint NOT NULL DEFAULT 0,
        trust_state       text NOT NULL DEFAULT 'UNVERIFIED',
        first_seen        boolean NOT NULL DEFAULT false,
        outcome           text NOT NULL DEFAULT 'allow',
        relationship_risk numeric(5,2),
        risk_breakdown    jsonb,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX connection_time_idx ON connection_event(tenant_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX connection_device_idx ON connection_event(tenant_id, device_id)`);

    await q.query(`
      CREATE TABLE change_event (
        id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id              uuid NOT NULL REFERENCES tenant(id),
        change_key             text NOT NULL,
        subject_type           text NOT NULL,
        subject_id             text NOT NULL,
        change_type            text NOT NULL,
        field_name             text NOT NULL,
        prior_state            jsonb,
        current_state          jsonb,
        prior_verified_at      timestamptz,
        first_observed_at      timestamptz NOT NULL,
        last_observed_at       timestamptz,
        authorized_change_ref  text,
        reversible             boolean NOT NULL DEFAULT true,
        actor                  text,
        source                 text NOT NULL,
        created_at             timestamptz NOT NULL DEFAULT now(),
        updated_at             timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX change_subject_idx ON change_event(tenant_id, subject_id, first_observed_at DESC)`);

    await q.query(`
      CREATE TABLE audit_log (
        id            uuid PRIMARY KEY,
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        sequence      bigint NOT NULL,
        occurred_at   timestamptz NOT NULL,
        actor         text NOT NULL,
        action        text NOT NULL,
        target_type   text NOT NULL,
        target_id     text NOT NULL,
        payload       jsonb NOT NULL,
        previous_hash text,
        hash          text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT audit_log_sequence_uk UNIQUE (tenant_id, sequence)
      )`);
    await q.query(`CREATE INDEX audit_time_idx ON audit_log(tenant_id, occurred_at DESC)`);

    await q.query(`
      CREATE TABLE ai_reasoning_receipt (
        id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        session_id           text NOT NULL,
        subject_type         text NOT NULL,
        subject_id           text NOT NULL,
        model_version        text NOT NULL,
        rules_engine_version text NOT NULL,
        prompt_hash          text,
        evidence_ids         text[] NOT NULL DEFAULT '{}',
        source_count         int NOT NULL DEFAULT 0,
        hypotheses           jsonb NOT NULL DEFAULT '[]',
        recommendation       text,
        answer_mode          text NOT NULL DEFAULT 'rules_v1',
        degraded_reason      text,
        policy_decisions     jsonb NOT NULL DEFAULT '{}',
        approved_by          text,
        receipt_hash         text NOT NULL,
        created_at           timestamptz NOT NULL DEFAULT now(),
        updated_at           timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX receipt_subject_idx ON ai_reasoning_receipt(tenant_id, subject_id)`);

    // ── Infrastructure tables (no RLS — see the header comment) ──────────────
    await q.query(`
      CREATE TABLE outbox_event (
        id           bigserial PRIMARY KEY,
        tenant_id    uuid NOT NULL,
        aggregate    text NOT NULL,
        aggregate_id text NOT NULL,
        event_type   text NOT NULL,
        payload      jsonb NOT NULL,
        published_at timestamptz,
        attempts     int NOT NULL DEFAULT 0,
        last_error   text,
        created_at   timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX outbox_unpublished_idx ON outbox_event(published_at) WHERE published_at IS NULL`);

    await q.query(`
      CREATE TABLE graph_checkpoint (
        consumer         text PRIMARY KEY,
        last_event_id    bigint NOT NULL DEFAULT 0,
        events_processed bigint NOT NULL DEFAULT 0,
        updated_at       timestamptz NOT NULL DEFAULT now()
      )`);

    // ── Row-level security ───────────────────────────────────────────────────
    for (const table of this.tenantTables) {
      await q.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
      // FORCE is the line that makes the policies real rather than decorative.
      await q.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${table}_tenant_isolation ON ${table}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      `);
    }

    // ── Grants ───────────────────────────────────────────────────────────────
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO securityiq_app`);
    await q.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO securityiq_app`);

    // Append-only audit: the application may add records and read them, and
    // that is all. Rewriting history requires the owner role.
    await q.query(`REVOKE UPDATE, DELETE ON audit_log FROM securityiq_app`);

    // No hard delete on evidence (p.29). Retention expiry is an UPDATE that
    // sets expired_at; the row itself survives so references still resolve.
    await q.query(`REVOKE DELETE ON evidence FROM securityiq_app`);

    // Policy version lineage is immutable (p.31, WORM).
    await q.query(`REVOKE UPDATE, DELETE ON policy_version FROM securityiq_app`);

    // The tenant registry is provisioned out of band, never by the app.
    await q.query(`REVOKE INSERT, UPDATE, DELETE ON tenant FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    const tables = [
      'ai_reasoning_receipt', 'audit_log', 'change_event', 'connection_event', 'control',
      'exception_record', 'guardrail', 'detection_rule', 'policy_version', 'policy',
      'decision_gate_evaluation', 'response_action', 'risk_case', 'ai_agent_action',
      'ai_agent', 'rule_result', 'posture_snapshot', 'evidence', 'device_agent',
      'endpoint', 'app_user', 'graph_checkpoint', 'outbox_event', 'tenant',
    ];
    for (const table of tables) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }
  }

  private async currentDb(q: QueryRunner): Promise<string> {
    const rows = await q.query(`SELECT current_database() AS db`);
    return rows[0].db;
  }
}
