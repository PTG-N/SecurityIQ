import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Part 2 — Core Security Operations.
 *
 * Four new tenant-scoped tables and one global reference table:
 *
 *   integration      configured external systems, their health and sync state
 *   security_event   the canonical event every source normalises into
 *   alert            the unified alert surface across all sources
 *   ioc              provider-neutral threat intelligence indicators
 *   mitre_technique  ATT&CK reference data (global, not tenant-scoped)
 *
 * Deliberately NOT created here: Incident and Remediation. `risk_case` and
 * `response_action` already model those concepts and are extended below
 * instead — a second incident table would be the duplicate concept the brief
 * forbids.
 */
export class CoreSecurityOperations1735810000000 implements MigrationInterface {
  name = 'CoreSecurityOperations1735810000000';

  private readonly tenantTables = ['integration', 'security_event', 'alert', 'ioc'];

  public async up(q: QueryRunner): Promise<void> {
    // ── Integration ─────────────────────────────────────────────────────────
    // Connectors were previously a hardcoded Map built from process.env at
    // construction. That gave nowhere to persist health, sync state or per-
    // tenant configuration, which §37 and §42 both require.
    //
    // `credential_ref` holds a POINTER to a secret (env var name, vault path),
    // never a secret. The CHECK constraint is a backstop, not the control.
    await q.query(`
      CREATE TABLE integration (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        integration_key     text NOT NULL,
        provider            text NOT NULL,
        name                text NOT NULL,
        category            text NOT NULL,
        enabled             boolean NOT NULL DEFAULT true,
        endpoint            text,
        auth_type           text NOT NULL DEFAULT 'none',
        credential_ref      text,
        configuration       jsonb NOT NULL DEFAULT '{}',
        status              text NOT NULL DEFAULT 'not_configured',
        health              text NOT NULL DEFAULT 'not_configured',
        health_detail       text,
        health_checked_at   timestamptz,
        last_sync_at        timestamptz,
        last_sync_status    text,
        last_sync_error     text,
        last_sync_records   int NOT NULL DEFAULT 0,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT integration_key_uk UNIQUE (tenant_id, integration_key),
        CONSTRAINT integration_status_ck
          CHECK (status IN ('not_configured','configured','partial','functional')),
        CONSTRAINT integration_health_ck
          CHECK (health IN ('healthy','degraded','unreachable','not_configured')),
        CONSTRAINT integration_sync_status_ck
          CHECK (last_sync_status IS NULL OR last_sync_status IN ('success','partial','failed')),
        CONSTRAINT integration_auth_ck
          CHECK (auth_type IN ('none','basic','bearer','token','api_key','certificate')),
        -- A secret must never be stored inline. Reject the obvious shapes.
        CONSTRAINT integration_credential_ref_ck
          CHECK (credential_ref IS NULL OR credential_ref !~ '^(?i)(password|secret|bearer)\\s*[:=]')
      )`);
    await q.query(`CREATE INDEX integration_provider_idx ON integration(tenant_id, provider)`);

    // ── SecurityEvent ───────────────────────────────────────────────────────
    // The canonical shape every source normalises into. Most columns are
    // nullable on purpose: §31 says an event must not be forced to carry
    // fields its source never produced.
    //
    // `raw_event` keeps the original payload so normalisation is never lossy —
    // evidence you cannot go back to is evidence you cannot defend.
    await q.query(`
      CREATE TABLE security_event (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        event_key           text NOT NULL,
        source              text NOT NULL,
        source_event_id     text,
        source_rule_id      text,
        event_type          text NOT NULL,
        severity            text NOT NULL DEFAULT 'info',
        occurred_at         timestamptz NOT NULL,
        received_at         timestamptz NOT NULL DEFAULT now(),
        device_id           text,
        hostname            text,
        user_name           text,
        source_ip           inet,
        destination_ip      inet,
        source_port         int,
        destination_port    int,
        process_name        text,
        process_path        text,
        command_line        text,
        file_path           text,
        file_hash           text,
        rule_id             text,
        rule_description    text,
        mitre_technique     text,
        mitre_tactic        text,
        raw_event           jsonb,
        metadata            jsonb NOT NULL DEFAULT '{}',
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT security_event_key_uk UNIQUE (tenant_id, event_key),
        CONSTRAINT security_event_source_ck
          CHECK (source IN ('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL')),
        CONSTRAINT security_event_severity_ck
          CHECK (severity IN ('critical','high','medium','low','info'))
      )`);
    await q.query(`CREATE INDEX security_event_time_idx ON security_event(tenant_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX security_event_device_idx ON security_event(tenant_id, device_id, occurred_at DESC)`);
    await q.query(`CREATE INDEX security_event_source_idx ON security_event(tenant_id, source, occurred_at DESC)`);

    // ── Alert ───────────────────────────────────────────────────────────────
    // Distinct from `detection` on purpose. `detection` is the output of
    // SecurityIQ's own rule engine; `alert` is the unified surface across every
    // source. A Wazuh alert arrives already adjudicated and has no internal
    // detection row, so it could not be represented by `detection` alone.
    await q.query(`
      CREATE TABLE alert (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        alert_key           text NOT NULL,
        title               text NOT NULL,
        description         text,
        source              text NOT NULL,
        source_event_id     text,
        source_rule_id      text,
        detection_id        uuid REFERENCES detection(id),
        severity            text NOT NULL DEFAULT 'medium',
        confidence          numeric(4,3) NOT NULL DEFAULT 1.0,
        device_id           text,
        user_name           text,
        mitre_technique     text,
        mitre_tactic        text,
        event_ids           uuid[] NOT NULL DEFAULT '{}',
        evidence_ids        text[] NOT NULL DEFAULT '{}',
        status              text NOT NULL DEFAULT 'new',
        assigned_to         text,
        risk_case_id        uuid REFERENCES risk_case(id),
        first_seen_at       timestamptz NOT NULL,
        last_seen_at        timestamptz NOT NULL,
        acknowledged_at     timestamptz,
        resolved_at         timestamptz,
        closed_at           timestamptz,
        metadata            jsonb NOT NULL DEFAULT '{}',
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT alert_key_uk UNIQUE (tenant_id, alert_key),
        CONSTRAINT alert_source_ck
          CHECK (source IN ('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL')),
        CONSTRAINT alert_severity_ck
          CHECK (severity IN ('critical','high','medium','low','info')),
        CONSTRAINT alert_status_ck
          CHECK (status IN ('new','acknowledged','investigating','resolved','closed')),
        CONSTRAINT alert_confidence_ck CHECK (confidence >= 0 AND confidence <= 1)
      )`);
    await q.query(`CREATE INDEX alert_status_idx ON alert(tenant_id, status, severity)`);
    await q.query(`CREATE INDEX alert_time_idx ON alert(tenant_id, last_seen_at DESC)`);
    await q.query(`CREATE INDEX alert_device_idx ON alert(tenant_id, device_id)`);

    // ── IOC ─────────────────────────────────────────────────────────────────
    await q.query(`
      CREATE TABLE ioc (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        ioc_type            text NOT NULL,
        value               text NOT NULL,
        value_hash          text NOT NULL,
        source              text NOT NULL,
        source_ref          text,
        confidence          numeric(4,3) NOT NULL DEFAULT 0.5,
        severity            text NOT NULL DEFAULT 'medium',
        threat_actor        text,
        malware             text,
        campaign            text,
        description         text,
        first_seen          timestamptz NOT NULL,
        last_seen           timestamptz NOT NULL,
        expires_at          timestamptz,
        active              boolean NOT NULL DEFAULT true,
        metadata            jsonb NOT NULL DEFAULT '{}',
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT ioc_value_uk UNIQUE (tenant_id, ioc_type, value_hash),
        CONSTRAINT ioc_type_ck
          CHECK (ioc_type IN ('ip','domain','url','hash','email','cve')),
        CONSTRAINT ioc_source_ck
          CHECK (source IN ('WAZUH','GVM','AWX','NVD','CISA_KEV','EPSS','MITRE','AGENT','MANUAL')),
        CONSTRAINT ioc_confidence_ck CHECK (confidence >= 0 AND confidence <= 1)
      )`);
    await q.query(`CREATE INDEX ioc_lookup_idx ON ioc(tenant_id, ioc_type, value_hash) WHERE active`);

    // ── MITRE reference ─────────────────────────────────────────────────────
    // Global, not tenant-scoped: ATT&CK is public reference data, identical for
    // every tenant. No RLS, and the app role gets SELECT only — mappings are
    // seeded from the published catalogue, never written at runtime.
    await q.query(`
      CREATE TABLE mitre_technique (
        technique_id        text PRIMARY KEY,
        name                text NOT NULL,
        tactic_id           text NOT NULL,
        tactic_name         text NOT NULL,
        parent_technique_id text REFERENCES mitre_technique(technique_id),
        is_subtechnique     boolean NOT NULL DEFAULT false,
        description         text,
        url                 text,
        created_at          timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`CREATE INDEX mitre_tactic_idx ON mitre_technique(tactic_id)`);
    await q.query(`GRANT SELECT ON mitre_technique TO securityiq_app`);

    // ── Extensions to existing tables ───────────────────────────────────────
    // §16 source traceability for GVM results.
    await q.query(`
      ALTER TABLE vulnerability
        ADD COLUMN source_task_id    text,
        ADD COLUMN source_report_id  text,
        ADD COLUMN source_result_id  text,
        ADD COLUMN solution          text,
        ADD COLUMN detection_method  text,
        ADD COLUMN protocol          text,
        ADD COLUMN service           text,
        ADD COLUMN epss_score        numeric(5,4),
        ADD COLUMN kev_listed        boolean NOT NULL DEFAULT false,
        ADD COLUMN kev_due_date      date,
        ADD COLUMN risk_score        numeric(5,2),
        ADD COLUMN risk_band         text,
        ADD COLUMN risk_reasons      jsonb NOT NULL DEFAULT '[]',
        ADD COLUMN correlated_sources text[] NOT NULL DEFAULT '{}'`);
    await q.query(`
      ALTER TABLE vulnerability
        ADD CONSTRAINT vulnerability_risk_band_ck
          CHECK (risk_band IS NULL OR risk_band IN ('CRITICAL','HIGH','MEDIUM','LOW','INFORMATIONAL'))`);
    await q.query(`
      ALTER TABLE vulnerability
        ADD CONSTRAINT vulnerability_epss_ck
          CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1))`);
    await q.query(`CREATE INDEX vulnerability_risk_idx ON vulnerability(tenant_id, risk_band, risk_score DESC)`);

    // §34 incident lifecycle. The existing check allowed open/closed only.
    await q.query(`ALTER TABLE risk_case DROP CONSTRAINT IF EXISTS risk_case_status_ck`);
    await q.query(`
      ALTER TABLE risk_case
        ADD CONSTRAINT risk_case_status_ck
          CHECK (status IN ('new','open','investigating','contained','resolved','closed'))`);
    await q.query(`
      ALTER TABLE risk_case
        ADD COLUMN IF NOT EXISTS alert_ids   uuid[] NOT NULL DEFAULT '{}',
        ADD COLUMN IF NOT EXISTS event_ids   uuid[] NOT NULL DEFAULT '{}',
        ADD COLUMN IF NOT EXISTS contained_at timestamptz,
        ADD COLUMN IF NOT EXISTS resolved_at  timestamptz`);

    // §26 remediation record — AWX job traceability.
    await q.query(`
      ALTER TABLE response_action
        ADD COLUMN IF NOT EXISTS finding_id        uuid,
        ADD COLUMN IF NOT EXISTS awx_job_id        text,
        ADD COLUMN IF NOT EXISTS awx_job_template  text,
        ADD COLUMN IF NOT EXISTS requested_at      timestamptz NOT NULL DEFAULT now(),
        ADD COLUMN IF NOT EXISTS started_at        timestamptz,
        ADD COLUMN IF NOT EXISTS completed_at      timestamptz,
        ADD COLUMN IF NOT EXISTS failure_reason    text,
        ADD COLUMN IF NOT EXISTS verification_status text,
        ADD COLUMN IF NOT EXISTS verified_at       timestamptz`);
    await q.query(`
      ALTER TABLE response_action
        ADD CONSTRAINT response_action_verification_ck
          CHECK (verification_status IS NULL
                 OR verification_status IN ('pending','verified','still_present','failed'))`);

    // Ingest provenance. Enforcement of the agent signature is deliberately NOT
    // enabled yet (demo posture, owner's decision). Recording WHETHER each
    // snapshot arrived signed is what makes the later cleanup a WHERE clause
    // rather than a guess.
    await q.query(`
      ALTER TABLE posture_snapshot
        ADD COLUMN IF NOT EXISTS ingest_verified   boolean NOT NULL DEFAULT false,
        ADD COLUMN IF NOT EXISTS ingest_signature_state text NOT NULL DEFAULT 'unverified'`);
    await q.query(`
      ALTER TABLE posture_snapshot
        ADD CONSTRAINT posture_snapshot_sig_ck
          CHECK (ingest_signature_state IN ('verified','unverified','absent','invalid'))`);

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

    // A security event is an observation. Observations are not editable.
    await q.query(`REVOKE UPDATE, DELETE ON security_event FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE posture_snapshot
      DROP CONSTRAINT IF EXISTS posture_snapshot_sig_ck,
      DROP COLUMN IF EXISTS ingest_verified,
      DROP COLUMN IF EXISTS ingest_signature_state`);
    await q.query(`ALTER TABLE response_action
      DROP CONSTRAINT IF EXISTS response_action_verification_ck,
      DROP COLUMN IF EXISTS finding_id, DROP COLUMN IF EXISTS awx_job_id,
      DROP COLUMN IF EXISTS awx_job_template, DROP COLUMN IF EXISTS requested_at,
      DROP COLUMN IF EXISTS started_at, DROP COLUMN IF EXISTS completed_at,
      DROP COLUMN IF EXISTS failure_reason, DROP COLUMN IF EXISTS verification_status,
      DROP COLUMN IF EXISTS verified_at`);
    await q.query(`ALTER TABLE risk_case
      DROP COLUMN IF EXISTS alert_ids, DROP COLUMN IF EXISTS event_ids,
      DROP COLUMN IF EXISTS contained_at, DROP COLUMN IF EXISTS resolved_at`);
    await q.query(`ALTER TABLE risk_case DROP CONSTRAINT IF EXISTS risk_case_status_ck`);
    await q.query(`ALTER TABLE vulnerability
      DROP CONSTRAINT IF EXISTS vulnerability_risk_band_ck,
      DROP CONSTRAINT IF EXISTS vulnerability_epss_ck,
      DROP COLUMN IF EXISTS source_task_id, DROP COLUMN IF EXISTS source_report_id,
      DROP COLUMN IF EXISTS source_result_id, DROP COLUMN IF EXISTS solution,
      DROP COLUMN IF EXISTS detection_method, DROP COLUMN IF EXISTS protocol,
      DROP COLUMN IF EXISTS service, DROP COLUMN IF EXISTS epss_score,
      DROP COLUMN IF EXISTS kev_listed, DROP COLUMN IF EXISTS kev_due_date,
      DROP COLUMN IF EXISTS risk_score, DROP COLUMN IF EXISTS risk_band,
      DROP COLUMN IF EXISTS risk_reasons, DROP COLUMN IF EXISTS correlated_sources`);
    for (const table of ['mitre_technique', 'ioc', 'alert', 'security_event', 'integration']) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }
  }
}
