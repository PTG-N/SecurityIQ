import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Agent control plane (docs/agent/WIRE.md): enrolment tokens, device
 * certificates, the signed command queue, signed policy, and the latest
 * heartbeat per device.
 *
 * ADDITIVE ONLY. No existing table, column or constraint is touched:
 * `device_agent` keeps its public key and unique (tenant, device) index, and
 * agent telemetry goes into the EXISTING `security_event` with source 'AGENT'
 * (already in its source vocabulary), not into a parallel event table.
 *
 * ── TENANCY ──────────────────────────────────────────────────────────────────
 * Every new tenant table gets FORCED row-level security and grants to
 * securityiq_app, exactly as migration 001 established.
 *
 * ONE deliberate exception, in the same spirit as `tenant` and `outbox_event`
 * in migration 001: `agent_device_route` maps a device id to its tenant. An
 * agent request arrives with no tenant context — only a device id and a
 * signature — and under forced RLS no tenant table can be read until a tenant
 * is bound. The route holds no secret and no evidence (device id → tenant id
 * only); the signature is still verified against `device_agent`, under RLS,
 * once the tenant is bound. The application may SELECT and INSERT routes but
 * not UPDATE or DELETE them: moving a device between tenants is an operator
 * action, not something an enrolment request can do.
 */
export class AgentControl1735870000000 implements MigrationInterface {
  name = 'AgentControl1735870000000';

  private readonly tenantTables = [
    'agent_enrolment_token', 'agent_certificate', 'agent_command', 'agent_policy', 'agent_heartbeat',
  ];

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_enrolment_token (
        id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id          uuid NOT NULL REFERENCES tenant(id),
        -- SHA-256 of the token. The plaintext is never stored.
        token_hash         text NOT NULL,
        label              text,
        expires_at         timestamptz NOT NULL,
        used_at            timestamptz,
        used_by_device_id  text,
        revoked_at         timestamptz,
        created_by         text NOT NULL,
        created_at         timestamptz NOT NULL DEFAULT now(),
        updated_at         timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_enrolment_token_hash_uk UNIQUE (tenant_id, token_hash),
        CONSTRAINT agent_enrolment_token_hash_ck CHECK (token_hash ~ '^[a-f0-9]{64}$'),
        CONSTRAINT agent_enrolment_token_used_ck CHECK ((used_at IS NULL) = (used_by_device_id IS NULL))
      )`);

    await q.query(`
      CREATE TABLE agent_certificate (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        status              text NOT NULL DEFAULT 'issued',
        serial              text,
        fingerprint_sha256  text,
        certificate_pem     text,
        csr_pem             text,
        not_before          timestamptz,
        not_after           timestamptz,
        revoked_at          timestamptz,
        revocation_reason   text,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_certificate_status_ck CHECK (status IN ('pending','issued','revoked')),
        CONSTRAINT agent_certificate_fp_ck
          CHECK (fingerprint_sha256 IS NULL OR fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
        -- An issued certificate must be fully described; a pending one has no
        -- fingerprint, so nothing can ever authenticate against it.
        CONSTRAINT agent_certificate_issued_ck CHECK (
          status = 'pending'
          OR (serial IS NOT NULL AND fingerprint_sha256 IS NOT NULL AND not_after IS NOT NULL)),
        CONSTRAINT agent_certificate_revoked_ck CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
      )`);
    await q.query(`CREATE INDEX agent_certificate_device_idx ON agent_certificate(tenant_id, device_id)`);
    await q.query(`CREATE UNIQUE INDEX agent_certificate_fp_uk ON agent_certificate(tenant_id, fingerprint_sha256)
                     WHERE fingerprint_sha256 IS NOT NULL`);

    await q.query(`
      CREATE TABLE agent_command (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        type                text NOT NULL,
        params              jsonb NOT NULL DEFAULT '{}',
        approval_ref        text NOT NULL DEFAULT '',
        response_action_id  uuid REFERENCES response_action(id) ON DELETE SET NULL,
        issued_by           text NOT NULL,
        issued_at           timestamptz NOT NULL,
        expires_at          timestamptz NOT NULL,
        signature           text NOT NULL,
        status              text NOT NULL DEFAULT 'queued',
        result              jsonb,
        delivered_at        timestamptz,
        delivery_count      int NOT NULL DEFAULT 0,
        finished_at         timestamptz,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_command_status_ck CHECK (status IN
          ('queued','delivered','succeeded','failed','rejected','unsupported','expired')),
        -- The closed catalogue, again, in the database. There is no
        -- RUN_COMMAND here and an INSERT of one fails.
        CONSTRAINT agent_command_type_ck CHECK (type IN (
          'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
          'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
          'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY')),
        -- Lifetime at most 15 minutes, as the agent's Verifier enforces.
        CONSTRAINT agent_command_lifetime_ck
          CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '15 minutes'),
        CONSTRAINT agent_command_params_ck CHECK (jsonb_typeof(params) = 'object')
      )`);
    await q.query(`CREATE INDEX agent_command_queue_idx ON agent_command(tenant_id, device_id, status, issued_at)
                     WHERE status IN ('queued','delivered')`);
    await q.query(`CREATE INDEX agent_command_action_idx ON agent_command(tenant_id, response_action_id)
                     WHERE response_action_id IS NOT NULL`);

    await q.query(`
      CREATE TABLE agent_policy (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        version     bigint NOT NULL,
        sections    jsonb NOT NULL,
        signature   text NOT NULL,
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_policy_version_uk UNIQUE (tenant_id, version),
        CONSTRAINT agent_policy_version_ck CHECK (version > 0),
        CONSTRAINT agent_policy_sections_ck CHECK (jsonb_typeof(sections) = 'object')
      )`);

    await q.query(`
      CREATE TABLE agent_heartbeat (
        id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id               uuid NOT NULL REFERENCES tenant(id),
        device_id               text NOT NULL,
        sent_at                 timestamptz,
        received_at             timestamptz,
        module_health           jsonb NOT NULL DEFAULT '[]',
        spool_depth             int NOT NULL DEFAULT 0,
        events_dropped          bigint NOT NULL DEFAULT 0,
        cpu_percent             double precision NOT NULL DEFAULT 0,
        rss_bytes               bigint NOT NULL DEFAULT 0,
        isolated                boolean NOT NULL DEFAULT false,
        clock_skew_ms           bigint NOT NULL DEFAULT 0,
        agent_version           text,
        event_schema_version    text,
        modules                 text[] NOT NULL DEFAULT '{}',
        supported_commands      text[],
        hello_at                timestamptz,
        policy_version_applied  bigint,
        policy_errors           jsonb,
        policy_acked_at         timestamptz,
        policy_version_sent     bigint,
        policy_sent_at          timestamptz,
        update_status           jsonb NOT NULL DEFAULT '{}',
        created_at              timestamptz NOT NULL DEFAULT now(),
        updated_at              timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_heartbeat_device_uk UNIQUE (tenant_id, device_id)
      )`);

    // ── Device → tenant routing (no RLS; see header) ──────────────────────────
    await q.query(`
      CREATE TABLE agent_device_route (
        device_id   text PRIMARY KEY,
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        created_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_device_route_id_ck CHECK (device_id ~ '^DEV-[0-9A-F]{16}$')
      )`);
    await q.query(`GRANT SELECT, INSERT ON agent_device_route TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE ON agent_device_route FROM securityiq_app`);

    // ── Tenancy, exactly as migration 001 established it ──────────────────────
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

    // A signed policy version is a published fact; a new version supersedes
    // it. The application may not rewrite or erase one.
    await q.query(`REVOKE UPDATE, DELETE ON agent_policy FROM securityiq_app`);
    // Commands and certificates are evidence of what the control plane asked
    // for and whom it trusted. Status moves; rows are never deleted.
    await q.query(`REVOKE DELETE ON agent_command FROM securityiq_app`);
    await q.query(`REVOKE DELETE ON agent_certificate FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const table of ['agent_device_route', ...this.tenantTables.slice().reverse()]) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }
  }
}
