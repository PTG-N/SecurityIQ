import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch Z): private access (ZPA replacement).
 * docs/agent/ZTNA-SWG-DESIGN.md
 *
 * - access_gateway: one SecurityIQ access gateway. Created by an operator
 *   with a one-time registration code (stored as a SHA-256 hash); the
 *   gateway enrols like an agent and binds its enrolled device id and its
 *   self-signed TLS certificate with that code. Devices pin that
 *   certificate (it is in their signed `access` policy section).
 * - access_app: the internal apps (hosts, ports, optional gateways).
 * - access_rule: who may reach an app (device groups, users, posture).
 *
 * ADDITIVE ONLY: three new tables with FORCED row-level security.
 */
export class AccessZtna1736030000000 implements MigrationInterface {
  name = 'AccessZtna1736030000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE access_gateway (
        id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id               uuid NOT NULL REFERENCES tenant(id),
        gateway_key             text NOT NULL,
        name                    text NOT NULL,
        address                 text NOT NULL,
        server_name             text NOT NULL,
        names                   text[] NOT NULL DEFAULT '{}',
        enabled                 boolean NOT NULL DEFAULT true,
        registration_code_hash  text,
        registration_expires_at timestamptz,
        device_id               text,
        certificate_pem         text,
        certificate_sha256      text,
        registered_at           timestamptz,
        last_seen_at            timestamptz,
        policy_version          text,
        last_stats              jsonb,
        agent_version           text,
        created_by              text NOT NULL,
        created_at              timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT access_gateway_key_uk UNIQUE (tenant_id, gateway_key),
        CONSTRAINT access_gateway_device_uk UNIQUE (tenant_id, device_id),
        CONSTRAINT access_gateway_key_ck CHECK (gateway_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT access_gateway_code_ck CHECK (registration_code_hash IS NULL OR registration_code_hash ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_gateway_cert_ck CHECK (certificate_sha256 IS NULL OR certificate_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_gateway_registered_ck CHECK ((device_id IS NULL) = (registered_at IS NULL)
          AND (device_id IS NULL OR certificate_pem IS NOT NULL)),
        CONSTRAINT access_gateway_text_ck CHECK (length(name) <= 200 AND length(address) <= 300 AND length(server_name) <= 253
          AND coalesce(length(certificate_pem), 0) <= 16384)
      )`);
    await q.query(`
      CREATE TABLE access_app (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        app_key     text NOT NULL,
        name        text NOT NULL,
        hosts       text[] NOT NULL,
        ports       text[] NOT NULL,
        gateways    text[] NOT NULL DEFAULT '{}',
        enabled     boolean NOT NULL DEFAULT true,
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT access_app_key_uk UNIQUE (tenant_id, app_key),
        CONSTRAINT access_app_key_ck CHECK (app_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT access_app_size_ck CHECK (cardinality(hosts) BETWEEN 1 AND 64 AND cardinality(ports) BETWEEN 1 AND 64
          AND cardinality(gateways) <= 16 AND length(name) <= 200)
      )`);
    await q.query(`
      CREATE TABLE access_rule (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        rule_key       text NOT NULL,
        app_key        text NOT NULL,
        priority       integer NOT NULL DEFAULT 100,
        action         text NOT NULL,
        device_groups  text[] NOT NULL DEFAULT '{}',
        users          text[] NOT NULL DEFAULT '{}',
        require        jsonb NOT NULL DEFAULT '{}',
        enabled        boolean NOT NULL DEFAULT true,
        created_by     text NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT access_rule_key_uk UNIQUE (tenant_id, rule_key),
        CONSTRAINT access_rule_key_ck CHECK (rule_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT access_rule_action_ck CHECK (action IN ('allow', 'deny')),
        CONSTRAINT access_rule_priority_ck CHECK (priority BETWEEN 0 AND 100000),
        CONSTRAINT access_rule_size_ck CHECK (cardinality(device_groups) <= 64 AND cardinality(users) <= 256)
      )`);
    await q.query(`CREATE INDEX access_rule_app_ix ON access_rule (tenant_id, app_key, priority)`);
    for (const t of ['access_gateway', 'access_app', 'access_rule']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT, UPDATE ON access_gateway TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON access_gateway FROM securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON access_app, access_rule TO securityiq_app`);
    await q.query(`REVOKE TRUNCATE ON access_app, access_rule FROM securityiq_app`);
    // Recent connections and web blocks are read from security_event.
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_access_ix ON security_event (tenant_id, event_type, occurred_at DESC)
                     WHERE event_type IN ('access_connection', 'web_block')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_access_ix`);
    await q.query(`DROP TABLE IF EXISTS access_rule`);
    await q.query(`DROP TABLE IF EXISTS access_app`);
    await q.query(`DROP TABLE IF EXISTS access_gateway`);
  }
}
