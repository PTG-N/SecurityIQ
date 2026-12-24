import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 17 item 6 (SME ZTA-01, ZTA-02): zero-trust access without VPN.
 * docs/agent/ZTA-BROKER.md
 *
 * - access_broker: one internet-facing access broker. Created by an operator
 *   with a one-time registration code (SHA-256 stored); it enrols like an
 *   agent in group access-brokers and binds its enrolled device id and its
 *   self-signed TLS certificate with that code. Devices and connectors pin
 *   that certificate from their signed policy.
 * - access_connector: one app connector (group access-connectors); bound the
 *   same way; reports health with every poll.
 * - access_connector_app: which apps a connector serves.
 * - access_app.route: gateway (direct, as before) or broker.
 *
 * ADDITIVE ONLY: three new tables with FORCED row-level security and one new
 * column with a default.
 */
export class AccessBrokerConnector1736102900000 implements MigrationInterface {
  name = 'AccessBrokerConnector1736102900000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE access_broker (
        id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id               uuid NOT NULL REFERENCES tenant(id),
        broker_key              text NOT NULL,
        name                    text NOT NULL,
        address                 text NOT NULL,
        server_name             text NOT NULL,
        connector_address       text NOT NULL,
        connector_server_name   text NOT NULL,
        withdraw_within_seconds integer NOT NULL DEFAULT 60,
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
        CONSTRAINT access_broker_key_uk UNIQUE (tenant_id, broker_key),
        CONSTRAINT access_broker_device_uk UNIQUE (tenant_id, device_id),
        CONSTRAINT access_broker_key_ck CHECK (broker_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT access_broker_withdraw_ck CHECK (withdraw_within_seconds BETWEEN 10 AND 900),
        CONSTRAINT access_broker_code_ck CHECK (registration_code_hash IS NULL OR registration_code_hash ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_broker_cert_ck CHECK (certificate_sha256 IS NULL OR certificate_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_broker_registered_ck CHECK ((device_id IS NULL) = (registered_at IS NULL)
          AND (device_id IS NULL OR certificate_pem IS NOT NULL)),
        CONSTRAINT access_broker_text_ck CHECK (length(name) <= 200 AND length(address) <= 300 AND length(server_name) <= 253
          AND length(connector_address) <= 300 AND length(connector_server_name) <= 253 AND coalesce(length(certificate_pem), 0) <= 16384)
      )`);
    await q.query(`
      CREATE TABLE access_connector (
        id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id               uuid NOT NULL REFERENCES tenant(id),
        connector_key           text NOT NULL,
        name                    text NOT NULL,
        enabled                 boolean NOT NULL DEFAULT true,
        registration_code_hash  text,
        registration_expires_at timestamptz,
        device_id               text,
        registered_at           timestamptz,
        last_seen_at            timestamptz,
        config_version          text,
        last_health             jsonb,
        agent_version           text,
        created_by              text NOT NULL,
        created_at              timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT access_connector_key_uk UNIQUE (tenant_id, connector_key),
        CONSTRAINT access_connector_device_uk UNIQUE (tenant_id, device_id),
        CONSTRAINT access_connector_key_ck CHECK (connector_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT access_connector_code_ck CHECK (registration_code_hash IS NULL OR registration_code_hash ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_connector_registered_ck CHECK ((device_id IS NULL) = (registered_at IS NULL)),
        CONSTRAINT access_connector_text_ck CHECK (length(name) <= 200)
      )`);
    await q.query(`
      CREATE TABLE access_connector_app (
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        connector_key  text NOT NULL,
        app_key        text NOT NULL,
        created_by     text NOT NULL,
        created_at     timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, connector_key, app_key),
        CONSTRAINT access_connector_app_keys_ck CHECK (connector_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$' AND app_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$')
      )`);
    await q.query(`CREATE INDEX access_connector_app_app_ix ON access_connector_app (tenant_id, app_key)`);
    await q.query(`ALTER TABLE access_app ADD COLUMN IF NOT EXISTS route text NOT NULL DEFAULT 'gateway'`);
    await q.query(`ALTER TABLE access_app ADD CONSTRAINT access_app_route_ck CHECK (route IN ('gateway', 'broker'))`);
    for (const t of ['access_broker', 'access_connector', 'access_connector_app']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
    }
    await q.query(`GRANT SELECT, INSERT, UPDATE ON access_broker, access_connector TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON access_broker, access_connector FROM securityiq_app`);
    await q.query(`GRANT SELECT, INSERT, DELETE ON access_connector_app TO securityiq_app`);
    await q.query(`REVOKE UPDATE, TRUNCATE ON access_connector_app FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE access_app DROP CONSTRAINT IF EXISTS access_app_route_ck`);
    await q.query(`ALTER TABLE access_app DROP COLUMN IF EXISTS route`);
    await q.query(`DROP TABLE IF EXISTS access_connector_app`);
    await q.query(`DROP TABLE IF EXISTS access_connector`);
    await q.query(`DROP TABLE IF EXISTS access_broker`);
  }
}
