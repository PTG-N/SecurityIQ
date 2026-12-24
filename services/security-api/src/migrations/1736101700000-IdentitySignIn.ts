import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane idp (docs/agent/IDENTITY.md): console sign-in through the identity
 * provider, server-side sessions, API tokens and private-access tickets.
 *
 * - auth_login_request: one OIDC sign-in in progress (state, nonce, PKCE
 *   verifier, browser binding hash), single use, 10 minutes.
 * - auth_session: console sessions; the cookie is never stored, only its
 *   SHA-256; idle and absolute expiry.
 * - api_token: scoped, expiring automation tokens, SHA-256 at rest.
 * - access_signin_request: a device's private-access sign-in (PKCE
 *   challenge, loopback redirect, one-time code hash).
 * - access_user_ticket: live access tickets (SHA-256 only), bound to the
 *   device and its certificate; listed in the gateway's signed document.
 * - access_rule: idp_users and idp_groups columns (IdP rules, format v2).
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security, two new columns
 * with defaults. No DELETE grant: rows end by state (used_at, ended_at,
 * revoked_at), so the history stays.
 */
export class IdentitySignIn1736101700000 implements MigrationInterface {
  name = 'IdentitySignIn1736101700000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE auth_login_request (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        state_hash            text NOT NULL,
        nonce                 text NOT NULL,
        code_verifier         text NOT NULL,
        browser_binding_hash  text NOT NULL,
        return_to             text NOT NULL DEFAULT '/',
        purpose               text NOT NULL DEFAULT 'console',
        device_request_id     uuid,
        created_at            timestamptz NOT NULL DEFAULT now(),
        expires_at            timestamptz NOT NULL,
        used_at               timestamptz,
        CONSTRAINT auth_login_request_purpose_ck CHECK (purpose IN ('console', 'device')),
        CONSTRAINT auth_login_request_size_ck CHECK (length(return_to) <= 512 AND length(nonce) <= 128 AND length(code_verifier) <= 128)
      )`);
    await q.query(`CREATE UNIQUE INDEX auth_login_request_state_uk ON auth_login_request (tenant_id, state_hash)`);

    await q.query(`
      CREATE TABLE auth_session (
        id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id            uuid NOT NULL REFERENCES tenant(id),
        token_hash           text NOT NULL,
        csrf_hash            text NOT NULL,
        user_id              uuid NOT NULL,
        subject              text NOT NULL,
        email                text NOT NULL,
        display_name         text NOT NULL DEFAULT '',
        roles                text[] NOT NULL DEFAULT '{}',
        mfa_evidence         text NOT NULL DEFAULT '',
        created_at           timestamptz NOT NULL DEFAULT now(),
        last_seen_at         timestamptz NOT NULL DEFAULT now(),
        idle_expires_at      timestamptz NOT NULL,
        absolute_expires_at  timestamptz NOT NULL,
        ended_at             timestamptz,
        end_reason           text,
        ended_by             text,
        client_ip            text,
        user_agent           text,
        CONSTRAINT auth_session_end_ck CHECK (end_reason IS NULL OR end_reason IN ('logout', 'idle', 'absolute', 'admin', 'user_disabled'))
      )`);
    await q.query(`CREATE UNIQUE INDEX auth_session_token_uk ON auth_session (tenant_id, token_hash)`);
    await q.query(`CREATE INDEX auth_session_live_idx ON auth_session (tenant_id, created_at DESC) WHERE ended_at IS NULL`);

    await q.query(`
      CREATE TABLE api_token (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        name          text NOT NULL,
        token_hash    text NOT NULL,
        token_prefix  text NOT NULL,
        scopes        text[] NOT NULL,
        created_by    text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        expires_at    timestamptz NOT NULL,
        last_used_at  timestamptz,
        revoked_at    timestamptz,
        revoked_by    text,
        CONSTRAINT api_token_size_ck CHECK (length(name) BETWEEN 1 AND 100 AND cardinality(scopes) BETWEEN 1 AND 64),
        CONSTRAINT api_token_expiry_ck CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days')
      )`);
    await q.query(`CREATE UNIQUE INDEX api_token_hash_uk ON api_token (tenant_id, token_hash)`);

    await q.query(`
      CREATE TABLE access_signin_request (
        id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        device_id         text NOT NULL,
        cert_sha256       text NOT NULL,
        code_challenge    text NOT NULL,
        agent_state       text NOT NULL,
        redirect_uri      text NOT NULL,
        status            text NOT NULL DEFAULT 'pending',
        user_id           uuid,
        code_hash         text,
        code_expires_at   timestamptz,
        created_at        timestamptz NOT NULL DEFAULT now(),
        expires_at        timestamptz NOT NULL,
        redeemed_at       timestamptz,
        ticket_id         uuid,
        claims            jsonb NOT NULL DEFAULT '{}'::jsonb,
        CONSTRAINT access_signin_request_status_ck CHECK (status IN ('pending', 'authenticated', 'refused', 'redeemed')),
        CONSTRAINT access_signin_request_size_ck CHECK (length(redirect_uri) <= 256 AND length(agent_state) <= 128 AND length(code_challenge) <= 128)
      )`);
    await q.query(`CREATE INDEX access_signin_request_device_idx ON access_signin_request (tenant_id, device_id, created_at DESC)`);

    await q.query(`
      CREATE TABLE access_user_ticket (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        device_id      text NOT NULL,
        cert_sha256    text NOT NULL,
        ticket_sha256  text NOT NULL,
        user_id        uuid NOT NULL,
        user_name      text NOT NULL,
        subject        text,
        idp_groups     text[] NOT NULL DEFAULT '{}',
        mfa            boolean NOT NULL,
        mfa_evidence   text NOT NULL DEFAULT '',
        issued_at      timestamptz NOT NULL DEFAULT now(),
        expires_at     timestamptz NOT NULL,
        revoked_at     timestamptz,
        revoked_by     text,
        revoke_reason  text,
        CONSTRAINT access_user_ticket_hash_ck CHECK (ticket_sha256 ~ '^[0-9a-f]{64}$' AND cert_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT access_user_ticket_mfa_ck CHECK (mfa)
      )`);
    await q.query(`CREATE UNIQUE INDEX access_user_ticket_hash_uk ON access_user_ticket (tenant_id, ticket_sha256)`);
    await q.query(`CREATE INDEX access_user_ticket_live_idx ON access_user_ticket (tenant_id, device_id) WHERE revoked_at IS NULL`);

    await q.query(`ALTER TABLE access_rule ADD COLUMN IF NOT EXISTS idp_users text[] NOT NULL DEFAULT '{}'`);
    await q.query(`ALTER TABLE access_rule ADD COLUMN IF NOT EXISTS idp_groups text[] NOT NULL DEFAULT '{}'`);

    for (const t of ['auth_login_request', 'auth_session', 'api_token', 'access_signin_request', 'access_user_ticket']) {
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
    await q.query(`ALTER TABLE access_rule DROP COLUMN IF EXISTS idp_groups`);
    await q.query(`ALTER TABLE access_rule DROP COLUMN IF EXISTS idp_users`);
    for (const t of ['access_user_ticket', 'access_signin_request', 'api_token', 'auth_session', 'auth_login_request']) {
      await q.query(`DROP TABLE IF EXISTS ${t}`);
    }
  }
}
