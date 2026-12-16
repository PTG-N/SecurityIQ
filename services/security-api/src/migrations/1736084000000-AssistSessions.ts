import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch D2): view-only remote assistance. docs/agent/REMOTE-ASSISTANCE.md
 *
 * - assist_setting: per tenant, whether a second person must approve each
 *   session and the longest session (config:write).
 * - assist_relay: which access gateways relay sessions, and the URL of
 *   their viewer listener (the control plane pins the gateway's registered
 *   certificate when it fetches frames).
 * - assist_session: one request, its approval, the signed START/END
 *   commands, the device's consent and end, the relay's counters and the
 *   viewer token (NULL once the session ended). Separation of duties and
 *   "approved before issued" are CHECKs, not only code.
 *
 * ADDITIVE ONLY: three new tables with FORCED row-level security and an
 * index on security_event for the assist event types. No frame is ever
 * stored.
 */
export class AssistSessions1736084000000 implements MigrationInterface {
  name = 'AssistSessions1736084000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE assist_setting (
        tenant_id               uuid PRIMARY KEY REFERENCES tenant(id),
        require_second_approver boolean NOT NULL DEFAULT false,
        max_session_minutes     integer NOT NULL DEFAULT 60,
        updated_by              text NOT NULL,
        updated_at              timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT assist_setting_minutes_ck CHECK (max_session_minutes BETWEEN 1 AND 240)
      )`);
    await q.query(`
      CREATE TABLE assist_relay (
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        gateway_key  text NOT NULL,
        viewer_url   text NOT NULL,
        enabled      boolean NOT NULL DEFAULT true,
        updated_by   text NOT NULL,
        updated_at   timestamptz NOT NULL DEFAULT now(),
        last_seen_at timestamptz,
        PRIMARY KEY (tenant_id, gateway_key),
        CONSTRAINT assist_relay_key_ck CHECK (gateway_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT assist_relay_url_ck CHECK (viewer_url ~ '^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$')
      )`);
    await q.query(`
      CREATE TABLE assist_session (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        device_id           text NOT NULL,
        relay_key           text NOT NULL,
        technician_id       text NOT NULL,
        technician          text NOT NULL,
        reason              text NOT NULL,
        ticket              text,
        minutes             integer NOT NULL,
        status              text NOT NULL,
        requires_approval   boolean NOT NULL,
        approved_by         text,
        decided_by          text,
        decided_at          timestamptz,
        decision_note       text,
        requested_at        timestamptz NOT NULL DEFAULT now(),
        issued_at           timestamptz,
        ends_at             timestamptz,
        command_id          uuid,
        end_command_id      uuid,
        viewer_token        text,
        viewer_token_sha256 text,
        consent             text,
        consent_at          timestamptz,
        started_at          timestamptz,
        ended_at            timestamptz,
        end_reason          text,
        frames              integer,
        bytes               bigint,
        relay_stats         jsonb,
        viewed_by           text[] NOT NULL DEFAULT '{}',
        CONSTRAINT assist_session_status_ck CHECK (status IN ('awaiting_approval', 'rejected', 'issued', 'active', 'declined',
          'ended', 'failed', 'cancelled')),
        CONSTRAINT assist_session_consent_ck CHECK (consent IS NULL OR consent IN ('accepted', 'declined', 'timeout', 'no_user', 'error')),
        CONSTRAINT assist_session_minutes_ck CHECK (minutes BETWEEN 1 AND 240),
        CONSTRAINT assist_session_text_ck CHECK (length(reason) BETWEEN 1 AND 200 AND coalesce(length(ticket), 0) <= 200
          AND coalesce(length(decision_note), 0) <= 2000 AND length(technician) <= 255),
        CONSTRAINT assist_session_relay_ck CHECK (relay_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT assist_session_sha_ck CHECK (viewer_token_sha256 IS NULL OR viewer_token_sha256 ~ '^[0-9a-f]{64}$'),
        -- Separation of duties: the approver is never the technician ...
        CONSTRAINT assist_session_sod_ck CHECK (approved_by IS NULL OR approved_by <> technician_id),
        -- ... and a session that needs approval is never issued without one.
        CONSTRAINT assist_session_approved_ck CHECK (NOT requires_approval OR command_id IS NULL OR approved_by IS NOT NULL),
        -- A finished session keeps no viewer token.
        CONSTRAINT assist_session_token_ck CHECK (status IN ('issued', 'active') OR viewer_token IS NULL)
      )`);
    await q.query(`CREATE INDEX assist_session_tenant_ix ON assist_session (tenant_id, requested_at DESC)`);
    await q.query(`CREATE INDEX assist_session_open_ix ON assist_session (tenant_id, relay_key) WHERE status IN ('issued', 'active')`);
    await q.query(`CREATE UNIQUE INDEX assist_session_command_uk ON assist_session (command_id) WHERE command_id IS NOT NULL`);
    for (const t of ['assist_setting', 'assist_relay', 'assist_session']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_assist_ix ON security_event (tenant_id, event_type, device_id, occurred_at DESC)
                     WHERE event_type IN ('assist_session_consent', 'assist_session_start', 'assist_session_end')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_assist_ix`);
    await q.query(`DROP TABLE IF EXISTS assist_session`);
    await q.query(`DROP TABLE IF EXISTS assist_relay`);
    await q.query(`DROP TABLE IF EXISTS assist_setting`);
  }
}
