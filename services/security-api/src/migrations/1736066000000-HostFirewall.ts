import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F2): managed host firewall. docs/agent/HOST-FIREWALL.md
 *
 * - firewall_policy: named `firewall` section documents edited in the
 *   console (config:write). section_text is the exact text that is signed
 *   into the agent policy; section_sha256 is the agent's policy hash.
 * - firewall_rollout: applying a policy (or removing the rule set) for a
 *   device group or the tenant default. A rollout that reaches more than
 *   one device is dispatched only after a DIFFERENT person approved it:
 *   enforced here by CHECKs, not only in code.
 *
 * ADDITIVE ONLY: two new tables with FORCED row-level security and an
 * index on security_event for the two firewall event types.
 */
export class HostFirewall1736066000000 implements MigrationInterface {
  name = 'HostFirewall1736066000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE firewall_policy (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        policy_key      text NOT NULL,
        name            text NOT NULL,
        description     text NOT NULL DEFAULT '',
        document        jsonb NOT NULL,
        section_text    text NOT NULL,
        section_sha256  text NOT NULL,
        version         integer NOT NULL DEFAULT 1,
        created_by      text NOT NULL,
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_by      text NOT NULL,
        updated_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT firewall_policy_key_uk UNIQUE (tenant_id, policy_key),
        CONSTRAINT firewall_policy_key_ck CHECK (policy_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        CONSTRAINT firewall_policy_sha_ck CHECK (section_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT firewall_policy_size_ck CHECK (length(section_text) <= 262144 AND length(name) <= 200
          AND length(description) <= 2000 AND version >= 1)
      )`);
    await q.query(`
      CREATE TABLE firewall_rollout (
        id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        action                text NOT NULL,
        policy_key            text,
        policy_version        integer,
        device_group          text,
        section_text          text,
        section_sha256        text,
        target_devices        integer NOT NULL,
        status                text NOT NULL,
        reason                text NOT NULL DEFAULT '',
        requested_by          text NOT NULL,
        requested_at          timestamptz NOT NULL DEFAULT now(),
        approved_by           text,
        decided_by            text,
        decided_at            timestamptz,
        decision_note         text,
        agent_policy_version  text,
        dispatched_at         timestamptz,
        dispatch_summary      jsonb,
        CONSTRAINT firewall_rollout_action_ck CHECK (action IN ('apply', 'remove')),
        CONSTRAINT firewall_rollout_status_ck CHECK (status IN ('pending_approval', 'rejected', 'dispatched')),
        CONSTRAINT firewall_rollout_apply_ck CHECK ((action = 'apply') = (section_sha256 IS NOT NULL AND section_text IS NOT NULL
          AND policy_key IS NOT NULL)),
        CONSTRAINT firewall_rollout_sha_ck CHECK (section_sha256 IS NULL OR section_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT firewall_rollout_group_ck CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
        -- Separation of duties: the approver is never the requester ...
        CONSTRAINT firewall_rollout_sod_ck CHECK (approved_by IS NULL OR approved_by <> requested_by),
        -- ... and a rollout to more than one device is never dispatched without one.
        CONSTRAINT firewall_rollout_two_person_ck CHECK (status <> 'dispatched' OR target_devices <= 1 OR approved_by IS NOT NULL),
        CONSTRAINT firewall_rollout_size_ck CHECK (target_devices >= 0 AND length(reason) <= 2000
          AND coalesce(length(decision_note), 0) <= 2000 AND coalesce(length(section_text), 0) <= 262144)
      )`);
    await q.query(`CREATE INDEX firewall_rollout_group_ix ON firewall_rollout (tenant_id, device_group, requested_at DESC)`);
    for (const t of ['firewall_policy', 'firewall_rollout']) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE ON ${t} TO securityiq_app`);
      await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
    await q.query(`CREATE INDEX IF NOT EXISTS security_event_firewall_ix ON security_event (tenant_id, event_type, device_id, occurred_at DESC)
                     WHERE event_type IN ('firewall_status', 'firewall_block')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS security_event_firewall_ix`);
    await q.query(`DROP TABLE IF EXISTS firewall_rollout`);
    await q.query(`DROP TABLE IF EXISTS firewall_policy`);
  }
}
