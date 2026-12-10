import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * SR-22 follow-up: re-sign what a device holds after it switches to the
 * rotated command key (wire/key-resign.ts).
 *
 * - `agent_heartbeat.artifacts_held` (nullable jsonb): per pushed artefact
 *   kind, the version the device last reported `applied` (or `downloaded`,
 *   a staged agent binary) and when. Backfilled from `update_status` where
 *   the latest status says so; nothing else in existing rows changes.
 * - `agent_key_resign`: one job per (tenant, device, rotation), queued when
 *   the device first reports the new key, with a spread start time (due_at)
 *   inside the grace period, the plan (what to re-send and what was
 *   confirmed) and its outcome. A finished job is immutable (trigger).
 *
 * ADDITIVE ONLY: one nullable column, one table, one trigger function.
 * FORCED row-level security; no DELETE for the app; only the progress
 * columns are updatable.
 */
export class AgentKeyResign1735970000000 implements MigrationInterface {
  name = 'AgentKeyResign1735970000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_heartbeat ADD COLUMN artifacts_held jsonb`);
    await q.query(`
      UPDATE agent_heartbeat h SET artifacts_held = s.held
      FROM (
        SELECT id, jsonb_object_agg(e.key, jsonb_build_object('version', e.value->>'version', 'at', coalesce(e.value->>'at', now()::text))) AS held
        FROM agent_heartbeat, jsonb_each(CASE WHEN jsonb_typeof(update_status) = 'object' THEN update_status ELSE '{}'::jsonb END) e
        WHERE jsonb_typeof(e.value) = 'object'
          AND (e.value->>'state' = 'applied' OR (e.value->>'state' = 'downloaded' AND e.key = 'ARTIFACT_KIND_AGENT_BINARY'))
          AND e.value->>'version' ~ '^v?[0-9]{1,18}(\\.[0-9]{1,18}){0,7}$'
        GROUP BY id
      ) s
      WHERE h.id = s.id`);

    await q.query(`
      CREATE TABLE agent_key_resign (
        tenant_id         uuid NOT NULL REFERENCES tenant(id),
        device_id         text NOT NULL,
        rotation_id       uuid NOT NULL REFERENCES agent_command_key_rotation(id),
        state             text NOT NULL DEFAULT 'queued',
        switched_at       timestamptz NOT NULL,
        due_at            timestamptz NOT NULL,
        grace_ends_at     timestamptz NOT NULL,
        plan              jsonb,
        deliveries        integer NOT NULL DEFAULT 0,
        last_delivery_at  timestamptz,
        completed_at      timestamptz,
        outcome           text,
        created_at        timestamptz NOT NULL DEFAULT now(),
        updated_at        timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, device_id, rotation_id),
        CONSTRAINT agent_key_resign_state_ck CHECK (state IN ('queued', 'done', 'abandoned')),
        CONSTRAINT agent_key_resign_completed_ck CHECK ((state = 'queued') = (completed_at IS NULL)),
        CONSTRAINT agent_key_resign_due_ck CHECK (due_at >= switched_at AND due_at <= grace_ends_at),
        CONSTRAINT agent_key_resign_deliveries_ck CHECK (deliveries BETWEEN 0 AND 64),
        CONSTRAINT agent_key_resign_plan_ck CHECK (plan IS NULL OR (jsonb_typeof(plan) = 'object' AND octet_length(plan::text) <= 16384)),
        CONSTRAINT agent_key_resign_outcome_ck CHECK (outcome IS NULL OR length(outcome) <= 2048)
      )`);
    await q.query(`CREATE INDEX agent_key_resign_queued_ix ON agent_key_resign (tenant_id, grace_ends_at) WHERE state = 'queued'`);
    await q.query(`CREATE INDEX agent_key_resign_rotation_ix ON agent_key_resign (tenant_id, rotation_id, state)`);
    await q.query(`
      CREATE FUNCTION agent_key_resign_guard() RETURNS trigger LANGUAGE plpgsql AS $fn$
      BEGIN
        IF OLD.state <> 'queued' THEN
          RAISE EXCEPTION 'agent_key_resign: a finished job is immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.tenant_id <> OLD.tenant_id OR NEW.device_id <> OLD.device_id OR NEW.rotation_id <> OLD.rotation_id
          OR NEW.switched_at <> OLD.switched_at OR NEW.due_at <> OLD.due_at OR NEW.grace_ends_at <> OLD.grace_ends_at THEN
          RAISE EXCEPTION 'agent_key_resign: only progress columns change' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
      END
      $fn$`);
    await q.query(`
      CREATE TRIGGER agent_key_resign_guard BEFORE UPDATE ON agent_key_resign
        FOR EACH ROW EXECUTE FUNCTION agent_key_resign_guard()`);

    await q.query(`ALTER TABLE agent_key_resign ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_key_resign FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_key_resign_tenant_isolation ON agent_key_resign
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT ON agent_key_resign TO securityiq_app`);
    await q.query(`GRANT UPDATE (state, plan, deliveries, last_delivery_at, completed_at, outcome, updated_at) ON agent_key_resign TO securityiq_app`);
    await q.query(`REVOKE DELETE, TRUNCATE ON agent_key_resign FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_key_resign`);
    await q.query(`DROP FUNCTION IF EXISTS agent_key_resign_guard()`);
    await q.query(`ALTER TABLE agent_heartbeat DROP COLUMN IF EXISTS artifacts_held`);
  }
}
