import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane pipeline (decision 17 gap 1, docs/agent/EVENT-PIPELINE.md).
 *
 * - agent_event_loss: events lost before storage, per tenant, device, UTC
 *   day and reason (device_dropped: the agent's batch `dropped`;
 *   server_rejected: refused by validation). EDR-01.3.
 * - event_store_cursor: per tenant, how far the SOC pipeline has matched
 *   indicators against raw telemetry in the event store (pipeline mode).
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security; no DELETE.
 */
export class EventPipeline1736101700000 implements MigrationInterface {
  name = 'EventPipeline1736101700000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_event_loss (
        tenant_id  uuid NOT NULL REFERENCES tenant(id),
        device_id  text NOT NULL,
        day        date NOT NULL,
        reason     text NOT NULL,
        events     bigint NOT NULL DEFAULT 0,
        batches    bigint NOT NULL DEFAULT 0,
        last_at    timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, device_id, day, reason),
        CONSTRAINT agent_event_loss_reason_ck CHECK (reason IN ('device_dropped', 'server_rejected')),
        CONSTRAINT agent_event_loss_counts_ck CHECK (events >= 0 AND batches >= 0)
      )`);
    await q.query(`CREATE INDEX agent_event_loss_day_idx ON agent_event_loss (tenant_id, day DESC)`);
    await q.query(`
      CREATE TABLE event_store_cursor (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        pipeline    text NOT NULL,
        cursor_at   timestamptz NOT NULL,
        last_run_at timestamptz NOT NULL DEFAULT now(),
        last_error  text,
        processed   bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, pipeline),
        CONSTRAINT event_store_cursor_ck CHECK (pipeline IN ('ioc_raw'))
      )`);
    for (const t of ['agent_event_loss', 'event_store_cursor']) {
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
    await q.query(`DROP TABLE IF EXISTS event_store_cursor`);
    await q.query(`DROP TABLE IF EXISTS agent_event_loss`);
  }
}
