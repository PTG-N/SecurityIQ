import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * The agent reports isolation in its heartbeat
 * (docs/agent/proposals/local-stack-heartbeat-isolated.md; WIRE.md
 * "Heartbeat isolation"): `heartbeat.isolation { isolated, since, method }`,
 * from respond's persisted isolation record.
 *
 * - `agent_heartbeat.isolation_reported`: the latest heartbeat carried an
 *   isolation report. When false (older agents, respond not started) the
 *   fleet views fall back to the device's newest succeeded
 *   ISOLATE_ENDPOINT / RELEASE_ISOLATION command (wire/isolation.ts).
 * - `isolated_since`, `isolation_method` (wfp, netsh, nft, pf): as reported;
 *   NULL when not isolated or not reported.
 * - A partial index serves that fallback lookup.
 *
 * ADDITIVE ONLY: three columns (one NOT NULL with a default), a CHECK and an
 * index. Grants are unchanged (the app already updates agent_heartbeat).
 */
export class AgentHeartbeatIsolation1736000000000 implements MigrationInterface {
  name = 'AgentHeartbeatIsolation1736000000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      ALTER TABLE agent_heartbeat
        ADD COLUMN isolation_reported boolean NOT NULL DEFAULT false,
        ADD COLUMN isolated_since timestamptz,
        ADD COLUMN isolation_method text,
        ADD CONSTRAINT agent_heartbeat_isolation_method_ck
          CHECK (isolation_method IS NULL OR isolation_method IN ('wfp', 'netsh', 'nft', 'pf'))`);
    await q.query(`
      CREATE INDEX agent_command_isolation_ix ON agent_command (tenant_id, device_id, finished_at DESC)
       WHERE status = 'succeeded' AND type IN ('ISOLATE_ENDPOINT', 'RELEASE_ISOLATION')`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS agent_command_isolation_ix`);
    await q.query(`ALTER TABLE agent_heartbeat DROP CONSTRAINT IF EXISTS agent_heartbeat_isolation_method_ck,
      DROP COLUMN IF EXISTS isolation_method, DROP COLUMN IF EXISTS isolated_since, DROP COLUMN IF EXISTS isolation_reported`);
  }
}
