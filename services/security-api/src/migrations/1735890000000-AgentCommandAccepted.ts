import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 3 (long-running commands) and decision 4 (software commands) on
 * `agent_command`. docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md
 *
 * ADDITIVE ONLY: the status and type CHECKs are WIDENED (every row valid
 * before stays valid; nothing is removed from either set), and two nullable
 * columns are added.
 *
 * - status `accepted`: the agent started the work and will report the final
 *   status later with the same command id. Such a row stays open until that
 *   result or `final_deadline_at`, when the sweep fails it.
 * - `final_deadline_at` is bounded here too: at most 24 hours after issue.
 * - types INSTALL_SOFTWARE and UNINSTALL_SOFTWARE join the closed catalogue.
 *   Still no RUN_COMMAND: an INSERT of one fails.
 */
export class AgentCommandAccepted1735890000000 implements MigrationInterface {
  name = 'AgentCommandAccepted1735890000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      ALTER TABLE agent_command
        ADD COLUMN accepted_at        timestamptz,
        ADD COLUMN final_deadline_at  timestamptz`);
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_status_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_status_ck CHECK (status IN
        ('queued','delivered','accepted','succeeded','failed','rejected','unsupported','expired'))`);
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (
        'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
        'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
        'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY',
        'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE'))`);
    await q.query(`
      ALTER TABLE agent_command
        ADD CONSTRAINT agent_command_accepted_ck
          CHECK (status <> 'accepted' OR (accepted_at IS NOT NULL AND final_deadline_at IS NOT NULL)),
        ADD CONSTRAINT agent_command_deadline_ck
          CHECK (final_deadline_at IS NULL OR final_deadline_at <= issued_at + interval '24 hours')`);
    await q.query(`CREATE INDEX agent_command_accepted_idx ON agent_command(tenant_id, final_deadline_at)
                     WHERE status = 'accepted'`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP INDEX IF EXISTS agent_command_accepted_idx`);
    await q.query(`
      ALTER TABLE agent_command
        DROP CONSTRAINT IF EXISTS agent_command_deadline_ck,
        DROP CONSTRAINT IF EXISTS agent_command_accepted_ck`);
    // Narrowing back fails while rows use the new values; that is intended.
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (
        'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
        'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
        'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY'))`);
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_status_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_status_ck CHECK (status IN
        ('queued','delivered','succeeded','failed','rejected','unsupported','expired'))`);
    await q.query(`ALTER TABLE agent_command DROP COLUMN IF EXISTS final_deadline_at, DROP COLUMN IF EXISTS accepted_at`);
  }
}
