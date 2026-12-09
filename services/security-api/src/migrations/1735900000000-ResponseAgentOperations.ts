import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Agent operations become response actions
 * (docs/agent/proposals/control-plane-gated-operations.md, approved 9 Dec 2026).
 *
 * ADDITIVE ONLY: the response_action `action_type` and `mode` CHECKs are
 * WIDENED. Every value allowed before stays allowed, and only these are added:
 *
 * - action types INSTALL_SOFTWARE, UNINSTALL_SOFTWARE, INSTALL_PATCHES and
 *   COLLECT_ARTEFACT, so a decision-gate evaluation can approve them;
 * - mode `agent_operation`, the catalogue mode those four use.
 *
 * Still no `script` mode and no RUN_COMMAND: an INSERT of either fails.
 */
export class ResponseAgentOperations1735900000000 implements MigrationInterface {
  name = 'ResponseAgentOperations1735900000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_mode_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_mode_ck
        CHECK (mode IN ('mdm_delegate', 'edr_delegate', 'network_delegate', 'recommend', 'agent_operation'))`);

    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_action_type_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_action_type_ck
        CHECK (action_type IN (
          'BLOCK_PROCESS','TERMINATE_PROCESS','QUARANTINE_FILE','BLOCK_HASH',
          'BLOCK_IP','BLOCK_DOMAIN','ISOLATE_ENDPOINT','ENABLE_FIREWALL',
          'ENABLE_ENCRYPTION','RESTORE_CONFIGURATION',
          'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE','INSTALL_PATCHES','COLLECT_ARTEFACT'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new values; that is intended.
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_action_type_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_action_type_ck
        CHECK (action_type IN (
          'BLOCK_PROCESS','TERMINATE_PROCESS','QUARANTINE_FILE','BLOCK_HASH',
          'BLOCK_IP','BLOCK_DOMAIN','ISOLATE_ENDPOINT','ENABLE_FIREWALL',
          'ENABLE_ENCRYPTION','RESTORE_CONFIGURATION'))`);
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_mode_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_mode_ck
        CHECK (mode IN ('mdm_delegate', 'edr_delegate', 'network_delegate', 'recommend'))`);
  }
}
