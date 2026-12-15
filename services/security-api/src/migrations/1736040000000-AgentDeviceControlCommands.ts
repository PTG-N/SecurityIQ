import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F1, device control; docs/agent/DEVICE-CONTROL.md):
 *
 * - agent_command: APPLY_DEVICE_CONTROL, REMOVE_DEVICE_CONTROL,
 *   ALLOW_DEVICE_TEMPORARILY and REVOKE_DEVICE_EXCEPTION join the closed
 *   agent command catalogue (devicecontrol module);
 * - response_action: ALLOW_DEVICE_TEMPORARILY, so a decision-gate
 *   evaluation can approve a temporary exception (agent_operation mode,
 *   already allowed).
 *
 * ADDITIVE ONLY: both type CHECKs are WIDENED; every row valid before stays
 * valid. Still no RUN_COMMAND and no script mode: an INSERT of either fails.
 */
const COMMANDS_BEFORE = `'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
        'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
        'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY',
        'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE','APPLY_DNS_FILTER','REMOVE_DNS_FILTER'`;
const ACTIONS_BEFORE = `'BLOCK_PROCESS','TERMINATE_PROCESS','QUARANTINE_FILE','BLOCK_HASH',
          'BLOCK_IP','BLOCK_DOMAIN','ISOLATE_ENDPOINT','ENABLE_FIREWALL',
          'ENABLE_ENCRYPTION','RESTORE_CONFIGURATION',
          'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE','INSTALL_PATCHES','COLLECT_ARTEFACT'`;

export class AgentDeviceControlCommands1736040000000 implements MigrationInterface {
  name = 'AgentDeviceControlCommands1736040000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (
        ${COMMANDS_BEFORE},
        'APPLY_DEVICE_CONTROL','REMOVE_DEVICE_CONTROL','ALLOW_DEVICE_TEMPORARILY','REVOKE_DEVICE_EXCEPTION'))`);
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_action_type_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_action_type_ck
        CHECK (action_type IN (
          ${ACTIONS_BEFORE},
          'ALLOW_DEVICE_TEMPORARILY'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT response_action_type_ck`);
    await q.query(`ALTER TABLE response_action ADD CONSTRAINT response_action_type_ck CHECK (action_type IN (${ACTIONS_BEFORE}))`);
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (${COMMANDS_BEFORE}))`);
  }
}
