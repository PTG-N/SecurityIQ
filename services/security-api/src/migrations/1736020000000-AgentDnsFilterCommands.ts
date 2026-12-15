import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch Z): APPLY_DNS_FILTER and REMOVE_DNS_FILTER join the
 * closed agent command catalogue (webfilter module; no parameters, no
 * approval).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED; every row valid before stays
 * valid. Still no RUN_COMMAND: an INSERT of one fails.
 */
export class AgentDnsFilterCommands1736020000000 implements MigrationInterface {
  name = 'AgentDnsFilterCommands1736020000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (
        'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
        'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
        'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY',
        'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE','APPLY_DNS_FILTER','REMOVE_DNS_FILTER'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`
      ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (
        'TERMINATE_PROCESS','BLOCK_PROCESS','QUARANTINE_FILE','BLOCK_HASH','ISOLATE_ENDPOINT',
        'UNBLOCK_PROCESS','RESTORE_FILE','UNBLOCK_HASH','RELEASE_ISOLATION',
        'RUN_APPROVED_QUERY','COLLECT_ARTEFACT','SCAN_PATH','INSTALL_PATCHES','REFRESH_POLICY',
        'INSTALL_SOFTWARE','UNINSTALL_SOFTWARE'))`);
  }
}
