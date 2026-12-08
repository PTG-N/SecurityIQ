import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Align the response_action mode constraint with the typed action catalogue.
 *
 * Adds `edr_delegate` and `network_delegate` — SecurityIQ delegates to whichever
 * system legitimately owns the change (MDM, EDR, or the network control point).
 *
 * REMOVES `script`. A generic "run this script" mode is a remote-execution
 * primitive, and an endpoint platform that has one IS a remote-execution
 * platform regardless of what its policy documents say. Every action is now a
 * typed entry in the catalogue with declared reversibility and blast radius.
 */
export class ResponseModes1735780000000 implements MigrationInterface {
  name = 'ResponseModes1735780000000';

  public async up(q: QueryRunner): Promise<void> {
    // Nothing should exist in 'script' mode, but fail loudly rather than
    // silently rewriting a row that recorded a real action.
    const [{ count }] = await q.query(
      `SELECT COUNT(*)::int AS count FROM response_action WHERE mode = 'script'`,
    );
    if (count > 0) {
      throw new Error(
        `${count} response_action row(s) use the removed 'script' mode. Review them before migrating — they represent arbitrary execution that the catalogue no longer permits.`,
      );
    }

    await q.query(`ALTER TABLE response_action DROP CONSTRAINT IF EXISTS response_mode_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_mode_ck
        CHECK (mode IN ('mdm_delegate', 'edr_delegate', 'network_delegate', 'recommend'))
    `);

    await q.query(`ALTER TABLE response_action DROP CONSTRAINT IF EXISTS response_action_type_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_action_type_ck
        CHECK (action_type IN (
          'BLOCK_PROCESS','TERMINATE_PROCESS','QUARANTINE_FILE','BLOCK_HASH',
          'BLOCK_IP','BLOCK_DOMAIN','ISOLATE_ENDPOINT','ENABLE_FIREWALL',
          'ENABLE_ENCRYPTION','RESTORE_CONFIGURATION'
        ))
    `);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT IF EXISTS response_action_type_ck`);
    await q.query(`ALTER TABLE response_action DROP CONSTRAINT IF EXISTS response_mode_ck`);
    await q.query(`
      ALTER TABLE response_action ADD CONSTRAINT response_mode_ck
        CHECK (mode IN ('mdm_delegate','recommend','script'))
    `);
  }
}
