import { MigrationInterface, QueryRunner } from 'typeorm';
import {
  ALL_AGENT_COMMAND_TYPES_BITLOCKER, BITLOCKER_COMMAND_TYPES, BITLOCKER_RESPONSE_ACTION_TYPES, checkValues,
} from '../modules/agent-control/wire/check-values';

/**
 * Decision 17, SME MGT-02.1 (docs/agent/BITLOCKER-RANSOMWARE.md 2):
 * ESCROW_BITLOCKER_KEY, ROTATE_BITLOCKER_KEY and ENABLE_BITLOCKER join the
 * closed agent command catalogue (module bitlocker), and ENABLE_BITLOCKER
 * the response_action types (a gated agent operation: two people, eight
 * gates).
 *
 * ADDITIVE ONLY: both CHECKs are WIDENED from their CURRENT values (other
 * lanes widen them in parallel). Still no RUN_COMMAND.
 */
export class AgentBitLockerCommands1736102500000 implements MigrationInterface {
  name = 'AgentBitLockerCommands1736102500000';

  private async current(q: QueryRunner, table: string, constraint: string, sentinel: string): Promise<string[]> {
    const rows = await q.query(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = '${table}'::regclass AND conname = '${constraint}'`);
    if (!rows?.length) throw new Error(`${constraint} not found; earlier migrations missing`);
    const values = checkValues(String(rows[0].def));
    if (!values.includes(sentinel)) throw new Error(`unexpected ${constraint}: ${rows[0].def}`);
    return values;
  }

  private async set(q: QueryRunner, table: string, constraint: string, column: string, values: string[]): Promise<void> {
    for (const v of values) if (!/^[A-Z_]+$/.test(v)) throw new Error(`bad type ${v}`);
    await q.query(`ALTER TABLE ${table} DROP CONSTRAINT ${constraint}`);
    await q.query(`ALTER TABLE ${table} ADD CONSTRAINT ${constraint} CHECK (${column} IN (${values.map((v) => `'${v}'`).join(',')}))`);
  }

  public async up(q: QueryRunner): Promise<void> {
    const cmds = await this.current(q, 'agent_command', 'agent_command_type_ck', 'TERMINATE_PROCESS');
    const all = [...new Set(ALL_AGENT_COMMAND_TYPES_BITLOCKER)];
    await this.set(q, 'agent_command', 'agent_command_type_ck', 'type', [...all, ...cmds.filter((v) => !all.includes(v))]);
    const acts = await this.current(q, 'response_action', 'response_action_type_ck', 'ISOLATE_ENDPOINT');
    await this.set(q, 'response_action', 'response_action_type_ck', 'action_type',
      [...acts, ...BITLOCKER_RESPONSE_ACTION_TYPES.filter((v) => !acts.includes(v))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    const acts = await this.current(q, 'response_action', 'response_action_type_ck', 'ISOLATE_ENDPOINT');
    await this.set(q, 'response_action', 'response_action_type_ck', 'action_type', acts.filter((v) => !BITLOCKER_RESPONSE_ACTION_TYPES.includes(v)));
    const cmds = await this.current(q, 'agent_command', 'agent_command_type_ck', 'TERMINATE_PROCESS');
    await this.set(q, 'agent_command', 'agent_command_type_ck', 'type', cmds.filter((v) => !BITLOCKER_COMMAND_TYPES.includes(v)));
  }
}
