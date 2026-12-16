import { MigrationInterface, QueryRunner } from 'typeorm';
import { ALL_AGENT_COMMAND_TYPES_D2, CONTAINER_COMMAND_TYPES, SCAN_DEVICE_COMMAND_TYPES, checkValues } from '../modules/agent-control/wire/check-values';

/**
 * Decision 15 (lane vulnmgmt): COLLECT_CONTAINER_IMAGES joins the closed
 * agent command catalogue (containers module; read-only, no approval).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED to every known type plus the
 * constraint's CURRENT values (other lanes widen it in parallel). Still no
 * RUN_COMMAND. Lists every type: runs after detect's 1736091000000 (SCAN_DEVICE).
 */
export class AgentContainerCommands1736093000000 implements MigrationInterface {
  name = 'AgentContainerCommands1736093000000';

  private async current(q: QueryRunner): Promise<string[]> {
    const rows = await q.query(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = 'agent_command'::regclass AND conname = 'agent_command_type_ck'`);
    if (!rows?.length) throw new Error('agent_command_type_ck not found; earlier migrations missing');
    const values = checkValues(String(rows[0].def));
    if (!values.includes('TERMINATE_PROCESS')) throw new Error(`unexpected agent_command_type_ck: ${rows[0].def}`);
    return values;
  }

  private async set(q: QueryRunner, values: string[]): Promise<void> {
    for (const v of values) if (!/^[A-Z_]+$/.test(v)) throw new Error(`bad command type ${v}`);
    await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
    await q.query(`ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (${
      values.map((v) => `'${v}'`).join(',')}))`);
  }

  public async up(q: QueryRunner): Promise<void> {
    const values = await this.current(q);
    const all = [...new Set([...ALL_AGENT_COMMAND_TYPES_D2, ...SCAN_DEVICE_COMMAND_TYPES, ...CONTAINER_COMMAND_TYPES])];
    await this.set(q, [...all, ...values.filter((v) => !all.includes(v))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    const values = await this.current(q);
    await this.set(q, values.filter((v) => !CONTAINER_COMMAND_TYPES.includes(v)));
  }
}
