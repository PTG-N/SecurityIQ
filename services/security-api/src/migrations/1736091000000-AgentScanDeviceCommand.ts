import { MigrationInterface, QueryRunner } from 'typeorm';
import { ALL_AGENT_COMMAND_TYPES_D2, SCAN_DEVICE_COMMAND_TYPES, checkValues } from '../modules/agent-control/wire/check-values';

/**
 * Decision 15 (detect lane, docs/agent/scope/detect.md): SCAN_DEVICE joins
 * the closed agent command catalogue (prevent module; on-demand quick or
 * full scan whose roots the device chooses; no approval, read-only).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED with every known type plus the
 * constraint's CURRENT values (other lanes widen it in parallel). Still no
 * RUN_COMMAND.
 */
export class AgentScanDeviceCommand1736091000000 implements MigrationInterface {
  name = 'AgentScanDeviceCommand1736091000000';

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
    const want = [...ALL_AGENT_COMMAND_TYPES_D2, ...SCAN_DEVICE_COMMAND_TYPES];
    await this.set(q, [...want, ...values.filter((v) => !want.includes(v))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    const values = await this.current(q);
    await this.set(q, values.filter((v) => !SCAN_DEVICE_COMMAND_TYPES.includes(v)));
  }
}
