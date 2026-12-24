import { MigrationInterface, QueryRunner } from 'typeorm';
import { APPCTL_COMMAND_TYPES, ALL_AGENT_COMMAND_TYPES_APPCTL, checkValues } from '../modules/agent-control/wire/check-values';

/**
 * Decision 17, SME EPP-01 (docs/agent/APP-CONTROL.md): APPLY_APP_CONTROL_POLICY
 * and REMOVE_APP_CONTROL_POLICY join the closed agent command catalogue
 * (module appcontrol; no approval at the agent, issued only by an App
 * Control rollout).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED to every known type plus the
 * constraint's CURRENT values (other lanes widen it in parallel). Still no
 * RUN_COMMAND.
 */
export class AgentAppControlCommands1736101900000 implements MigrationInterface {
  name = 'AgentAppControlCommands1736101900000';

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
    const all = [...new Set(ALL_AGENT_COMMAND_TYPES_APPCTL)];
    await this.set(q, [...all, ...values.filter((v) => !all.includes(v))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    const values = await this.current(q);
    await this.set(q, values.filter((v) => !APPCTL_COMMAND_TYPES.includes(v)));
  }
}
