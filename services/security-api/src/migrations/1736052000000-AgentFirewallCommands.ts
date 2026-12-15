import { MigrationInterface, QueryRunner } from 'typeorm';

/** The two command types this migration adds to the closed catalogue. */
export const FIREWALL_COMMAND_TYPES = ['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY'];

/**
 * Parse the value list of `CHECK ((type = ANY (ARRAY['A'::text, ...])))` or
 * `CHECK (type IN ('A', ...))` as pg_get_constraintdef prints it.
 */
export function checkValues(def: string): string[] {
  return [...def.matchAll(/'([A-Z_]+)'/g)].map((m) => m[1]);
}

/**
 * Decision 14 (batch F2, docs/agent/HOST-FIREWALL.md):
 * APPLY_FIREWALL_POLICY and REMOVE_FIREWALL_POLICY join the closed agent
 * command catalogue (firewall module; no approval at the agent).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED; every row valid before stays
 * valid. Other lanes widen the same constraint in parallel, so the new list
 * is the constraint's CURRENT values plus these two (never a fixed list that
 * could drop a value another migration added). Still no RUN_COMMAND.
 */
export class AgentFirewallCommands1736052000000 implements MigrationInterface {
  name = 'AgentFirewallCommands1736052000000';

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
    await this.set(q, [...values, ...FIREWALL_COMMAND_TYPES.filter((t) => !values.includes(t))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    const values = await this.current(q);
    await this.set(q, values.filter((v) => !FIREWALL_COMMAND_TYPES.includes(v)));
  }
}
