import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F3): APPLY_CONFIG_BASELINE and REVERT_CONFIG join the
 * closed agent command catalogue (config module; docs/agent/CONFIG-ENFORCEMENT.md).
 *
 * ADDITIVE ONLY: the type CHECK is WIDENED. Unlike earlier migrations it does
 * not write a fixed list: it reads the values the constraint holds when it
 * runs and adds its two, so types added by a parallel batch (device control,
 * host firewall) are kept whatever order the migrations run in. Still no
 * RUN_COMMAND: an INSERT of one fails.
 */
const ADDED = ['APPLY_CONFIG_BASELINE', 'REVERT_CONFIG'];
const TYPE_RE = /^[A-Z][A-Z_]{0,63}$/;

async function currentTypes(q: QueryRunner): Promise<string[]> {
  const rows: Array<{ def: string }> = await q.query(
    `SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = 'agent_command'::regclass AND conname = 'agent_command_type_ck'`);
  if (!rows.length) throw new Error('agent_command_type_ck not found');
  const values = [...rows[0].def.matchAll(/'([^']+)'/g)].map((m) => m[1]);
  if (!values.length || values.some((v) => !TYPE_RE.test(v))) throw new Error(`unexpected agent_command_type_ck: ${rows[0].def}`);
  return values;
}

async function setTypes(q: QueryRunner, types: string[]): Promise<void> {
  // Every value matched TYPE_RE (capitals and underscores only), so the list is safe to inline.
  if (types.some((v) => !TYPE_RE.test(v))) throw new Error('invalid command type');
  await q.query(`ALTER TABLE agent_command DROP CONSTRAINT agent_command_type_ck`);
  await q.query(`ALTER TABLE agent_command ADD CONSTRAINT agent_command_type_ck CHECK (type IN (${types.map((t) => `'${t}'`).join(',')}))`);
}

export class AgentConfigCommands1736062000000 implements MigrationInterface {
  name = 'AgentConfigCommands1736062000000';

  public async up(q: QueryRunner): Promise<void> {
    const types = await currentTypes(q);
    await setTypes(q, [...types, ...ADDED.filter((t) => !types.includes(t))]);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    const types = await currentTypes(q);
    await setTypes(q, types.filter((t) => !ADDED.includes(t)));
  }
}
