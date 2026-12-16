import { MigrationInterface, QueryRunner } from 'typeorm';
import { ALL_AGENT_COMMAND_TYPES_ITOPS, ITOPS_COMMAND_TYPES } from '../modules/agent-control/wire/check-values';

/**
 * Decision 15 (scope lane itops): ASSESS_PATCHES joins the closed agent
 * command catalogue (patch module; one read-only assessment on demand).
 *
 * ADDITIVE ONLY: the agent_command type CHECK is WIDENED; every row valid
 * before stays valid. The new constraint lists every type this branch knows
 * AND keeps any other value the constraint holds when this runs, so a type
 * added by a parallel batch (remote assistance, for example) is never
 * dropped. response_action is untouched: ASSESS_PATCHES is not a response
 * action. Still no RUN_COMMAND: an INSERT of one fails.
 */
const VALUE_RE = /^[A-Z][A-Z_]{0,63}$/;
const TABLE = 'agent_command';
const CONSTRAINT = 'agent_command_type_ck';

async function current(q: QueryRunner): Promise<string[]> {
  const rows: Array<{ def: string }> = await q.query(
    `SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = $1::regclass AND conname = $2`, [TABLE, CONSTRAINT]);
  if (!rows.length) throw new Error(`${CONSTRAINT} not found`);
  const values = [...rows[0].def.matchAll(/'([^']+)'/g)].map((m) => m[1]);
  if (!values.length || values.some((v) => !VALUE_RE.test(v))) throw new Error(`unexpected ${CONSTRAINT}: ${rows[0].def}`);
  return values;
}

async function set(q: QueryRunner, values: string[]): Promise<void> {
  // Every value matched VALUE_RE (capitals and underscores), so inlining is safe.
  if (values.some((v) => !VALUE_RE.test(v))) throw new Error('invalid type value');
  await q.query(`ALTER TABLE ${TABLE} DROP CONSTRAINT ${CONSTRAINT}`);
  await q.query(`ALTER TABLE ${TABLE} ADD CONSTRAINT ${CONSTRAINT} CHECK (type IN (${values.map((v) => `'${v}'`).join(',')}))`);
}

const union = (a: string[], b: string[]) => [...a, ...b.filter((v) => !a.includes(v))];

export class AgentAssessPatchesCommand1736091300000 implements MigrationInterface {
  name = 'AgentAssessPatchesCommand1736091300000';

  public async up(q: QueryRunner): Promise<void> {
    await set(q, union(ALL_AGENT_COMMAND_TYPES_ITOPS, await current(q)));
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new type; that is intended.
    await set(q, (await current(q)).filter((v) => !ITOPS_COMMAND_TYPES.includes(v)));
  }
}
