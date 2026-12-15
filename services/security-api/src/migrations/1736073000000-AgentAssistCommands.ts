import { MigrationInterface, QueryRunner } from 'typeorm';
import {
  ALL_AGENT_COMMAND_TYPES_D2, ALL_RESPONSE_ACTION_TYPES_D2, ASSIST_COMMAND_TYPES,
} from '../modules/agent-control/wire/check-values';

/**
 * Decision 14 (batch D2, remote assistance, view only; docs/agent/REMOTE-ASSISTANCE.md):
 *
 * - agent_command: START_ASSIST_SESSION and END_ASSIST_SESSION join the
 *   closed agent command catalogue (assist module);
 * - response_action: the same two, so the closed set keeps naming every
 *   agent command a person can cause (the assist service keeps its own
 *   approval record and does not dispatch through the response pipeline).
 *
 * ADDITIVE ONLY: both type CHECKs are WIDENED; every row valid before stays
 * valid. Runs after host firewall's 1736064000000. The new constraints list
 * every type explicitly AND keep any other value the constraint holds when
 * this runs, so a type added by a parallel batch is never dropped. Still no
 * RUN_COMMAND and no script mode: an INSERT of either fails.
 */
const VALUE_RE = /^[A-Z][A-Z_]{0,63}$/;

interface Check { table: string; constraint: string; column: string }
const COMMAND_CK: Check = { table: 'agent_command', constraint: 'agent_command_type_ck', column: 'type' };
const ACTION_CK: Check = { table: 'response_action', constraint: 'response_action_type_ck', column: 'action_type' };

async function current(q: QueryRunner, c: Check): Promise<string[]> {
  const rows: Array<{ def: string }> = await q.query(
    `SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = $1::regclass AND conname = $2`, [c.table, c.constraint]);
  if (!rows.length) throw new Error(`${c.constraint} not found`);
  const values = [...rows[0].def.matchAll(/'([^']+)'/g)].map((m) => m[1]);
  if (!values.length || values.some((v) => !VALUE_RE.test(v))) throw new Error(`unexpected ${c.constraint}: ${rows[0].def}`);
  return values;
}

async function set(q: QueryRunner, c: Check, values: string[]): Promise<void> {
  // Every value matched VALUE_RE (capitals and underscores), so inlining is safe.
  if (values.some((v) => !VALUE_RE.test(v))) throw new Error('invalid type value');
  await q.query(`ALTER TABLE ${c.table} DROP CONSTRAINT ${c.constraint}`);
  await q.query(`ALTER TABLE ${c.table} ADD CONSTRAINT ${c.constraint} CHECK (${c.column} IN (${values.map((v) => `'${v}'`).join(',')}))`);
}

const union = (a: string[], b: string[]) => [...a, ...b.filter((v) => !a.includes(v))];

export class AgentAssistCommands1736073000000 implements MigrationInterface {
  name = 'AgentAssistCommands1736073000000';

  public async up(q: QueryRunner): Promise<void> {
    await set(q, COMMAND_CK, union(ALL_AGENT_COMMAND_TYPES_D2, await current(q, COMMAND_CK)));
    await set(q, ACTION_CK, union(ALL_RESPONSE_ACTION_TYPES_D2, await current(q, ACTION_CK)));
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    await set(q, ACTION_CK, (await current(q, ACTION_CK)).filter((v) => !ASSIST_COMMAND_TYPES.includes(v)));
    await set(q, COMMAND_CK, (await current(q, COMMAND_CK)).filter((v) => !ASSIST_COMMAND_TYPES.includes(v)));
  }
}
