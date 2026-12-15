import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch F3, configuration enforcement; docs/agent/CONFIG-ENFORCEMENT.md):
 *
 * - agent_command: APPLY_CONFIG_BASELINE and REVERT_CONFIG join the closed
 *   agent command catalogue (config module);
 * - response_action: APPLY_CONFIG_BASELINE, so a decision-gate evaluation
 *   can approve a baseline with a high-impact item (agent_operation mode,
 *   already allowed).
 *
 * ADDITIVE ONLY: both type CHECKs are WIDENED; every row valid before stays
 * valid. Runs after device control's 1736040000000, which rewrote both lists.
 * The new constraints list every type explicitly (the full lists below) AND
 * keep any other value the constraint holds when this runs, so a type added
 * by a parallel batch is never dropped. Still no RUN_COMMAND and no script
 * mode: an INSERT of either fails.
 */
const ALL_COMMANDS = [
  'TERMINATE_PROCESS', 'BLOCK_PROCESS', 'QUARANTINE_FILE', 'BLOCK_HASH', 'ISOLATE_ENDPOINT',
  'UNBLOCK_PROCESS', 'RESTORE_FILE', 'UNBLOCK_HASH', 'RELEASE_ISOLATION',
  'RUN_APPROVED_QUERY', 'COLLECT_ARTEFACT', 'SCAN_PATH', 'INSTALL_PATCHES', 'REFRESH_POLICY',
  'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'APPLY_DNS_FILTER', 'REMOVE_DNS_FILTER',
  'APPLY_DEVICE_CONTROL', 'REMOVE_DEVICE_CONTROL', 'ALLOW_DEVICE_TEMPORARILY', 'REVOKE_DEVICE_EXCEPTION',
  'APPLY_CONFIG_BASELINE', 'REVERT_CONFIG',
];
const ALL_ACTIONS = [
  'BLOCK_PROCESS', 'TERMINATE_PROCESS', 'QUARANTINE_FILE', 'BLOCK_HASH',
  'BLOCK_IP', 'BLOCK_DOMAIN', 'ISOLATE_ENDPOINT', 'ENABLE_FIREWALL',
  'ENABLE_ENCRYPTION', 'RESTORE_CONFIGURATION',
  'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT',
  'ALLOW_DEVICE_TEMPORARILY',
  'APPLY_CONFIG_BASELINE',
];
const ADDED_COMMANDS = ['APPLY_CONFIG_BASELINE', 'REVERT_CONFIG'];
const ADDED_ACTIONS = ['APPLY_CONFIG_BASELINE'];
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

export class AgentConfigCommands1736062000000 implements MigrationInterface {
  name = 'AgentConfigCommands1736062000000';

  public async up(q: QueryRunner): Promise<void> {
    await set(q, COMMAND_CK, union(ALL_COMMANDS, await current(q, COMMAND_CK)));
    await set(q, ACTION_CK, union(ALL_ACTIONS, await current(q, ACTION_CK)));
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new types; that is intended.
    await set(q, ACTION_CK, (await current(q, ACTION_CK)).filter((v) => !ADDED_ACTIONS.includes(v)));
    await set(q, COMMAND_CK, (await current(q, COMMAND_CK)).filter((v) => !ADDED_COMMANDS.includes(v)));
  }
}
