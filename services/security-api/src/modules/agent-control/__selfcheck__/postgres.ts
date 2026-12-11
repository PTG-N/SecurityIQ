/**
 * Postgres check of the agent-control SQL that decides concurrency and
 * deadlines — the SAME statements the services run (wire/enrolment-tokens.ts,
 * wire/queue.ts) — as `securityiq_app` under forced RLS. Needs Node 22+, psql
 * and a database already migrated by TypeORM (no node_modules):
 *
 *   PGURL=postgres://owner@host/db node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/postgres.ts
 *
 * PGURL must be able to INSERT a tenant and SET ROLE securityiq_app.
 * Checks: decision 9 (12 concurrent enrolments vs max_devices 3, the
 * conditional UPDATE alone, single-use races, revocation, the CHECKs, the
 * append-only use table, RLS) and decision 3 (accepted status and deadline
 * CHECKs, the deadline sweep, software command types), and agent operations
 * as response actions (migration 1735900000000: the widened action_type and
 * mode CHECKs; the approval SQL the dispatcher's agent_operation branch runs;
 * a command linked to its action through accepted → succeeded → completed),
 * and artefact uploads (migration 1735910000000: the SQL in
 * wire/artefact-upload-sql.ts — one upload per command under 8 concurrent
 * claims, conditional complete, the CHECKs, RLS isolation, no DELETE for
 * the app, the 24-hour and retention sweeps).
 */
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import * as T from '../wire/enrolment-tokens';
import { CONSUME_APPROVAL_SQL, EXPLICIT_APPROVAL_SQL, GATED_APPROVAL_SQL } from '../wire/approval-sql';
import { approvalParamsMatch } from '../wire/approval-binding';
import { NO_FINAL_RESULT_DETAIL, acceptedDeadline, failOverdueAcceptedSql } from '../wire/queue';
import * as U from '../wire/artefact-upload-sql';
import * as TS from '../wire/tenant-settings';
import * as SW from '../wire/software-registry-sql';
import * as REL from '../wire/artifact-release-sql';
import { checkRelease, selectUpdateNotices } from '../wire/artifact-version';
import * as KR from '../wire/key-rotation-sql';
import * as RS from '../wire/key-resign-sql';
import { resignDueAt } from '../wire/key-resign';
import { chooseDeviceKey, commandKeySha256, keyRotationFromRow } from '../wire/key-rotation';
import { TARGET_POLICY_SQL, TARGETED_DEVICES_SQL } from '../wire/policy-target';
import { CLOSE_REVOKED_DEVICE_COMMANDS_SQL } from '../wire/queue';
import { NEWER_SAME_COMMAND_SQL, OPEN_OR_DONE_REVERSAL_SQL } from '../wire/reversal';
import { AGENT_CONTROL_MIGRATIONS, MIGRATION_MARKERS_SQL } from '../wire/readiness';
import * as AQ from '../wire/auto-quarantine';
import * as FL from '../wire/fleet-sql';
import * as IS from '../wire/isolation';
const other0 = '99999999-9999-4999-8999-999999999999';
import { ARTEFACT_BUNDLE_FORMAT, INCOMPLETE_UPLOAD_TTL_HOURS, chunkCount } from '../wire/artefact-upload';

const URL = process.env.PGURL ?? '';
if (!URL) {
  console.error('PGURL is required (a migrated database)');
  process.exit(2);
}
const lit = (v: unknown): string => v === null || v === undefined ? 'NULL' : typeof v === 'number' || typeof v === 'boolean' ? String(v) : `'${String(v).replace(/'/g, "''")}'`;
const sub = (sql: string, p: unknown[]) => sql.replace(/\$(\d+)/g, (_: string, i: string) => lit(p[Number(i) - 1]));
const psql = (sql: string): string => execFileSync('psql', [URL, '-v', 'ON_ERROR_STOP=1', '-qAt'], { input: sql + '\n', encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
const asApp = (tenant: string, body: string) => `BEGIN; SET LOCAL ROLE securityiq_app; SELECT set_config('app.tenant_id', '${tenant}', true) \\g /dev/null\n${body}\nCOMMIT;`;
const runScript = (script: string) => new Promise<{ code: number | null; out: string; err: string }>((res) => {
  const p = spawn('psql', [URL, '-qAt', '-v', 'ON_ERROR_STOP=1']); let out = ''; let err = '';
  p.stdout.on('data', (d: Buffer) => (out += d)); p.stderr.on('data', (d: Buffer) => (err += d)); p.on('close', (code: number | null) => res({ code, out, err }));
  p.stdin.end(script);
});
let failures = 0;
const check = (name: string, ok: boolean, extra = '') => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${extra ? ` (${extra})` : ''}`); if (!ok) failures++; };
const mustFail = (name: string, sql: string, re: RegExp) => { try { psql(sql); check(name, false, 'succeeded'); } catch (e: any) { check(name, re.test(e.stderr || e.message), String(e.stderr).split('\n')[0]); } };

(async () => {
  const tenant = psql(`INSERT INTO tenant (slug, name) VALUES ('t-${Date.now()}', 'T') RETURNING id`).split('\n')[0];
  const hash = randomBytes(32).toString('hex');
  // Create as the app role with the service's INSERT (expiry from the DB clock).
  const created = psql(asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'reusable', hash, 'wave 1', 'plant-a', 3, 720, 'op']) + ';'));
  const tokenId = created.split('|')[0];
  check('create: reusable token via CREATE_TOKEN_SQL as securityiq_app', /^[0-9a-f-]{36}$/.test(tokenId));

  // 12 different devices enrol at the same moment against max_devices = 3.
  const devices = Array.from({ length: 12 }, (_, i) => `DEV-${String(i).padStart(16, '0')}`);
  const results = await Promise.all(devices.map((dev) => runScript(asApp(tenant, [
    sub(T.LOCK_USABLE_TOKEN_SQL, [tenant, hash]) + ' \\g /dev/null',
    `SELECT pg_sleep(0.2) \\g /dev/null`,
    `WITH c AS (${sub(T.CONSUME_TOKEN_SQL, [tenant, tokenId, dev, 1])}) SELECT count(*) FROM c \\gset`,
    `\\if :count`,
    sub(T.RECORD_USE_SQL, [tenant, tokenId, dev, 'plant-a', 'h', 'linux', false, 'ab'.repeat(32)]) + ';',
    `\\endif`,
    `SELECT :count;`,
  ].join('\n')))));
  const consumed = results.filter((r) => r.out.trim() === '1').length;
  check('concurrency: 12 simultaneous enrolments, max_devices 3 -> exactly 3 consumed', consumed === 3,
    `consumed=${consumed}; errors=${results.filter((r) => r.code).map((r) => r.err.trim()).join(' / ')}`);
  const row = psql(`SELECT use_count, (SELECT count(*) FROM agent_enrolment_token_use WHERE token_id = '${tokenId}') FROM agent_enrolment_token WHERE id = '${tokenId}'`);
  check('concurrency: use_count = 3 and 3 use rows recorded', row === '3|3', row);

  // Same race WITHOUT the row lock: the conditional UPDATE alone still holds.
  const hash2 = randomBytes(32).toString('hex');
  const token2 = psql(asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'reusable', hash2, null, null, 2, 24, 'op']) + ';')).split('|')[0];
  const r2 = await Promise.all(devices.map((dev: string) => runScript(asApp(tenant,
    `WITH c AS (${sub(T.CONSUME_TOKEN_SQL, [tenant, token2, dev, 1])}) SELECT count(*) FROM c;`))));
  check('concurrency without the lock: conditional UPDATE alone consumes exactly 2 of max 2',
    r2.filter((r) => r.out.trim() === '1').length === 2);

  // Single-use: two racers, one wins, token burned.
  const hash3 = randomBytes(32).toString('hex');
  const token3 = psql(asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'single_use', hash3, null, null, null, 24, 'op']) + ';')).split('|')[0];
  const r3 = await Promise.all(devices.slice(0, 5).map((dev) => runScript(asApp(tenant, [
    sub(T.LOCK_USABLE_TOKEN_SQL, [tenant, hash3]) + ' \\g /dev/null',
    `WITH c AS (${sub(T.CONSUME_TOKEN_SQL, [tenant, token3, dev, 1])}) SELECT count(*) FROM c;`].join('\n')))));
  check('single-use: 5 racers, exactly one consumes it', r3.filter((r) => r.out.trim() === '1').length === 1);
  check('single-use: burned (used_at, used_by_device_id set)', /^t\|DEV-/.test(psql(`SELECT used_at IS NOT NULL, used_by_device_id FROM agent_enrolment_token WHERE id='${token3}'`)));

  // Revoke stops further use; a used single-use token cannot be "revoked".
  check('revoke: reusable token revoked', psql(asApp(tenant, sub(T.REVOKE_TOKEN_SQL, [tenant, token2, 'op']) + ';')).startsWith(token2));
  check('revoke: lock finds no usable row afterwards', psql(asApp(tenant, sub(T.LOCK_USABLE_TOKEN_SQL, [tenant, hash2]) + ';')) === '');
  check('revoke: a spent single-use token is not revocable', psql(asApp(tenant, sub(T.REVOKE_TOKEN_SQL, [tenant, token3, 'op']) + ';')) === '');

  // Database-level guarantees.
  mustFail('CHECK: expiry beyond 90 days refused', asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'reusable', 'ef'.repeat(32), null, null, null, 2161, 'op']) + ';'), /ttl_ck/);
  mustFail('CHECK: use_count above max_devices refused', `UPDATE agent_enrolment_token SET use_count = 4 WHERE id = '${tokenId}'`, /count_ck/);
  mustFail('CHECK: single-use token with max_devices 5 refused', asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'single_use', 'fe'.repeat(32), null, null, 5, 24, 'op']) + ';'), /single_ck/);
  mustFail('CHECK: device group format', asApp(tenant, sub(T.CREATE_TOKEN_SQL, [tenant, 'reusable', 'fd'.repeat(32), null, 'Bad Group', null, 24, 'op']) + ';'), /group_ck/);
  mustFail('GRANT: token uses are append-only for the app', asApp(tenant, `UPDATE agent_enrolment_token_use SET hostname = 'x';`), /permission denied/);
  mustFail('GRANT: token uses cannot be deleted by the app', asApp(tenant, `DELETE FROM agent_enrolment_token_use;`), /permission denied/);
  check('RLS: another tenant sees no token uses', psql(asApp('99999999-9999-4999-8999-999999999999', 'SELECT count(*) FROM agent_enrolment_token_use;')) === '0');

  // ── Decision 3 / 4 on agent_command ──
  const devA = 'DEV-00000000000000AA';
  const insertCmd = (type: string, status: string, extra = '', extraVals = '') => psql(asApp(tenant, `INSERT INTO agent_command
      (id, tenant_id, device_id, type, approval_ref, issued_by, issued_at, expires_at, signature, status${extra})
      VALUES ('${randomUUID()}', '${tenant}', '${devA}', '${type}', 'gate', 'op', now() - interval '25 hours',
              now() - interval '25 hours' + interval '5 minutes', 'c2ln', '${status}'${extraVals}) RETURNING id;`)).split('\n')[0];
  const overdue = insertCmd('INSTALL_SOFTWARE', 'accepted', ', accepted_at, final_deadline_at', ", now() - interval '24 hours', now() - interval '1 hour'");
  check('types: INSTALL_SOFTWARE accepted, with accepted_at and final_deadline_at', /^[0-9a-f-]{36}$/.test(overdue));
  insertCmd('UNINSTALL_SOFTWARE', 'queued');
  mustFail('CHECK: still no RUN_COMMAND', asApp(tenant, `INSERT INTO agent_command (tenant_id, device_id, type, issued_by, issued_at, expires_at, signature)
      VALUES ('${tenant}', '${devA}', 'RUN_COMMAND', 'op', now(), now() + interval '1 minute', 'x');`), /type_ck/);
  mustFail('CHECK: accepted needs its deadline', asApp(tenant, `INSERT INTO agent_command (tenant_id, device_id, type, issued_by, issued_at, expires_at, signature, status)
      VALUES ('${tenant}', '${devA}', 'INSTALL_PATCHES', 'op', now(), now() + interval '1 minute', 'x', 'accepted');`), /accepted_ck/);
  mustFail('CHECK: deadline at most 24 h after issue', asApp(tenant, `INSERT INTO agent_command (tenant_id, device_id, type, issued_by, issued_at, expires_at, signature, status, accepted_at, final_deadline_at)
      VALUES ('${tenant}', '${devA}', 'INSTALL_PATCHES', 'op', now(), now() + interval '1 minute', 'x', 'accepted', now(), now() + interval '25 hours');`), /deadline_ck/);
  const running = psql(asApp(tenant, `INSERT INTO agent_command (tenant_id, device_id, type, issued_by, issued_at, expires_at, signature, status, accepted_at, final_deadline_at)
      VALUES ('${tenant}', '${devA}', 'INSTALL_PATCHES', 'op', now(), now() + interval '5 minutes', 'x', 'accepted', now(), now() + interval '24 hours') RETURNING id;`)).split('\n')[0];
  const swept = psql(asApp(tenant, sub(failOverdueAcceptedSql(true), [tenant, NO_FINAL_RESULT_DETAIL, devA]) + ';'));
  check('sweep: fails exactly the overdue accepted command', swept.split('\n').length === 1 && swept.startsWith(overdue), swept);
  const after = psql(`SELECT status, result->>'detail', (result->>'deadline')::boolean, finished_at IS NOT NULL FROM agent_command WHERE id = '${overdue}'`);
  check('sweep: status failed, detail "no final result before deadline", finished', after === 'failed|no final result before deadline|t|t', after);
  check('sweep: a running accepted command within its deadline stays accepted',
    psql(`SELECT status FROM agent_command WHERE id = '${running}'`) === 'accepted');
  check('sweep: other tenants untouched (RLS)', psql(asApp('99999999-9999-4999-8999-999999999999', sub(failOverdueAcceptedSql(false), ['99999999-9999-4999-8999-999999999999', NO_FINAL_RESULT_DETAIL]) + ';')) === '');

  // ── Agent operations as response actions (gated operations) ──
  const devB = 'DEV-00000000000000BB';
  const insertAction = (type: string, mode = 'agent_operation', device = devB) => psql(asApp(tenant, `INSERT INTO response_action
      (tenant_id, action_key, action_type, target_type, target_id, mode, automation_level, reversible, status, requested_by, approved_by, parameters)
      VALUES ('${tenant}', 'RESP-${randomUUID().slice(0, 8)}', '${type}', 'endpoint', '${device}', '${mode}', 'one_click_approve', false,
              'approved', 'analyst', '{ciso}', '{}') RETURNING id;`)).split('\n')[0];
  const ops: Record<string, string> = {};
  for (const t of ['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT']) ops[t] = insertAction(t);
  check('migration: the four agent operations insert as securityiq_app with mode agent_operation',
    Object.values(ops).every((id) => /^[0-9a-f-]{36}$/.test(id)));
  check('migration: existing values still allowed (ISOLATE_ENDPOINT, edr_delegate)', /^[0-9a-f-]{36}$/.test(insertAction('ISOLATE_ENDPOINT', 'edr_delegate')));
  mustFail('CHECK: still no RUN_COMMAND response action', asApp(tenant, `INSERT INTO response_action
      (tenant_id, action_key, action_type, target_type, target_id, mode, requested_by)
      VALUES ('${tenant}', 'RESP-X1', 'RUN_COMMAND', 'endpoint', '${devB}', 'agent_operation', 'a');`), /response_action_type_ck/);
  mustFail('CHECK: still no script mode', asApp(tenant, `INSERT INTO response_action
      (tenant_id, action_key, action_type, target_type, target_id, mode, requested_by)
      VALUES ('${tenant}', 'RESP-X2', 'INSTALL_PATCHES', 'endpoint', '${devB}', 'script', 'a');`), /response_mode_ck/);

  // One gate batch per transaction (same now()), as ResponseService.execute writes it.
  const gateBatch = (actionId: string, failed: string[] = []) => psql(asApp(tenant, ['identity_confidence', 'reversibility', 'owner_review']
    .map((g) => `INSERT INTO decision_gate_evaluation (tenant_id, response_action_id, gate, passed, detail)
      VALUES ('${tenant}', '${actionId}', '${g}', ${!failed.includes(g)}, 'selfcheck') RETURNING id;`).join('\n'))).split('\n');
  const patchGates = gateBatch(ops.INSTALL_PATCHES);
  const finalGate = patchGates[patchGates.length - 1];
  const gatedRow = (ref: string, type: string, device: string, t = tenant, maxAge = 60) => psql(asApp(t, sub(GATED_APPROVAL_SQL, [ref, t, type, device, maxAge]) + ';'));
  const gated = (ref: string, type: string, device: string, t = tenant, maxAge = 60) => gatedRow(ref, type, device, t, maxAge).split('|')[0];
  check('approval: the final gate approves INSTALL_PATCHES on this device', gated(finalGate, 'INSTALL_PATCHES', devB) === ops.INSTALL_PATCHES);
  check('approval: not another type', gated(finalGate, 'INSTALL_SOFTWARE', devB) === '');
  check('approval: not another device', gated(finalGate, 'INSTALL_PATCHES', devA) === '');
  check('approval: not from another tenant (RLS)', gated(finalGate, 'INSTALL_PATCHES', devB, '99999999-9999-4999-8999-999999999999') === '');
  const swGates = gateBatch(ops.INSTALL_SOFTWARE, ['reversibility']);
  check('approval: a passed gate in a batch with a failed gate approves nothing', gated(swGates[2], 'INSTALL_SOFTWARE', devB) === '');
  const explicit = (ref: string, actionId: string) => psql(asApp(tenant, sub(EXPLICIT_APPROVAL_SQL, [ref, tenant, actionId]) + ';'));
  check('explicit approval: an evaluation of THIS action', explicit(finalGate, ops.INSTALL_PATCHES) === finalGate);
  check('explicit approval: not of another action', explicit(finalGate, ops.COLLECT_ARTEFACT) === '');

  // ── SR-02: bound to parameters, recent, single use (migration 1735930000000) ──
  psql(asApp(tenant, `UPDATE response_action SET parameters = '{"softwareId":"vlc"}' WHERE id = '${ops.UNINSTALL_SOFTWARE}';`));
  const unGates = gateBatch(ops.UNINSTALL_SOFTWARE);
  const unFinal = unGates[unGates.length - 1];
  const approvedParams = JSON.parse(gatedRow(unFinal, 'UNINSTALL_SOFTWARE', devB).split('|')[1] || 'null');
  check('SR-02: the approval returns the approved parameters; only exactly those match',
    approvalParamsMatch('UNINSTALL_SOFTWARE', approvedParams, { softwareId: 'vlc' }) &&
    !approvalParamsMatch('UNINSTALL_SOFTWARE', approvedParams, { softwareId: 'corporate-edr' }), JSON.stringify(approvedParams));
  psql(`UPDATE decision_gate_evaluation SET evaluated_at = now() - interval '2 minutes' WHERE response_action_id = '${ops.UNINSTALL_SOFTWARE}'`);
  check('SR-02: an approval older than the window approves nothing (1-minute window), within 60 minutes it does',
    gated(unFinal, 'UNINSTALL_SOFTWARE', devB, tenant, 1) === '' && gated(unFinal, 'UNINSTALL_SOFTWARE', devB, tenant, 60) === ops.UNINSTALL_SOFTWARE);
  // Six issues of the same approval at the same moment: exactly one spends it.
  const racers = await Promise.all(Array.from({ length: 6 }, () => {
    const c = randomUUID();
    return runScript(asApp(tenant, `${sub(CONSUME_APPROVAL_SQL, [tenant, ops.UNINSTALL_SOFTWARE, unFinal, c, devB, 'UNINSTALL_SOFTWARE'])};
      SELECT pg_sleep(0.1) \\g /dev/null
      INSERT INTO agent_command (id, tenant_id, device_id, type, params, approval_ref, response_action_id, issued_by, issued_at, expires_at, signature, status)
        VALUES ('${c}', '${tenant}', '${devB}', 'UNINSTALL_SOFTWARE', '{"softwareId":"vlc"}', '${unFinal}', '${ops.UNINSTALL_SOFTWARE}',
                'operator', now(), now() + interval '15 minutes', 'c2ln', 'queued');`));
  }));
  const spentBy = racers.filter((r) => r.code === 0 && /^[0-9a-f-]{36}$/.test(r.out.trim().split('\n')[0] ?? '')).length;
  check('SR-02: 6 concurrent CONSUME_APPROVAL_SQL for one action: exactly one spends it',
    spentBy === 1 && psql(`SELECT count(*) FROM agent_approval_use WHERE response_action_id = '${ops.UNINSTALL_SOFTWARE}'`) === '1',
    racers.map((r) => `${r.code}:${r.out.trim().slice(0, 8)}`).join(','));
  mustFail('SR-02: a spent approval without its command row cannot commit (deferred FK)',
    asApp(tenant, sub(CONSUME_APPROVAL_SQL, [tenant, ops.COLLECT_ARTEFACT, finalGate, randomUUID(), devB, 'COLLECT_ARTEFACT']) + ';'), /agent_approval_use_command_id_fkey|foreign key/);
  mustFail('SR-02: securityiq_app cannot un-spend an approval (no DELETE)',
    asApp(tenant, `DELETE FROM agent_approval_use WHERE response_action_id = '${ops.UNINSTALL_SOFTWARE}';`), /permission denied/);
  mustFail('SR-02: securityiq_app cannot rewrite a spent approval (no UPDATE)',
    asApp(tenant, `UPDATE agent_approval_use SET response_action_id = gen_random_uuid() WHERE response_action_id = '${ops.UNINSTALL_SOFTWARE}';`), /permission denied/);
  check('SR-02: spent approvals are invisible to another tenant (RLS)',
    psql(asApp('99999999-9999-4999-8999-999999999999', 'SELECT count(*) FROM agent_approval_use;')) === '0');

  // The command, linked to the action, through accepted (24 h) to succeeded; the action completes.
  const cmdId = randomUUID();
  psql(asApp(tenant, `UPDATE response_action SET status = 'executing', executed_at = now() WHERE id = '${ops.INSTALL_PATCHES}';
    INSERT INTO agent_command (id, tenant_id, device_id, type, params, approval_ref, response_action_id, issued_by, issued_at, expires_at, signature, status)
      VALUES ('${cmdId}', '${tenant}', '${devB}', 'INSTALL_PATCHES', '{"patchIds":"kb1,kb2"}', '${finalGate}', '${ops.INSTALL_PATCHES}',
              'dispatcher', date_trunc('second', now()), date_trunc('second', now()) + interval '15 minutes', 'c2ln', 'queued');`));
  const issuedAt = new Date(psql(`SELECT to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM agent_command WHERE id = '${cmdId}'`));
  const deadline = acceptedDeadline('INSTALL_PATCHES', issuedAt, new Date(issuedAt.getTime() + 900_000));
  psql(asApp(tenant, `UPDATE agent_command SET status = 'accepted', accepted_at = now(), final_deadline_at = '${deadline.toISOString()}'
      WHERE id = '${cmdId}' AND status = 'queued';`));
  check('command: accepted with the 24 h deadline of decision 3',
    psql(`SELECT status, extract(epoch FROM final_deadline_at - issued_at)::int FROM agent_command WHERE id = '${cmdId}'`) === 'accepted|86400');
  psql(asApp(tenant, `UPDATE agent_command SET status = 'succeeded', finished_at = now() WHERE id = '${cmdId}' AND status = 'accepted';
    UPDATE response_action SET status = 'completed', completed_at = now() WHERE id = '${ops.INSTALL_PATCHES}' AND status = 'executing';`));
  const done = psql(asApp(tenant, `SELECT c.status, a.status, c.approval_ref = '${finalGate}' FROM agent_command c
      JOIN response_action a ON a.id = c.response_action_id WHERE c.id = '${cmdId}';`));
  check('command: succeeded, linked action completed, approval_ref is the final gate', done === 'succeeded|completed|t', done);

  // ── Artefact uploads (agent_artefact_upload) ──
  const devC = 'DEV-00000000000000CC';
  const upCmd = randomUUID();
  psql(asApp(tenant, `INSERT INTO agent_command (id, tenant_id, device_id, type, params, approval_ref, issued_by, issued_at, expires_at, signature, status, accepted_at, final_deadline_at)
      VALUES ('${upCmd}', '${tenant}', '${devC}', 'COLLECT_ARTEFACT', '{}', 'gate', 'dispatcher', now(), now() + interval '15 minutes', 'c2ln', 'accepted', now(), now() + interval '2 hours');`));
  const cmdRow = psql(asApp(tenant, sub(U.UPLOAD_COMMAND_SQL, [tenant, upCmd]) + ';'));
  check('upload: UPLOAD_COMMAND_SQL finds the COLLECT_ARTEFACT command as securityiq_app', cmdRow.startsWith(`${upCmd}|${devC}|COLLECT_ARTEFACT|accepted`), cmdRow);
  check('upload: another tenant cannot see the command (RLS)',
    psql(asApp('99999999-9999-4999-8999-999999999999', sub(U.UPLOAD_COMMAND_SQL, ['99999999-9999-4999-8999-999999999999', upCmd]) + ';')) === '');
  const size = 3 * 4 * 1024 * 1024 - 7;
  const bundleSha = 'ab'.repeat(32);
  // Eight chunk requests race to create the upload: exactly one row.
  const claims = await Promise.all(Array.from({ length: 8 }, () => runScript(asApp(tenant,
    `SELECT pg_sleep(0.1) \\g /dev/null\n` + sub(U.CLAIM_UPLOAD_SQL, [tenant, devC, upCmd, bundleSha, size, chunkCount(size)]) + ';'))));
  check('upload: 8 concurrent CLAIM_UPLOAD_SQL insert exactly one row (one upload per command)',
    claims.every((r) => r.code === 0) && claims.filter((r) => r.out.trim() !== '').length === 1,
    claims.map((r) => r.code + ':' + (r.out.trim() ? 'row' : '-') + r.err.trim()).join(','));
  const up = psql(asApp(tenant, sub(U.LOCK_UPLOAD_FOR_COMMAND_SQL, [tenant, upCmd]) + ';')).split('|');
  check('upload: row is receiving with size, sha256 and ceil(size/4MiB) chunks',
    up[1] === upCmd && up[4] === bundleSha && up[5] === String(size) && up[6] === '3' && up[8] === 'receiving', up.join('|'));
  const uploadId = up[0];
  mustFail('CHECK: chunks must be ceil(size / 4 MiB)', asApp(tenant, `INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks)
      VALUES ('${tenant}', '${devC}', '${cmdId}', '${bundleSha}', 10, 2);`), /chunks_ck/);
  mustFail('CHECK: sha256 is lower-case hex', asApp(tenant, `INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks)
      VALUES ('${tenant}', '${devC}', '${cmdId}', 'XYZ', 10, 1);`), /sha256_ck/);
  mustFail('CHECK: size at most 2 GiB', asApp(tenant, `INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks)
      VALUES ('${tenant}', '${devC}', '${cmdId}', '${bundleSha}', 3000000000, 716);`), /size_ck/);
  mustFail('CHECK: complete needs artefact id, storage key, format and retention', asApp(tenant,
    `UPDATE agent_artefact_upload SET state = 'complete' WHERE id = '${uploadId}';`), /complete_ck/);
  mustFail('CHECK: the command must exist', asApp(tenant, `INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks)
      VALUES ('${tenant}', '${devC}', '${randomUUID()}', '${bundleSha}', 10, 1);`), /foreign key/);
  mustFail('RLS: another tenant cannot write a row for this tenant', asApp('99999999-9999-4999-8999-999999999999',
    `INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks)
      VALUES ('${tenant}', '${devC}', '${cmdId}', '${bundleSha}', 10, 1);`), /row-level security/);
  mustFail('grant: securityiq_app may not DELETE upload records', asApp(tenant, `DELETE FROM agent_artefact_upload WHERE id = '${uploadId}';`), /permission denied/);
  check('RLS: another tenant sees no upload', psql(asApp('99999999-9999-4999-8999-999999999999',
    sub(U.UPLOAD_FOR_COMMAND_SQL, ['99999999-9999-4999-8999-999999999999', upCmd]) + ';')) === '');

  // Two completes race: the conditional UPDATE lets exactly one through.
  const artA: string = randomUUID();
  const artB = randomUUID();
  const completes = await Promise.all([artA, artB].map((a) => runScript(asApp(tenant,
    sub(U.LOCK_UPLOAD_FOR_COMMAND_SQL, [tenant, upCmd]) + ' \\g /dev/null\nSELECT pg_sleep(0.1) \\g /dev/null\n' +
    sub(U.COMPLETE_UPLOAD_SQL, [tenant, uploadId, a, ARTEFACT_BUNDLE_FORMAT, `fs:${tenant}/${a}`, 30]) + ';'))));
  check('complete: two racing COMPLETE_UPLOAD_SQL, exactly one applies',
    completes.every((r) => r.code === 0) && completes.filter((r) => r.out.trim() !== '').length === 1,
    completes.map((r) => r.code + ':' + r.out.trim() + r.err.trim()).join(','));
  const won = psql(`SELECT artefact_id, state, extract(epoch FROM expires_at - stored_at)::int, storage_key FROM agent_artefact_upload WHERE id = '${uploadId}'`).split('|');
  check('complete: state complete, retention 30 days, storage key of the winning artefact',
    [artA, artB as string].includes(won[0]) && won[1] === 'complete' && won[2] === String(30 * 86400) && won[3] === `fs:${tenant}/${won[0]}`, won.join('|'));
  check('complete: REJECT_UPLOAD_SQL no longer applies to a complete upload',
    psql(asApp(tenant, sub(U.REJECT_UPLOAD_SQL, [tenant, uploadId, 'late']) + ';')) === '');
  const dl = psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0], 30]) + ';'));
  check('download: DOWNLOADABLE_ARTEFACT_SQL finds it in its tenant', dl.startsWith(uploadId));
  check('download: not from another tenant (RLS + tenant filter)', psql(asApp('99999999-9999-4999-8999-999999999999',
    sub(U.DOWNLOADABLE_ARTEFACT_SQL, ['99999999-9999-4999-8999-999999999999', won[0], 30]) + ';')) === '' &&
    psql(asApp('99999999-9999-4999-8999-999999999999', sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0], 30]) + ';')) === '');

  // Sweeps: an incomplete upload older than 24 h, a rejected one, a fresh one, and the complete one past retention.
  const mkUpload = (state: 'receiving' | 'rejected', age: string) => {
    const c = randomUUID();
    psql(asApp(tenant, `INSERT INTO agent_command (id, tenant_id, device_id, type, issued_by, issued_at, expires_at, signature, status)
        VALUES ('${c}', '${tenant}', '${devC}', 'COLLECT_ARTEFACT', 'd', now(), now() + interval '15 minutes', 'x', 'succeeded');
      ${sub(U.CLAIM_UPLOAD_SQL, [tenant, devC, c, bundleSha, 5, 1])} \\g /dev/null`));
    psql(`UPDATE agent_artefact_upload SET created_at = now() - interval '${age}', state = '${state}' WHERE command_id = '${c}'`);
    return c;
  };
  const stale = mkUpload('receiving', '25 hours');
  const rejectedOld = mkUpload('rejected', '25 hours');
  const fresh = mkUpload('receiving', '23 hours');
  const sweptIncomplete = psql(asApp(tenant, sub(U.SWEEP_INCOMPLETE_SQL, [tenant, INCOMPLETE_UPLOAD_TTL_HOURS]) + ';'));
  const sweptCmds = sweptIncomplete.split('\n').map((l) => l.split('|')[1]).sort();
  check('sweep: incomplete after 24 h → abandoned; old rejected marked deleted; a 23 h one kept',
    JSON.stringify(sweptCmds) === JSON.stringify([stale, rejectedOld].sort()) &&
    psql(`SELECT state FROM agent_artefact_upload WHERE command_id = '${stale}'`) === 'abandoned' &&
    psql(`SELECT state, deleted_at IS NOT NULL FROM agent_artefact_upload WHERE command_id = '${rejectedOld}'`) === 'rejected|t' &&
    psql(`SELECT state, deleted_at IS NULL FROM agent_artefact_upload WHERE command_id = '${fresh}'`) === 'receiving|t', sweptIncomplete);
  check('sweep: running it again finds nothing', psql(asApp(tenant, sub(U.SWEEP_INCOMPLETE_SQL, [tenant, INCOMPLETE_UPLOAD_TTL_HOURS]) + ';')) === '');
  check('sweep: nothing expired before retention', psql(asApp(tenant, sub(U.SWEEP_EXPIRED_SQL, [tenant, 30]) + ';')) === '');
  // Tenant retention shortened after the bundle was stored (agent_tenant_settings):
  // stored 5 days ago, recorded expiry still 25 days ahead.
  psql(`UPDATE agent_artefact_upload SET stored_at = now() - interval '5 days', expires_at = now() + interval '25 days' WHERE id = '${uploadId}'`);
  check('tenant retention: downloadable under 30 days, not under a 3-day tenant retention',
    psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0], 30]) + ';')).startsWith(uploadId) &&
    psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0], 3]) + ';')) === '');
  check('tenant retention: the 30-day sweep keeps it', psql(asApp(tenant, sub(U.SWEEP_EXPIRED_SQL, [tenant, 30]) + ';')) === '');
  psql(`UPDATE agent_artefact_upload SET stored_at = now() - interval '31 days', expires_at = now() - interval '1 day' WHERE id = '${uploadId}'`);
  const sweptExpired = psql(asApp(tenant, sub(U.SWEEP_EXPIRED_SQL, [tenant, 30]) + ';'));
  check('sweep: the complete bundle past retention → expired, returning its storage key',
    sweptExpired.startsWith(uploadId) && sweptExpired.endsWith(`fs:${tenant}/${won[0]}`) &&
    psql(`SELECT state, deleted_at IS NOT NULL FROM agent_artefact_upload WHERE id = '${uploadId}'`) === 'expired|t', sweptExpired);
  check('download: an expired artefact is no longer downloadable', psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0], 30]) + ';')) === '');
  check('sweep: other tenants untouched (RLS)', psql(asApp('99999999-9999-4999-8999-999999999999',
    sub(U.SWEEP_INCOMPLETE_SQL, ['99999999-9999-4999-8999-999999999999', 0]) + ';')) === '');

  // SR-08: agent_software_package (migration 1735940000000), SQL in wire/software-registry-sql.ts.
  const swRow = psql(asApp(tenant, sub(SW.RECORD_SOFTWARE_SQL, [tenant, 'vlc-3.0', 'windows', 'any', 'msi', 'ab'.repeat(32), 1024, '{"name":"VLC"}', null, 'admin']) + ';'));
  check('SR-08: a publication is recorded in the uploader\'s tenant', /^[0-9a-f-]{36}$/.test(swRow), swRow);
  check('SR-08: visible to its tenant for any arch, with the published SHA-256',
    psql(asApp(tenant, sub(SW.VISIBLE_SOFTWARE_SQL, [tenant, 'vlc-3.0', 'windows', 'amd64']) + ';')) === 'ab'.repeat(32));
  check('SR-08: invisible to another tenant (RLS), even naming the publisher\'s tenant id',
    psql(asApp(other0, sub(SW.VISIBLE_SOFTWARE_SQL, [other0, 'vlc-3.0', 'windows', 'amd64']) + ';')) === '' &&
    psql(asApp(other0, sub(SW.VISIBLE_SOFTWARE_SQL, [tenant, 'vlc-3.0', 'windows', 'amd64']) + ';')) === '' &&
    psql(asApp(other0, sub(SW.SOFTWARE_FOR_PLATFORM_SQL, [tenant, 'vlc-3.0', 'windows']) + ';')) === '');
  mustFail('SR-08: one publication per tenant, id, platform and arch', asApp(tenant, sub(SW.RECORD_SOFTWARE_SQL,
    [tenant, 'vlc-3.0', 'windows', 'any', 'msi', 'cd'.repeat(32), 1, '{}', null, 'x']) + ';'), /agent_software_package_uk/);
  mustFail('SR-08: a publication cannot be rewritten (no UPDATE for the app)',
    asApp(tenant, `UPDATE agent_software_package SET sha256 = '${'cd'.repeat(32)}' WHERE software_id = 'vlc-3.0';`), /permission denied/);

  // agent_tenant_settings (migration 1735920000000): SQL in wire/tenant-settings.ts.
  const other = '99999999-9999-4999-8999-999999999999';
  const upsertTs = (t: string, vals: unknown[]) => psql(asApp(t, sub(TS.UPSERT_TENANT_SETTINGS_SQL, [t, ...vals]) + ';'));
  const set1 = upsertTs(tenant, [10 * 1024 * 1024, null, 7, 'admin']);
  check('tenant settings: UPSERT as securityiq_app under forced RLS', set1.startsWith(`${tenant}|10485760||7|admin`), set1);
  const set2 = psql(asApp(tenant, `${sub(TS.LOCK_TENANT_SETTINGS_SQL, [tenant])} \\g /dev/null\n${sub(TS.UPSERT_TENANT_SETTINGS_SQL, [tenant, null, 1048576, 3, 'admin2'])};`));
  check('tenant settings: a second UPSERT (after the row lock) replaces the values', set2.startsWith(`${tenant}||1048576|3|admin2`), set2);
  const tsRow = TS.toTenantSettings(Object.fromEntries(['tenant_id', 'max_artefact_upload_bytes', 'max_software_package_bytes', 'upload_retention_days', 'updated_by']
    .map((k, i) => [k, psql(asApp(tenant, sub(TS.TENANT_SETTINGS_SQL, [tenant]) + ';')).split('|')[i] || null])));
  check('tenant settings: effective limits only lower the server caps', JSON.stringify(TS.effectiveLimits(
    { artefactUploadMaxBytes: 200 * 1024 * 1024, softwarePackageMaxBytes: 1024, artefactRetentionDays: 30 }, tsRow)) ===
    JSON.stringify({ artefactUploadMaxBytes: 200 * 1024 * 1024, softwarePackageMaxBytes: 1024, artefactRetentionDays: 3 }));
  check('tenant settings: invisible to another tenant (RLS)', psql(asApp(other, sub(TS.TENANT_SETTINGS_SQL, [tenant]) + ';')) === '');
  mustFail('tenant settings: cannot write another tenant\'s row (RLS WITH CHECK)', asApp(other, sub(TS.UPSERT_TENANT_SETTINGS_SQL, [tenant, 1, 1, 1, 'x']) + ';'),
    /row-level security|violates/);
  mustFail('tenant settings: CHECK refuses 0 bytes', asApp(tenant, sub(TS.UPSERT_TENANT_SETTINGS_SQL, [tenant, 0, null, null, 'x']) + ';'), /agent_tenant_settings_upload_ck/);
  mustFail('tenant settings: CHECK refuses retention over 3650 days', asApp(tenant, sub(TS.UPSERT_TENANT_SETTINGS_SQL, [tenant, null, null, 4000, 'x']) + ';'), /agent_tenant_settings_retention_ck/);
  mustFail('tenant settings: no DELETE for securityiq_app', asApp(tenant, `DELETE FROM agent_tenant_settings WHERE tenant_id = '${tenant}';`), /permission denied/);

  // SR-07: agent_artifact_release (migration 1735950000000), SQL in wire/artifact-release-sql.ts.
  const rel = (t: string, kind: string, version: string, platform = 'any', arch = 'any', sha = 'ab'.repeat(32)) =>
    asApp(t, sub(REL.RELEASE_INSERT_SQL, [t, kind, version, platform, arch, sha, 10, 'op']) + ';');
  const HS = 'ARTIFACT_KIND_HASH_SET';
  psql(rel(tenant, HS, '2026.12.10.1'));
  check('SR-07: a release is recorded as securityiq_app; the trigger derives version_key (trailing zeros trimmed)',
    psql(`SELECT version_key::text FROM agent_artifact_release WHERE tenant_id = '${tenant}' AND kind = '${HS}'`) === '{2026,12,10,1}');
  for (const [v, why] of [['2026.12.9', 'lower'], ['2026.12.10.1', 'equal, same platform'], ['2026.12.10.1.0', 'numerically equal, other spelling'],
    ['v2026.12.10.1', 'numerically equal with v']] as const) {
    mustFail(`SR-07: the trigger refuses ${v} after 2026.12.10.1 (${why}), SQLSTATE ${REL.RELEASE_CONFLICT_SQLSTATE}`, rel(tenant, HS, v), /agent_artifact_release/);
  }
  mustFail('SR-07: an overlapping build of the same version (linux-any under any-any) is refused', rel(tenant, HS, '2026.12.10.1', 'linux'), /overlapping/);
  psql(rel(tenant, HS, '2026.12.10.2', 'linux'));
  psql(rel(tenant, HS, '2026.12.10.2', 'windows', 'any', 'cd'.repeat(32)));
  check('SR-07: further non-overlapping platform builds of the highest version are accepted', true);
  mustFail('SR-07: version CHECK refuses a non-numeric version', rel(tenant, HS, 'latest'), /not dotted numeric|agent_artifact_release_version_ck/);
  mustFail('SR-07: kind CHECK refuses software kinds', rel(tenant, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', '1'), /agent_artifact_release_kind_ck/);
  const tenant2 = psql(`INSERT INTO tenant (slug, name) VALUES ('t2-${Date.now()}', 'T2') RETURNING id`).split('\n')[0];
  psql(rel(tenant2, HS, '1'));
  check('SR-07: versions are per tenant: another tenant starts at 1', true);
  mustFail('SR-07: a release cannot be rewritten or removed (no UPDATE/DELETE for the app)',
    asApp(tenant, `UPDATE agent_artifact_release SET version = '9' WHERE kind = '${HS}';`), /permission denied/);
  mustFail('SR-07: no DELETE for the app', asApp(tenant, `DELETE FROM agent_artifact_release WHERE kind = '${HS}';`), /permission denied/);
  check('SR-07: invisible to another tenant (RLS)', psql(asApp(other0, sub(REL.RELEASE_BUILDS_SQL, [tenant, HS]) + ';')) === '');

  // 10 concurrent publishes for one kind, versions 1..10 in random order:
  // every accepted one must be higher than all accepted before it.
  const RB = 'ARTIFACT_KIND_RULE_BUNDLE';
  const order = Array.from({ length: 10 }, (_, i) => String(i + 1)).sort(() => Math.random() - 0.5);
  const raced = await Promise.all(order.map((v) => runScript(asApp(tenant,
    `SELECT pg_sleep(0.1) \\g /dev/null\n${sub(REL.RELEASE_INSERT_SQL, [tenant, RB, v, 'any', 'any', 'ab'.repeat(32), 1, 'op'])} RETURNING version, clock_timestamp();`))));
  const relWon = raced.filter((r) => r.code === 0).map((r) => r.out.trim().split('|')).sort((a, b) => a[1].localeCompare(b[1]));
  const lost = raced.filter((r) => r.code !== 0);
  const monotonic = relWon.every((w, i) => i === 0 || Number(w[0]) > Number(relWon[i - 1][0]));
  check('SR-07: 10 concurrent publishes: accepted versions strictly increase in commit order; the rest SQ409',
    relWon.length >= 1 && monotonic && lost.every((r) => /lower than the highest|overlapping/.test(r.err)),
    `accepted ${relWon.map((w) => w[0]).join(',')}; refused ${lost.length}: ${lost.slice(0, 2).map((r) => r.err.trim()).join(' / ')}`);
  const top = psql(asApp(tenant, `SELECT max(version_key)::text FROM agent_artifact_release WHERE kind = '${RB}';`));
  check('SR-07: the highest accepted is the last accepted', top === `{${relWon[relWon.length - 1][0]}}`, top);

  // The rule the application checks first agrees with what the trigger stored.
  const builds = psql(asApp(tenant, sub(REL.RELEASE_BUILDS_SQL, [tenant, HS]) + ';')).split('\n')
    .map((l) => { const [kind, version, platform, arch, sha256, size] = l.split('|'); return { kind, version, platform, arch, sha256, size: Number(size) }; });
  check('SR-07: checkRelease agrees: lower refused, next accepted',
    !!checkRelease(builds, { version: '2026.12.10.1', platform: 'darwin', arch: 'any' }) && checkRelease(builds, { version: '2026.12.10.3', platform: 'any', arch: 'any' }) === null);
  const dev = psql(asApp(tenant, sub(REL.RELEASE_FOR_DEVICE_SQL, [tenant, 'linux']) + ';')).split('\n')
    .map((l) => { const [kind, version, platform, arch, sha256, size] = l.split('|'); return { kind, version, platform, arch, sha256, size: Number(size) }; });
  const notices = selectUpdateNotices(dev, 'linux', {}, {}, new Date());
  check('SR-07: RELEASE_FOR_DEVICE_SQL + selectUpdateNotices announce the highest per kind for the platform',
    JSON.stringify(notices.map((n) => [n.kind, n.version])) === JSON.stringify([[RB, relWon[relWon.length - 1][0]], [HS, '2026.12.10.2']]),
    JSON.stringify(notices.map((n) => [n.kind, n.version])));

  // SR-22: agent_command_key_rotation / agent_device_command_key (migration 1735960000000), SQL in wire/key-rotation-sql.ts.
  {
    const t = psql(`INSERT INTO tenant (slug, name) VALUES ('kr-${Date.now()}', 'KR') RETURNING id`).split('\n')[0];
    const devs = ['DEV-KR00000000000001', 'DEV-KR00000000000002', 'DEV-KR00000000000003'];
    for (const d of devs) {
      psql(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at) VALUES ('${t}', '${d}', 'ab', 'h', 'linux', '1', now())`);
    }
    psql(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, status) VALUES ('${t}', 'DEV-KRREVOKED000000', 'ab', 'h', 'linux', '1', now(), 'revoked')`);
    const oldKey = randomBytes(32); const newKey = randomBytes(32);
    const oldSha = commandKeySha256(oldKey); const newSha = commandKeySha256(newKey);
    const nb = new Date(Math.floor(Date.now() / 1000) * 1000 + 3600_000);
    const insert = (tt: string, args: Partial<Record<'nb' | 'newSha' | 'oldRef' | 'newKey', string>> = {}) => asApp(tt, `${sub(KR.KEY_ROTATION_INSERT_SQL, [
      tt, 'file', args.oldRef ?? 'file:default', oldSha, `file:${tt}/x`, args.newSha ?? newSha, args.newKey ?? newKey.toString('base64'), args.nb ?? nb.toISOString(), 'op',
    ])};`);
    // Two rotations started at the same moment: exactly one is recorded (lock + partial unique index).
    const race = await Promise.all([0, 1].map(() => runScript(asApp(t,
      `${sub(KR.KEY_ROTATION_LOCK_SQL, [t])} \\g /dev/null\nSELECT pg_sleep(0.2) \\g /dev/null\nSELECT count(*) AS n FROM (${sub(KR.KEY_ROTATION_ACTIVE_SQL, [t])}) a \\gset\n\\if :n\nSELECT 'refused';\n\\else\n${sub(KR.KEY_ROTATION_INSERT_SQL, [t, 'file', 'file:default', oldSha, `file:${t}/x`, newSha, newKey.toString('base64'), nb.toISOString(), 'op'])};\n\\endif`))));
    const rows = psql(`SELECT count(*) FROM agent_command_key_rotation WHERE tenant_id = '${t}'`);
    check('SR-22: two concurrent rotation starts under the lock: exactly one recorded, the other refused',
      rows === '1' && race.filter((r) => r.out.includes('refused')).length === 1, `rows=${rows}; ${race.map((r) => r.out.trim().split('\n')[0] + r.err.trim()).join(' / ')}`);
    mustFail('SR-22: a second ACTIVE rotation is refused by the partial unique index even without the lock', insert(t), /agent_command_key_rotation_one_active_ux/);
    const t2 = psql(`INSERT INTO tenant (slug, name) VALUES ('kr2-${Date.now()}', 'KR2') RETURNING id`).split('\n')[0];
    mustFail('SR-22: CHECK: the stored hash must be the hash of the stored new key', insert(t2, { newSha: 'f'.repeat(64) }), /agent_command_key_rotation_new_key_ck/);
    mustFail('SR-22: CHECK: not_before in whole seconds', insert(t2, { nb: new Date(nb.getTime() + 500).toISOString() }), /whole_seconds_ck/);
    mustFail('SR-22: CHECK: a 3-byte key is not a command key', insert(t2, { newKey: Buffer.from('abc').toString('base64'), newSha: commandKeySha256(Buffer.from('abc')) }), /new_key_ck/);
    mustFail('SR-22: RLS: a rotation cannot be written for another tenant', asApp(other0, sub(KR.KEY_ROTATION_INSERT_SQL, [
      t2, 'file', 'file:default', oldSha, 'file:x', newSha, newKey.toString('base64'), nb.toISOString(), 'op']) + ';'), /row-level security|violates/);
    check('SR-22: RLS: invisible to another tenant', psql(asApp(other0, sub(KR.KEY_ROTATION_CURRENT_SQL, [t]) + ';')) === '');
    mustFail('SR-22: no DELETE of a rotation for the app', asApp(t, `DELETE FROM agent_command_key_rotation WHERE tenant_id = '${t}';`), /permission denied/);
    mustFail('SR-22: the key refs of a rotation cannot be changed (column grant)', asApp(t, `UPDATE agent_command_key_rotation SET new_key_ref = 'x' WHERE tenant_id = '${t}';`), /permission denied/);
    const cur = psql(asApp(t, sub(KR.KEY_ROTATION_CURRENT_SQL, [t]) + ';')).split('|');
    const rot = keyRotationFromRow({ id: cur[0], state: cur[1], provider: cur[2], old_key_ref: cur[3], old_key_sha256: cur[4], new_key_ref: cur[5],
      new_key_sha256: cur[6], new_public_key: cur[7], not_before: cur[8], grace_ends_at: cur[9] })!;
    check('SR-22: KEY_ROTATION_CURRENT_SQL round-trips the new key and grace = not_before + 24 h',
      rot.newPublicKey.equals(newKey) && rot.notBefore.getTime() === nb.getTime() && rot.graceEndsAt.getTime() === nb.getTime() + 86400_000);

    // Devices report; one never does.
    const nowIso = new Date().toISOString();
    psql(asApp(t, sub(KR.DEVICE_KEY_REPORT_SQL, [t, devs[0], newSha, nowIso]) + ';'));
    psql(asApp(t, sub(KR.DEVICE_KEY_REPORT_SQL, [t, devs[1], oldSha, nowIso]) + ';'));
    psql(asApp(t, sub(KR.DEVICE_KEY_NOTICE_SQL, [t, devs[1], rot.id, 'c2ln', nowIso]) + ';'));
    const st = (d: string) => psql(asApp(t, sub(KR.DEVICE_KEY_STATE_SQL, [t, d]) + ';'));
    check('SR-22: reported hash and cached notice stored per device', st(devs[1]) === `${oldSha}|f|${rot.id}|c2ln`, st(devs[1]));
    mustFail('SR-22: CHECK: a reported hash must be 64 lowercase hex', asApp(t, sub(KR.DEVICE_KEY_REPORT_SQL, [t, devs[2], 'ABC', nowIso]) + ';'), /agent_device_command_key_sha_ck/);
    const prog = psql(asApp(t, sub(KR.KEY_ROTATION_PROGRESS_SQL, [t, newSha]) + ';'));
    check('SR-22: progress: 3 live devices, 1 on the new key, 0 flagged (revoked device not counted)', prog === '3|1|0', prog);

    // Grace not over: the sweep finds nothing.
    check('SR-22: KEY_ROTATION_DUE_SQL is empty before not_before + 24 h', psql(asApp(t, sub(KR.KEY_ROTATION_DUE_SQL, [t, new Date().toISOString()]) + ';')) === '');
    // After the grace period: flag + complete, as AgentKeyRotationService.sweepTenant does.
    const after = new Date(nb.getTime() + 86400_000 + 1000).toISOString();
    const swept = psql(asApp(t, [
      `${sub(KR.KEY_ROTATION_DUE_SQL, [t, after])} \\g /dev/null`,
      `${sub(KR.KEY_ROTATION_FLAG_DEVICES_SQL, [t, rot.id, after, newSha])};`,
      `${sub(KR.KEY_ROTATION_COMPLETE_SQL, [t, rot.id, after, 2])};`,
    ].join('\n'))).split('\n').sort();
    check('SR-22: after the grace period the devices that never reported the new key (not the revoked one) are flagged; rotation completed',
      JSON.stringify(swept) === JSON.stringify([devs[1], devs[2], rot.id].sort()), JSON.stringify(swept));
    const flaggedState = st(devs[2]).split('|');
    check('SR-22: the flagged device is refused by chooseDeviceKey; the rotated one gets the new key',
      chooseDeviceKey({ ...rot, state: 'completed' }, { reportedSha256: flaggedState[0] || null, needsReenrolment: flaggedState[1] === 't' }, new Date(after)).key === 'refuse'
      && chooseDeviceKey({ ...rot, state: 'completed' }, { reportedSha256: st(devs[0]).split('|')[0], needsReenrolment: false }, new Date(after)).key === 'new');
    check('SR-22: the sweep is idempotent (completed rotations are not due again)', psql(asApp(t, sub(KR.KEY_ROTATION_DUE_SQL, [t, after]) + ';')) === '');
    mustFail('SR-22: a completed rotation is immutable (trigger)', asApp(t, `UPDATE agent_command_key_rotation SET state = 'active', completed_at = NULL WHERE tenant_id = '${t}';`), /immutable/);
    // Re-enrolment clears the flag.
    psql(asApp(t, sub(KR.DEVICE_KEY_ENROLLED_SQL, [t, devs[2], newSha, after]) + ';'));
    check('SR-22: re-enrolment records the pinned key and clears the flag', st(devs[2]) === `${newSha}|f||`, st(devs[2]));
    // A new rotation may start once the previous one completed.
    psql(asApp(t, sub(KR.KEY_ROTATION_INSERT_SQL, [t, 'file', `file:${t}/x`, newSha, `file:${t}/y`, oldSha, oldKey.toString('base64'),
      new Date(nb.getTime() + 2 * 86400_000).toISOString(), 'op']) + ';'));
    check('SR-22: a new rotation starts after the previous one completed; CURRENT picks the active one',
      psql(asApp(t, sub(KR.KEY_ROTATION_CURRENT_SQL, [t]) + ';')).split('|')[1] === 'active');
  }

  // SR-22 re-sign after a key switch: agent_key_resign + agent_heartbeat.artifacts_held
  // (migration 1735970000000), SQL in wire/key-resign-sql.ts.
  {
    const t = psql(`INSERT INTO tenant (slug, name) VALUES ('rs-${Date.now()}', 'RS') RETURNING id`).split('\n')[0];
    const [dA, dB, dC] = ['DEV-RS00000000000001', 'DEV-RS00000000000002', 'DEV-RS00000000000003'];
    const oldKey = randomBytes(32); const newKey = randomBytes(32);
    const oldSha = commandKeySha256(oldKey); const newSha = commandKeySha256(newKey);
    const nb = new Date(Math.floor(Date.now() / 1000) * 1000 - 60_000);
    const grace = new Date(nb.getTime() + 86400_000);
    const rotId = psql(asApp(t, sub(KR.KEY_ROTATION_INSERT_SQL, [t, 'file', 'file:default', oldSha, `file:${t}/x`, newSha, newKey.toString('base64'), nb.toISOString(), 'op']) + ';')).split('|')[0];
    const now = new Date();
    psql(asApp(t, [dA, dC].map((d) => sub(KR.DEVICE_KEY_REPORT_SQL, [t, d, oldSha, now.toISOString()]) + ';').join('\n')));
    psql(asApp(t, sub(KR.DEVICE_KEY_ENROLLED_SQL, [t, dB, newSha, now.toISOString()]) + ';'));
    const queue = (d: string, due: Date, at = now) => psql(asApp(t, sub(RS.RESIGN_QUEUE_SQL, [t, d, rotId, newSha, at.toISOString(), due.toISOString(), grace.toISOString()]) + ';'));
    const dueA = resignDueAt(rotId, dA, now, grace, 6 * 3600);
    check('re-sign: queued when a device that reported the OLD key first reports the new one', queue(dA, dueA).startsWith(dA));
    check('re-sign: queue is idempotent per device and rotation', queue(dA, dueA) === '');
    check('re-sign: nothing queued for a device enrolled on the new key', queue(dB, now) === '');
    const race = await Promise.all(Array.from({ length: 8 }, () => runScript(asApp(t, sub(RS.RESIGN_QUEUE_SQL, [t, dC, rotId, newSha, now.toISOString(), now.toISOString(), grace.toISOString()]) + ';'))));
    check('re-sign: 8 concurrent queues for one device create exactly one job',
      psql(`SELECT count(*) FROM agent_key_resign WHERE tenant_id = '${t}' AND device_id = '${dC}'`) === '1' && race.filter((r) => r.out.includes(dC)).length === 1,
      race.map((r) => r.out.trim() + r.err.trim()).join(' / '));
    mustFail('re-sign: CHECK: due_at inside [switched_at, grace end]', asApp(t, sub(RS.RESIGN_QUEUE_SQL, [t, 'DEV-RS00000000000009', rotId, newSha, now.toISOString(), new Date(grace.getTime() + 1000).toISOString(), grace.toISOString()]) + ';'), /agent_key_resign_due_ck/);
    const due = (d: string, at: Date) => psql(asApp(t, sub(RS.RESIGN_DUE_SQL, [t, d, at.toISOString()]) + ';'));
    check('re-sign: not due before its spread time', dueA.getTime() <= now.getTime() || due(dA, new Date(dueA.getTime() - 1000)) === '');
    const row = due(dA, dueA).split('|');
    check('re-sign: due at its time, with the rotation\'s new key and state', row[0] === dA && row[1] === rotId && row[11] === newSha && row[12] === 'active', row.join('|'));
    const plan = JSON.stringify({ policy: { version: '12', state: 'pending', sends: 1, sentAt: now.toISOString() }, artifacts: {}, plannedAt: now.toISOString() });
    psql(asApp(t, sub(RS.RESIGN_SAVE_SQL, [t, dA, rotId, plan, now.toISOString(), true]) + ';'));
    check('re-sign: a delivery stores the plan and counts', psql(`SELECT deliveries, plan->'policy'->>'version' FROM agent_key_resign WHERE device_id = '${dA}'`) === '1|12');
    check('re-sign: OPEN finds the planned job', psql(asApp(t, sub(RS.RESIGN_OPEN_SQL, [t, dA]) + ';')).startsWith(dA));
    const prog = psql(asApp(t, sub(RS.RESIGN_PROGRESS_SQL, [t, rotId]) + ';'));
    check('re-sign: progress counts queued/in progress/done/abandoned', prog === '2|1|0|0', prog);
    check('re-sign: finished once', psql(asApp(t, sub(RS.RESIGN_FINISH_SQL, [t, dA, rotId, 'done', plan, now.toISOString(), 'ok']) + ';')) === dA
      && psql(asApp(t, sub(RS.RESIGN_FINISH_SQL, [t, dA, rotId, 'abandoned', null, now.toISOString(), 'x']) + ';')) === '');
    mustFail('re-sign: a finished job is immutable (trigger)', asApp(t, `UPDATE agent_key_resign SET state = 'queued', completed_at = NULL WHERE device_id = '${dA}';`), /immutable/);
    mustFail('re-sign: due_at cannot be changed by the app (column grant)', asApp(t, `UPDATE agent_key_resign SET due_at = now() WHERE device_id = '${dC}';`), /permission denied/);
    mustFail('re-sign: no DELETE for the app', asApp(t, `DELETE FROM agent_key_resign WHERE tenant_id = '${t}';`), /permission denied/);
    check('re-sign: RLS: invisible to another tenant', psql(asApp(other0, 'SELECT count(*) FROM agent_key_resign;')) === '0');
    mustFail('re-sign: RLS: cannot queue for another tenant', asApp(other0, sub(RS.RESIGN_QUEUE_SQL, [t, 'DEV-RS0000000000000A', rotId, newSha, now.toISOString(), now.toISOString(), grace.toISOString()]) + ';'), /row-level security|violates|foreign key/);
    check('re-sign: EXPIRE abandons nothing inside the grace period', psql(asApp(t, sub(RS.RESIGN_EXPIRE_SQL, [t, now.toISOString()]) + ';')) === '');
    const expired = psql(asApp(t, sub(RS.RESIGN_EXPIRE_SQL, [t, grace.toISOString()]) + ';'));
    check('re-sign: EXPIRE abandons the queued job at the grace end, once', expired === `${dC}|${rotId}` && psql(asApp(t, sub(RS.RESIGN_EXPIRE_SQL, [t, grace.toISOString()]) + ';')) === '', expired);
    check('re-sign: the abandoned job is complete', psql(`SELECT state, completed_at IS NOT NULL FROM agent_key_resign WHERE device_id = '${dC}'`) === 'abandoned|t');
    psql(`INSERT INTO agent_heartbeat (tenant_id, device_id) VALUES ('${t}', '${dA}')`);
    psql(asApp(t, `UPDATE agent_heartbeat SET artifacts_held = '{"ARTIFACT_KIND_HASH_SET":{"version":"2026.12.10.1","at":"x"}}' WHERE device_id = '${dA}';`));
    check('re-sign: agent_heartbeat.artifacts_held is writable by the app', psql(`SELECT artifacts_held->'ARTIFACT_KIND_HASH_SET'->>'version' FROM agent_heartbeat WHERE device_id = '${dA}'`) === '2026.12.10.1');
  }

  // Round 11 (pilot lifecycle): readiness markers, policy per device group
  // (migration 1735980000000), closing a revoked device's commands, reversals.
  {
    const markers = psql(asApp(other0, MIGRATION_MARKERS_SQL + ';')).split('\n');
    check('readiness: the migration markers read as securityiq_app, every agent-control migration applied',
      markers.length === AGENT_CONTROL_MIGRATIONS.length && markers.every((l) => l.endsWith('|t')), markers.filter((l) => !l.endsWith('|t')).join(' '));

    const t = psql(`INSERT INTO tenant (slug, name) VALUES ('pg-${Date.now()}', 'PG') RETURNING id`).split('\n')[0];
    const pol = (v: number, g: string | null) => psql(asApp(t, `INSERT INTO agent_policy (tenant_id, version, sections, signature, created_by, device_group)
      VALUES ('${t}', ${v}, '{"posture":"{}"}', 'c2ln', 'op', ${lit(g)}) RETURNING version;`));
    const target = (g: string | null) => psql(asApp(t, sub(TARGET_POLICY_SQL, [t, g]) + ';')).split('|')[2] ?? '';
    check('group policy: no policy at all -> nothing', target(null) === '');
    pol(1, null); pol(2, 'pilot-linux'); pol(3, null);
    check('group policy: a device without a group gets the newest default (3)', target(null) === '3', target(null));
    check('group policy: a group with a policy gets its own newest (2), not the newer default', target('pilot-linux') === '2', target('pilot-linux'));
    check('group policy: a group without a policy gets the default (3)', target('pilot-win') === '3');
    pol(4, 'pilot-linux');
    check('group policy: a newer group policy replaces the older one (4)', target('pilot-linux') === '4');
    mustFail('group policy: CHECK on the group name', asApp(t, `INSERT INTO agent_policy (tenant_id, version, sections, signature, created_by, device_group)
      VALUES ('${t}', 9, '{}', 's', 'op', 'Bad Group');`), /agent_policy_device_group_ck/);
    mustFail('group policy: a published policy\'s group cannot be changed by the app', asApp(t, `UPDATE agent_policy SET device_group = NULL WHERE tenant_id = '${t}';`), /permission denied/);
    mustFail('group policy: versions stay one sequence per tenant (unique across groups)', asApp(t, `INSERT INTO agent_policy (tenant_id, version, sections, signature, created_by, device_group)
      VALUES ('${t}', 4, '{}', 's', 'op', 'pilot-win');`), /agent_policy_version_uk/);
    check('group policy: RLS: another tenant sees none', psql(asApp(other0, sub(TARGET_POLICY_SQL, [other0, null]) + ';')) === '');

    const agent = (d: string, g: string | null, status = 'active') => psql(asApp(t, `INSERT INTO device_agent
      (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, status, device_group)
      VALUES ('${t}', '${d}', '${randomBytes(32).toString('hex')}', 'h', 'linux', '1', now(), '${status}', ${lit(g)}) RETURNING device_id;`));
    agent('DEV-PG00000000000001', null); agent('DEV-PG00000000000002', 'pilot-linux'); agent('DEV-PG00000000000003', 'pilot-win');
    agent('DEV-PG00000000000004', 'pilot-linux', 'revoked');
    mustFail('device group: CHECK on device_agent.device_group', asApp(t, `UPDATE device_agent SET device_group = 'NO!' WHERE tenant_id = '${t}';`), /device_agent_device_group_ck/);
    const targeted = (g: string | null) => psql(asApp(t, sub(TARGETED_DEVICES_SQL, [t, g]) + ';'));
    check('group policy: the default targets the ungrouped device and the group without a policy (2)', targeted(null) === '2', targeted(null));
    check('group policy: pilot-linux targets its one active device', targeted('pilot-linux') === '1', targeted('pilot-linux'));

    // Closing a revoked device's commands.
    const dR = 'DEV-PG00000000000002';
    const cmd = (device: string, type: string, status: string, extra = '', vals = '', params = '{}', approval = 'gate', issued = 'now()') => psql(asApp(t, `INSERT INTO agent_command
      (tenant_id, device_id, type, params, approval_ref, issued_by, issued_at, expires_at, signature, status${extra})
      VALUES ('${t}', '${device}', '${type}', '${params}', '${approval}', 'op', ${issued}, now() + interval '5 minutes', 'c2ln', '${status}'${vals}) RETURNING id;`)).split('\n')[0];
    const q1 = cmd(dR, 'REFRESH_POLICY', 'queued');
    const q2 = cmd(dR, 'ISOLATE_ENDPOINT', 'delivered', ', delivered_at', ', now()');
    const q3 = cmd(dR, 'INSTALL_PATCHES', 'accepted', ', accepted_at, final_deadline_at', ", now(), now() + interval '24 hours'");
    const q4 = cmd(dR, 'SCAN_PATH', 'succeeded', ', finished_at', ', now()');
    const q5 = cmd('DEV-PG00000000000001', 'REFRESH_POLICY', 'queued');
    const closed = psql(asApp(t, sub(CLOSE_REVOKED_DEVICE_COMMANDS_SQL, [t, dR, 'device revoked before the command finished']) + ';')).split('\n').sort();
    check('revoke: closes exactly the unfinished commands of the device', closed.length === 3 && [q1, q2, q3].every((id) => closed.some((l) => l.startsWith(id))), closed.join(' '));
    const st = (id: string) => psql(`SELECT status, result->>'detail', (result->>'revoked')::boolean, finished_at IS NOT NULL FROM agent_command WHERE id = '${id}'`);
    check('revoke: queued and delivered become expired, with the reason', st(q1) === 'expired|device revoked before the command finished|t|t' && st(q2).startsWith('expired|'), st(q2));
    check('revoke: accepted becomes failed', st(q3).startsWith('failed|device revoked'), st(q3));
    check('revoke: finished commands and other devices are untouched', st(q4).startsWith('succeeded|') && st(q5).startsWith('queued|'));

    // Reversals: one open/done release per original; a newer isolation supersedes.
    const dI = 'DEV-PG00000000000003';
    const iso1 = cmd(dI, 'ISOLATE_ENDPOINT', 'succeeded', ', delivered_at', ", now() - interval '2 minutes'", '{}', 'gate-1', "now() - interval '3 minutes'");
    const newer = (orig: string, type: string, key: string, val: string) => psql(asApp(t, sub(NEWER_SAME_COMMAND_SQL, [t, dI, type, orig, key, val]) + ';'));
    check('reversal: no newer isolation yet', newer(iso1, 'ISOLATE_ENDPOINT', '', '') === '');
    const open = (ref: string) => psql(asApp(t, sub(OPEN_OR_DONE_REVERSAL_SQL, [t, dI, 'RELEASE_ISOLATION', ref]) + ';'));
    check('reversal: no release of it yet', open('gate-1') === '');
    const rel = cmd(dI, 'RELEASE_ISOLATION', 'queued', '', '', '{}', 'gate-1');
    check('reversal: the queued release is found by the original approval ref', open('gate-1').startsWith(rel));
    psql(`UPDATE agent_command SET status = 'rejected', finished_at = now() WHERE id = '${rel}'`);
    check('reversal: a rejected release does not block another', open('gate-1') === '');
    cmd(dI, 'ISOLATE_ENDPOINT', 'succeeded', ', delivered_at', ', now()', '{}', 'gate-2');
    check('reversal: a newer delivered isolation supersedes the older', newer(iso1, 'ISOLATE_ENDPOINT', '', '') !== '');
    const h1 = cmd(dI, 'BLOCK_HASH', 'succeeded', ', delivered_at', ', now()', `{"sha256":"${'ab'.repeat(32)}"}`, 'gate-3', "now() - interval '1 minute'");
    cmd(dI, 'BLOCK_HASH', 'succeeded', ', delivered_at', ', now()', `{"sha256":"${'cd'.repeat(32)}"}`, 'gate-4');
    check('reversal: a newer block of ANOTHER hash does not supersede', newer(h1, 'BLOCK_HASH', 'sha256', 'ab'.repeat(32)) === '');
    cmd(dI, 'BLOCK_HASH', 'delivered', ', delivered_at', ', now()', `{"sha256":"${'ab'.repeat(32)}","expiresAt":"9999999999"}`, 'gate-5');
    check('reversal: a newer block of the SAME hash supersedes', newer(h1, 'BLOCK_HASH', 'sha256', 'ab'.repeat(32)) !== '');
    check('reversal: RLS: another tenant finds nothing', psql(asApp(other0, sub(OPEN_OR_DONE_REVERSAL_SQL, [t, dI, 'ISOLATE_ENDPOINT', 'gate-2']) + ';')) === '');
  }

  // ── Round 12: automatic quarantine (decision 10) and the fleet read SQL (decision 12) ──
  {
    const t = psql(`INSERT INTO tenant (slug, name) VALUES ('aq-${Date.now()}', 'AQ') RETURNING id`).split('\n')[0];
    const t2 = psql(`INSERT INTO tenant (slug, name) VALUES ('aq2-${Date.now()}', 'AQ2') RETURNING id`).split('\n')[0];
    const dA = 'DEV-AQ00000000000001'; const dB = 'DEV-AQ00000000000002'; const dC = 'DEV-AQ00000000000003'; const dD = 'DEV-AQ00000000000004';
    const sha = 'ab'.repeat(32); const qid = 'q0123456789abcdef01234567';
    const ev = (over: Record<string, any> = {}, raw: Record<string, any> = {}) => ({
      event_key: `k-${randomBytes(6).toString('hex')}`, event_type: 'response_action', severity: 'critical', occurred_at: new Date().toISOString(),
      device_id: dA, hostname: 'pc-a', module: 'respond', file: { file_path: '/home/a/evil', file_hash: sha, file_size: 10 },
      rule: { rule_id: 'SIQ.Hash.Blocklist' }, response_status: 'quarantined', command_id: `auto-${qid}`, automatic: true,
      raw_event: { action: 'QUARANTINE_FILE', automatic: true, quarantine_id: qid, detection: 'SIQ.Hash.Blocklist', detection_severity: 'critical',
        detected_by: 'prevent', detection_event_key: 'det-1', sha256: sha, ...raw }, ...over });
    const insertRow = (tenant: string, e: any) => {
      const row = AQ.toAutoQuarantineRow(e, tenant)!;
      return psql(asApp(tenant, sub(AQ.INSERT_AUTO_QUARANTINE_SQL, AQ.AUTO_QUARANTINE_COLUMNS.map((c) => row[c] ?? null)) + ';'));
    };
    const e1 = ev();
    insertRow(t, e1);
    insertRow(t, e1); // spool re-send
    insertRow(t, ev()); // same quarantine id, new event key
    insertRow(t, ev({ response_status: 'failed', command_id: 'auto-x1' }, { quarantine_id: undefined, error: 'refused: protected path' }));
    const n = (sql: string, tenant = t) => psql(asApp(tenant, sql));
    check('auto-quarantine: idempotent per event key and per quarantine id (1 quarantined + 1 failed)',
      n(`SELECT outcome || ':' || count(*) FROM agent_auto_quarantine GROUP BY outcome ORDER BY outcome;`) === 'failed:1\nquarantined:1');
    mustFail('auto-quarantine: CHECK quarantined needs its id', asApp(t, `INSERT INTO agent_auto_quarantine (tenant_id, device_id, event_key, outcome, occurred_at)
      VALUES ('${t}', '${dA}', 'kx', 'quarantined', now());`), /agent_auto_quarantine_id_ck/);
    mustFail('auto-quarantine: CHECK hash is lowercase hex', asApp(t, `INSERT INTO agent_auto_quarantine (tenant_id, device_id, event_key, outcome, error, file_hash, occurred_at)
      VALUES ('${t}', '${dA}', 'ky', 'failed', 'e', 'ABC', now());`), /agent_auto_quarantine_hash_ck/);
    mustFail('auto-quarantine: app cannot UPDATE', asApp(t, `UPDATE agent_auto_quarantine SET outcome = 'failed';`), /permission denied/);
    mustFail('auto-quarantine: app cannot DELETE', asApp(t, `DELETE FROM agent_auto_quarantine;`), /permission denied/);
    mustFail('auto-quarantine: RLS refuses a row for another tenant', asApp(t2, `INSERT INTO agent_auto_quarantine (tenant_id, device_id, event_key, outcome, error, occurred_at)
      VALUES ('${t}', '${dA}', 'kz', 'failed', 'e', now());`), /row-level security/);
    check('auto-quarantine: RLS hides it from another tenant', n(`SELECT count(*) FROM agent_auto_quarantine;`, t2) === '0');

    const list = (p: unknown[], tenant = t) => n(sub(AQ.LIST_AUTO_QUARANTINE_SQL, p) + ';', tenant).split('\n').filter(Boolean);
    check('auto-quarantine list: device, outcome and search filters', list([t, dA, '', '', 50, 0]).length === 2
      && list([t, dA, 'quarantined', '', 50, 0]).length === 1 && list([t, '', '', 'EVIL', 50, 0]).length === 2 && list([t, dB, '', '', 50, 0]).length === 0);
    check('auto-quarantine list: another tenant sees nothing even naming this tenant', list([t, '', '', '', 50, 0], t2).length === 0);
    const item = () => n(sub(AQ.AUTO_QUARANTINE_ITEM_SQL, [t, dA, qid]) + ';');
    check('auto-quarantine item: found by tenant, device and quarantine id, no restore yet', item().includes(qid) && item().endsWith('||||'), item());
    check('auto-quarantine item: not on another device', n(sub(AQ.AUTO_QUARANTINE_ITEM_SQL, [t, dB, qid]) + ';') === '');
    const restoreOpen = () => n(sub(AQ.OPEN_OR_DONE_RESTORE_SQL, [t, dA, qid]) + ';');
    check('restore: none open', restoreOpen() === '');
    const rid = n(`INSERT INTO agent_command (tenant_id, device_id, type, params, approval_ref, issued_by, issued_at, expires_at, signature, status)
      VALUES ('${t}', '${dA}', 'RESTORE_FILE', '{"quarantineId":"${qid}"}', 'r', 'op', now(), now() + interval '5 minutes', 'c2ln', 'queued') RETURNING id;`).split('\n')[0];
    check('restore: a queued RESTORE_FILE for the id blocks another', restoreOpen().startsWith(rid));
    check('restore: the list shows the restore command and status', item().includes(`${rid}|queued|op|`), item());
    psql(`UPDATE agent_command SET status = 'failed', finished_at = now() WHERE id = '${rid}'`);
    check('restore: a failed one does not block another', restoreOpen() === '');

    // Fleet read SQL.
    const agent = (d: string, status: string, group: string | null, hb: string | null, isolated = false, health = '[]') => {
      psql(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, status, device_group)
        VALUES ('${t}', '${d}', '${randomBytes(32).toString('hex')}', 'host-${d.slice(-1)}', 'linux', '${d === dB ? '0.10.0' : '0.9.0'}', now(), '${status}', ${lit(group)})`);
      if (hb) psql(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, isolated, module_health) VALUES ('${t}', '${d}', ${hb}, ${isolated}, '${health}')`);
    };
    agent(dA, 'active', 'pilot', 'now()', true, '[{"module":"prevent","state":"healthy"},{"module":"respond","state":"HEALTH_STATE_DEGRADED"}]');
    agent(dB, 'active', null, "now() - interval '1 hour'", false, '[{"module":"prevent","state":"healthy"}]');
    agent(dC, 'revoked', 'pilot', 'now()');
    agent(dD, 'silent', null, null);
    psql(`INSERT INTO agent_device_command_key (tenant_id, device_id, reported_sha256, reported_at, needs_reenrolment, flagged_at)
      VALUES ('${t}', '${dA}', '${'cd'.repeat(32)}', now(), false, NULL), ('${t}', '${dB}', '${'ef'.repeat(32)}', now(), true, now())`);
    const cte = [t, 300, 'cd'.repeat(32)];
    const counts = n(sub(FL.FLEET_COUNTS_SQL, cte) + ';');
    check('fleet counts: total|online|stale|isolated|revoked|reenrolment_needed', counts === '4|1|2|1|1|1', counts);
    const health = n(sub(FL.FLEET_MODULE_HEALTH_SQL, cte) + ';').split('\n');
    check('fleet module health: normalised states over non-revoked devices', health.join(',') === 'prevent|healthy|2,respond|degraded|1', health.join(','));
    check('fleet versions: non-revoked by version', n(`SELECT * FROM (${sub(FL.FLEET_VERSIONS_SQL, [t])}) x ORDER BY 1;`) === '0.10.0|1\n0.9.0|2');
    const devs = (p: unknown[]) => n(`SELECT device_id || ':' || online || ':' || coalesce(reports_current_key::text, 'null') || ':' || total FROM (${sub(FL.DEVICE_LIST_SQL, p)}) x;`).split('\n').filter(Boolean);
    check('device list: all, ordered by hostname, with total', devs([...cte, '', '', '', 50, 0]).join(',')
      === `${dA}:true:true:4,${dB}:false:false:4,${dC}:false:null:4,${dD}:false:null:4`, devs([...cte, '', '', '', 50, 0]).join(','));
    check('device list: state filters', devs([...cte, '', 'online', '', 50, 0]).length === 1 && devs([...cte, '', 'stale', '', 50, 0]).length === 2
      && devs([...cte, '', 'revoked', '', 50, 0]).length === 1 && devs([...cte, '', 'isolated', '', 50, 0]).length === 1
      && devs([...cte, '', 'reenrolment_needed', '', 50, 0])[0]?.startsWith(dB));
    check('device list: search (case-insensitive), group, paging', devs([...cte, 'HOST-2', '', '', 50, 0]).length === 1
      && devs([...cte, '', '', 'pilot', 50, 0]).length === 2 && devs([...cte, '', '', '', 1, 1])[0]?.startsWith(`${dB}:false:false:4`));
    check('device list: another tenant sees nothing', n(sub(FL.DEVICE_LIST_SQL, [t, 300, '', '', '', '', 50, 0]) + ';', t2) === '');
    check('device detail: one device', n(`SELECT device_id FROM (${sub(FL.FLEET_DEVICE_SQL, [...cte, dB])}) x;`) === dB);
    // Isolation (wire/isolation.ts): the heartbeat report, else the newest
    // succeeded isolate / release command; the same in the count, the list and one device.
    const isoCmd = (d: string, type: string, status: string, ago: number) => psql(`INSERT INTO agent_command (tenant_id, device_id, type, params, approval_ref, issued_by, issued_at, expires_at, signature, status, finished_at)
      VALUES ('${t}', '${d}', '${type}', '{}', 'r', 'op', now() - interval '${ago + 1} minutes', now() - interval '${ago + 1} minutes' + interval '5 minutes', 'c2ln', '${status}', ${status === 'succeeded' || status === 'failed' ? `now() - interval '${ago} minutes'` : 'NULL'})`);
    const isoCount = () => n(`SELECT isolated FROM (${sub(FL.FLEET_COUNTS_SQL, cte)}) x;`);
    const isoOne = (d: string) => n(sub(IS.DEVICE_ISOLATION_SQL, [t, d]) + ';');
    isoCmd(dB, 'ISOLATE_ENDPOINT', 'succeeded', 10);
    check('isolation: an unreported device with a succeeded ISOLATE_ENDPOINT is isolated, from commands', isoOne(dB).startsWith('t|commands|'), isoOne(dB));
    check('isolation: counted', isoCount() === '2', isoCount());
    isoCmd(dB, 'RELEASE_ISOLATION', 'failed', 5);
    check('isolation: a failed release changes nothing', isoOne(dB).startsWith('t|commands|'), isoOne(dB));
    isoCmd(dB, 'RELEASE_ISOLATION', 'succeeded', 2);
    check('isolation: a newer succeeded release ends it', isoOne(dB) === 'f|commands||', isoOne(dB));
    psql(`UPDATE agent_heartbeat SET isolation_reported = true, isolated = true, isolated_since = '2026-12-11T09:30:00Z', isolation_method = 'nft' WHERE tenant_id = '${t}' AND device_id = '${dB}'`);
    check('isolation: the heartbeat report wins over commands', isoOne(dB).startsWith('t|heartbeat|2026-12-11') && isoOne(dB).endsWith('|nft'), isoOne(dB));
    check('isolation: list filter and one device agree', devs([...cte, '', 'isolated', '', 50, 0]).length === 2
      && n(`SELECT isolated FROM (${sub(FL.FLEET_DEVICE_SQL, [...cte, dB])}) x;`) === 't');
    psql(`UPDATE agent_heartbeat SET isolated = false, isolated_since = NULL, isolation_method = NULL WHERE tenant_id = '${t}' AND device_id = '${dB}'`);
    check('isolation: reported not isolated wins over an older isolate', isoOne(dB) === 'f|heartbeat||' && isoCount() === '1', isoOne(dB));
    let badMethod = false;
    try { psql(`UPDATE agent_heartbeat SET isolation_method = 'iptables' WHERE tenant_id = '${t}' AND device_id = '${dB}'`); } catch { badMethod = true; }
    check('isolation: the method CHECK refuses an unknown method', badMethod);
    check('rotation pending: nothing without an active rotation', n(sub(FL.ROTATION_PENDING_DEVICES_SQL, [t, 50, 0]) + ';') === '');
    const newKey = randomBytes(32);
    psql(`INSERT INTO agent_command_key_rotation (tenant_id, state, provider, old_key_ref, old_key_sha256, new_key_ref, new_key_sha256, new_public_key, not_before, grace_ends_at, created_by)
      VALUES ('${t}', 'active', 'file', 'old', '${'11'.repeat(32)}', 'new', encode(sha256('\\x${newKey.toString('hex')}'::bytea), 'hex'), '\\x${newKey.toString('hex')}'::bytea,
        date_trunc('second', now()), date_trunc('second', now()) + interval '24 hours', 'op')`);
    const newSha = psql(`SELECT new_key_sha256 FROM agent_command_key_rotation WHERE tenant_id = '${t}'`);
    psql(`UPDATE agent_device_command_key SET reported_sha256 = '${newSha}' WHERE tenant_id = '${t}' AND device_id = '${dA}'`);
    const pending = n(sub(FL.ROTATION_PENDING_DEVICES_SQL, [t, 50, 0]) + ';').split('\n').map((l) => l.split('|')[0]);
    check('rotation pending: non-revoked devices not on the new key, flagged first', pending.join(',') === `${dB},${dD}`, pending.join(','));
    const pend2 = n(`SELECT count(*) FILTER (WHERE key_pending) FROM (${sub(FL.FLEET_DEVICES_CTE + ' SELECT * FROM dev', [t, 300, newSha])}) x;`);
    check('fleet CTE: key_pending against the active rotation', pend2 === '3', pend2);

    // Policies, releases, software, response action keys.
    psql(`INSERT INTO agent_policy (tenant_id, version, sections, signature, created_by) VALUES ('${t}', 1, '{"posture":"{\\"interval_minutes\\":60}"}', 's', 'op')`);
    psql(`INSERT INTO agent_policy (tenant_id, version, sections, signature, created_by, device_group) VALUES ('${t}', 2, '{"prevent":"{}"}', 's', 'op', 'pilot')`);
    check('policy by version', n(sub(FL.POLICY_BY_VERSION_SQL, [t, '2']) + ';').startsWith('2|pilot|'));
    check('policy by version: another tenant gets nothing', n(sub(FL.POLICY_BY_VERSION_SQL, [t, '2']) + ';', t2) === '');
    check('policy history: group filter', n(sub(FL.POLICIES_PAGED_SQL, [t, '-', 50, 0]) + ';').split('\n').length === 1);
    const targets = n(sub(FL.POLICY_GROUP_TARGETS_SQL, [t]) + ';');
    check('policy groups: default targets ungrouped devices, pilot its own', targets === '|1|2\npilot|2|1', targets);
    check('releases: SQL runs (empty)', n(sub(FL.RELEASES_SQL, [t, '', 10]) + ';') === '');
    check('software packages: SQL runs (empty)', n(sub(FL.SOFTWARE_PACKAGES_SQL, [t, 10]) + ';') === '');
    check('overview: automatic quarantines in 24 h', n(`SELECT * FROM (${sub(FL.FLEET_AUTO_QUARANTINE_24H_SQL, [t])}) x ORDER BY 1;`) === 'failed|1\nquarantined|1');
    check('overview: detection outcomes SQL runs', n(sub(FL.FLEET_AUTO_QUARANTINE_DETECTIONS_24H_SQL, [t]) + ';') === '');
    const ra = n(`INSERT INTO response_action (tenant_id, action_key, action_type, target_type, target_id, mode, automation_level, reversible, status, requested_by)
      VALUES ('${t}', 'RESP-AQ-1', 'ISOLATE_ENDPOINT', 'endpoint', '${dA}', 'edr_delegate', 'one_click_approve', true, 'completed', 'op') RETURNING id;`).split('\n')[0];
    const keys = n(FL.RESPONSE_ACTION_KEYS_SQL.replace('$1', `'${t}'`).replace('$2::uuid[]', `'{${ra}}'::uuid[]`) + ';');
    check('response action keys: id → action_key', keys === `${ra}|RESP-AQ-1`, keys);
  }

  console.log(failures ? `\n${failures} FAILED` : '\nall Postgres checks passed');
  process.exit(failures ? 1 : 0);
})();
