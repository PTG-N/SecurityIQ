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
import { EXPLICIT_APPROVAL_SQL, GATED_APPROVAL_SQL } from '../wire/approval-sql';
import { NO_FINAL_RESULT_DETAIL, acceptedDeadline, failOverdueAcceptedSql } from '../wire/queue';
import * as U from '../wire/artefact-upload-sql';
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
  const gated = (ref: string, type: string, device: string, t = tenant) => psql(asApp(t, sub(GATED_APPROVAL_SQL, [ref, t, type, device]) + ';'));
  check('approval: the final gate approves INSTALL_PATCHES on this device', gated(finalGate, 'INSTALL_PATCHES', devB) === ops.INSTALL_PATCHES);
  check('approval: not another type', gated(finalGate, 'INSTALL_SOFTWARE', devB) === '');
  check('approval: not another device', gated(finalGate, 'INSTALL_PATCHES', devA) === '');
  check('approval: not from another tenant (RLS)', gated(finalGate, 'INSTALL_PATCHES', devB, '99999999-9999-4999-8999-999999999999') === '');
  const swGates = gateBatch(ops.INSTALL_SOFTWARE, ['reversibility']);
  check('approval: a passed gate in a batch with a failed gate approves nothing', gated(swGates[2], 'INSTALL_SOFTWARE', devB) === '');
  const explicit = (ref: string, actionId: string) => psql(asApp(tenant, sub(EXPLICIT_APPROVAL_SQL, [ref, tenant, actionId]) + ';'));
  check('explicit approval: an evaluation of THIS action', explicit(finalGate, ops.INSTALL_PATCHES) === finalGate);
  check('explicit approval: not of another action', explicit(finalGate, ops.COLLECT_ARTEFACT) === '');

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
  const dl = psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0]]) + ';'));
  check('download: DOWNLOADABLE_ARTEFACT_SQL finds it in its tenant', dl.startsWith(uploadId));
  check('download: not from another tenant (RLS + tenant filter)', psql(asApp('99999999-9999-4999-8999-999999999999',
    sub(U.DOWNLOADABLE_ARTEFACT_SQL, ['99999999-9999-4999-8999-999999999999', won[0]]) + ';')) === '' &&
    psql(asApp('99999999-9999-4999-8999-999999999999', sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0]]) + ';')) === '');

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
  check('sweep: nothing expired before retention', psql(asApp(tenant, sub(U.SWEEP_EXPIRED_SQL, [tenant]) + ';')) === '');
  psql(`UPDATE agent_artefact_upload SET stored_at = now() - interval '31 days', expires_at = now() - interval '1 day' WHERE id = '${uploadId}'`);
  const sweptExpired = psql(asApp(tenant, sub(U.SWEEP_EXPIRED_SQL, [tenant]) + ';'));
  check('sweep: the complete bundle past retention → expired, returning its storage key',
    sweptExpired.startsWith(uploadId) && sweptExpired.endsWith(`fs:${tenant}/${won[0]}`) &&
    psql(`SELECT state, deleted_at IS NOT NULL FROM agent_artefact_upload WHERE id = '${uploadId}'`) === 'expired|t', sweptExpired);
  check('download: an expired artefact is no longer downloadable', psql(asApp(tenant, sub(U.DOWNLOADABLE_ARTEFACT_SQL, [tenant, won[0]]) + ';')) === '');
  check('sweep: other tenants untouched (RLS)', psql(asApp('99999999-9999-4999-8999-999999999999',
    sub(U.SWEEP_INCOMPLETE_SQL, ['99999999-9999-4999-8999-999999999999', 0]) + ';')) === '');

  console.log(failures ? `\n${failures} FAILED` : '\nall Postgres checks passed');
  process.exit(failures ? 1 : 0);
})();
