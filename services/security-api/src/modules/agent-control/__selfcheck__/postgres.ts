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

  console.log(failures ? `\n${failures} FAILED` : '\nall Postgres checks passed');
  process.exit(failures ? 1 : 0);
})();
