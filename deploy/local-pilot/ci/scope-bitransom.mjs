// Lane bitransom (decision 17, gap 5): BitLocker key escrow (SME MGT-02.1)
// and the ransomware guard (SME EPP-04) in the local pilot,
// docs/agent/BITLOCKER-RANSOMWARE.md.
//
// 1. Every route of admin/bitlocker and admin/ransomware answers with its
//    documented shape (fails on 404, 5xx or a wrong shape), and RBAC holds.
// 2. BitLocker with the real Linux agent and its fixture backend
//    (-tags bitlockerfixture, SIQ_BITLOCKER_DIR): policy with the server's
//    escrow key, turning BitLocker on through the gated response action
//    (two people, eight gates) with the escrow first, MGT-02.1 pass, a
//    recovery request approved by a second person and shown once (equal to
//    the fixture's password), rotation, escrow now, CSV export.
// 3. The ransomware guard on the real Linux agent (fanotify close-write
//    sensor): the safe simulator (tools/ransomsim) is stopped with its
//    process tree, the files changed and the stop time are measured, the
//    shadow-copy pattern is stopped, benign bulk tar and copy do not trigger.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const ROUTES = [
  ['bitlocker/fleet', (d) => d.summary && typeof d.summary.devices === 'number' && Array.isArray(d.items) && typeof d.keys?.configured === 'boolean'],
  ['bitlocker/compliance', (d) => d.control?.id === 'MGT-02.1' && Array.isArray(d.items)],
  ['bitlocker/posture-inputs', (d) => Array.isArray(d.items)],
  ['bitlocker/policy', (d) => 'section' in d && 'policy_version' in d],
  ['bitlocker/settings', (d) => typeof d.auto_escrow === 'boolean' && typeof d.rotate_after_view === 'boolean'],
  ['bitlocker/recovery-requests', (d) => Array.isArray(d.items)],
  ['ransomware/overview', (d) => typeof d.detections?.total === 'number' && d.measurements && d.guard],
  ['ransomware/detections', (d) => Array.isArray(d.items)],
  ['ransomware/devices', (d) => Array.isArray(d.items)],
  ['ransomware/policy', (d) => 'section' in d],
];

const WATCH = '/var/tmp/siq-ransom';

export async function scopeBitransom(ctx) {
  const { call, prove, fail, admin, approver, ADMIN } = ctx;
  for (const [path, shape] of ROUTES) {
    const { data } = await call('GET', `${ADMIN}/${path}`, { token: admin, ok: [200] });
    if (!shape(data)) fail(`GET ${path}: unexpected shape ${JSON.stringify(data).slice(0, 300)}`);
  }
  const csv = await call('GET', `${ADMIN}/bitlocker/compliance?format=csv`, { token: admin, ok: [200] });
  if (!csv.buf.toString('utf8').startsWith('device_id,hostname,control,state')) fail('compliance CSV header');
  // RBAC: the approver (CISO) holds response:approve, not bitlocker:recover or config:write.
  await call('POST', `${ADMIN}/bitlocker/recovery-requests`, { token: approver, json: { device_id: 'x', reason: 'not allowed to ask' }, ok: [403] });
  await call('PUT', `${ADMIN}/bitlocker/policy`, { token: approver, json: { policy: { enabled: true } }, ok: [403] });
  await call('PUT', `${ADMIN}/ransomware/policy`, { token: approver, json: { policy: { enabled: true } }, ok: [403] });
  await call('PUT', `${ADMIN}/bitlocker/policy`, { token: admin, json: { policy: { enabled: true, escrow_public_key: 'mine' } }, ok: [400] });
  await call('PUT', `${ADMIN}/ransomware/policy`, { token: admin, json: { policy: { enabled: true, mode: 'kill' } }, ok: [400] });
  prove(`bitlocker and ransomware: ${ROUTES.length} GET routes answer with their shape, CSV export; the approver cannot ask for a key or publish (403); `
    + 'an admin-supplied escrow key and an unknown mode are refused (400)');
  await bitlockerE2E(ctx);
  await ransomwareE2E(ctx);
}

async function bitlockerE2E(h) {
  const { call, until, prove, log, fail, admin, approver, dev, ADMIN, waitCommand, responseAction, OUT } = h;
  const BL = `${ADMIN}/bitlocker`;
  const dir = process.env.SIQ_BITLOCKER_DIR;
  if (!dir) fail('SIQ_BITLOCKER_DIR is not set: the agent must run with the BitLocker fixture');
  const fixture = () => (existsSync(join(dir, 'bitlocker.json')) ? JSON.parse(readFileSync(join(dir, 'bitlocker.json'), 'utf8')) : null);
  const row = async () => (await call('GET', `${BL}/fleet`, { token: admin })).data.items.find((x) => x.device_id === dev) ?? null;

  // 1. Policy: the server inserts its escrow key.
  const { data: pub } = await call('PUT', `${BL}/policy`, { token: admin, json: { device_group: 'local-pilot', policy: { enabled: true } } });
  if (!pub.escrow_key_id || !pub.sections.includes('bitlocker')) fail(`bitlocker policy: ${JSON.stringify(pub)}`);
  const before = await until('bitlocker status from the agent', 240, async () => {
    const r = await row();
    return r && r.volumes.length && /escrow on/.test(r.module_health?.detail ?? '') ? r : null;
  }, 5000);
  if (before.compliance.state !== 'fail' || before.protection !== 'off') fail(`before enable: ${JSON.stringify(before.compliance)} ${before.protection}`);
  prove(`bitlocker: policy ${pub.version} with the server's escrow key ${pub.escrow_key_id}; the agent reports C: unprotected; MGT-02.1 fails (${before.compliance.reason})`);

  // 2. Turn on: gated response action, escrow before encryption.
  const en = await responseAction(admin, approver, dev, 'ENABLE_BITLOCKER', { volume: 'c' });
  const enc = await waitCommand(admin, dev, en.commandId, 300);
  const fx = fixture();
  const c = fx?.volumes?.find((v) => v.letter === 'C:');
  const calls = fx?.calls ?? [];
  if (!c || c.protection !== 1 || calls.indexOf('read-recovery') < 0 || calls.indexOf('encrypt') < calls.indexOf('read-recovery')) {
    fail(`fixture after enable: ${JSON.stringify({ c, calls: calls.slice(-12) })}`);
  }
  const rp = c.protectors.find((p) => p.type === 3);
  const after = await until('MGT-02.1 pass', 180, async () => { const r = await row(); return r?.compliance.state === 'pass' ? r : null; }, 5000);
  if (!after.escrowed.some((e) => e.protector_id === rp.id)) fail(`escrow row missing for ${rp.id}`);
  prove(`bitlocker: ENABLE_BITLOCKER ${en.key} proposed, approved by a second person, 8 gates, executed; the agent added TPM and recovery password `
    + `protectors, escrowed (sealed message, fingerprint confirmed) BEFORE encrypting, and completed: ${enc.result?.detail}; MGT-02.1 pass`);

  // 3. Recovery: reason, second person, shown once, rotation.
  const { data: rq } = await call('POST', `${BL}/recovery-requests`, { token: admin, json: { device_id: dev, reason: 'local pilot CI: user locked out', ticket: 'CI-0001' } });
  await call('POST', `${BL}/recovery-requests/${rq.id}/reveal`, { token: admin, json: {}, ok: [409] });
  await call('POST', `${BL}/recovery-requests/${rq.id}/approve`, { token: admin, json: {}, ok: [403] });
  await call('POST', `${BL}/recovery-requests/${rq.id}/approve`, { token: approver, json: { note: 'caller verified' } });
  await call('POST', `${BL}/recovery-requests/${rq.id}/reveal`, { token: approver, json: {}, ok: [403] });
  const shown = await call('POST', `${BL}/recovery-requests/${rq.id}/reveal`, { token: admin, json: {} });
  if (shown.data.recovery_password !== rp.password) fail('revealed key differs from the device\'s recovery password');
  if (!/no-store/.test(shown.headers.get('cache-control') ?? '')) fail('reveal is cacheable');
  await call('POST', `${BL}/recovery-requests/${rq.id}/reveal`, { token: admin, json: {}, ok: [409] });
  if (!shown.data.rotation?.requested) fail(`no rotation: ${JSON.stringify(shown.data.rotation)}`);
  const rot = await waitCommand(admin, dev, shown.data.rotation.command_id, 240);
  const fx2 = fixture().volumes.find((v) => v.letter === 'C:');
  const rps = fx2.protectors.filter((p) => p.type === 3);
  if (rps.some((p) => p.id === rp.id) || rps.length !== 1) fail(`after rotation: ${JSON.stringify(rps.map((p) => p.id))}`);
  const rotated = await until('the rotated key escrowed and MGT-02.1 still pass', 180, async () => {
    const r = await row();
    return r?.compliance.state === 'pass' && r.escrowed.some((e) => e.protector_id === rps[0].id) && !r.escrowed.some((e) => e.protector_id === rp.id) ? r : null;
  }, 5000);
  prove(`bitlocker: recovery request with reason and ticket; the requester cannot approve (403), the approver cannot view (403); shown once to the requester `
    + `(equal to the device's recovery password, Cache-Control no-store), a second view refused (409); rotated afterwards (${rot.result?.detail}); `
    + `the new key escrowed, ${rotated.escrowed.length} live escrow row(s)`);

  // 4. Escrow now, automatic escrow, CSV.
  const { data: esc } = await call('POST', `${BL}/devices/${dev}/escrow`, { token: admin, json: {} });
  await waitCommand(admin, dev, esc.command_id, 180);
  const { data: auto } = await call('POST', `${BL}/auto-escrow/run`, { token: admin, json: {} });
  const csv = (await call('GET', `${BL}/compliance?format=csv`, { token: admin })).buf.toString('utf8');
  if (!csv.includes(`${dev},`) || !csv.split('\n').some((l) => l.startsWith(dev) && l.includes(',MGT-02.1,pass,'))) fail(`CSV: ${csv.slice(0, 300)}`);
  const { data: reqs } = await call('GET', `${BL}/recovery-requests`, { token: admin });
  writeFileSync(join(OUT, 'bitlocker.json'), JSON.stringify({ device: rotated, request: reqs.items.find((r) => r.id === rq.id), auto }, null, 2));
  prove(`bitlocker: ESCROW_BITLOCKER_KEY ${esc.command_id} succeeded; automatic escrow pass issued ${auto.issued.length} command(s) (nothing pending); `
    + 'the RPT-01 CSV shows MGT-02.1 pass for the device');
}

function sh(cmd, args, env = {}) {
  const r = spawnSync('sudo', ['env', ...Object.entries(env).map(([k, v]) => `${k}=${v}`), cmd, ...args], { encoding: 'utf8', timeout: 180_000 });
  return { status: r.status, signal: r.signal, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

async function ransomwareE2E(h) {
  const { call, until, prove, log, fail, admin, dev, ADMIN, OUT, sleep } = h;
  const RW = `${ADMIN}/ransomware`;
  const sim = '/tmp/siq-ransomsim';
  const b = spawnSync('go', ['build', '-tags', 'ransomsim', '-o', sim, '.'], { cwd: 'tools/ransomsim', encoding: 'utf8' });
  if (b.status !== 0) fail(`build the simulator: ${b.stderr}`);
  sh('mkdir', ['-p', WATCH]);
  const policy = { enabled: true, mode: 'protect', window: '10s', min_files: 10, isolate: 'recommend', linux_watch_roots: [WATCH] };
  const { data: pub } = await call('PUT', `${RW}/policy`, { token: admin, json: { device_group: 'local-pilot', policy } });
  await until('the guard in protect mode on the device', 240, async () => {
    const { data } = await call('GET', `${RW}/devices`, { token: admin });
    const d = data.items.find((x) => x.device_id === dev);
    return d?.guard.mode === 'protect' && d.guard.state === 'healthy' ? d : null;
  }, 5000);
  log(`ransomguard policy ${pub.version} applied (warnings: ${JSON.stringify(pub.warnings)})`);
  const count = async () => (await call('GET', `${RW}/detections?days=1`, { token: admin })).data.items.filter((d) => d.device_id === dev);
  const runSim = async (name, args, rule) => {
    const n0 = (await count()).length;
    const t0 = Date.now();
    const r = sh(sim, ['-dir', WATCH, '-keep', ...args], { SIQ_RANSOMSIM_DISPOSABLE: 'yes' });
    const wall = Date.now() - t0;
    const folder = (/folder (\S+)/.exec(r.out) ?? [])[1];
    const changed = folder ? Number(sh('sh', ['-c', `ls ${folder} | grep -c '\\.siqsim$' || true`]).out.trim() || 0) : -1;
    const det = await until(`${name}: the guard's detection`, 90, async () => {
      const ds = await count();
      return ds.length > n0 ? ds.find((d) => d.rule === rule) ?? null : null;
    }, 3000);
    const stopped = r.status !== 0 && !/done \d+ files/.test(r.out);
    log(`${name}: exit ${r.status ?? r.signal}, files changed ${changed}, guard ${JSON.stringify({ rule: det.rule, action: det.action, stop_ms: det.stop_ms, detect_ms: det.detect_ms, files: det.files_changed_before_stop, killed: det.killed, quarantine: det.quarantine })}`);
    return { name, stopped, exit: r.status ?? r.signal, files_changed_on_disk: changed, wall_ms: wall, rule: det.rule, action: det.action,
      stop_ms: det.stop_ms, detect_ms: det.detect_ms, files_seen_by_guard: det.files_changed_before_stop, quarantine: det.quarantine?.status ?? null };
  };
  const results = [];
  results.push(await runSim('mass encryption at 200 files/s', ['-files', '400', '-rate', '200'], 'ransomguard.mass_encryption'));
  if (!existsSync(sim)) spawnSync('go', ['build', '-tags', 'ransomsim', '-o', sim, '.'], { cwd: 'tools/ransomsim' });
  results.push(await runSim('shadow-copy pattern first', ['-files', '40', '-rate', '20', '-shadow', 'first'], 'ransomguard.shadow_copy_deletion'));
  for (const r of results) {
    if (!r.stopped || r.action !== 'stopped') fail(`${r.name}: not stopped: ${JSON.stringify(r)}`);
  }
  if (results[0].files_changed_on_disk >= 200 || results[0].stop_ms > 10000) fail(`mass encryption over the CI thresholds: ${JSON.stringify(results[0])}`);
  // Benign bulk compression and copy under the watched root: no detection.
  const n0 = (await count()).length;
  const src = join(WATCH, 'benign-src');
  sh('sh', ['-c', `mkdir -p ${src} && for i in $(seq 1 2000); do printf 'benign file %s\\n' $i > ${src}/f$i.txt; done`]);
  sh('tar', ['czf', join(WATCH, 'benign.tar.gz'), '-C', src, '.']);
  sh('cp', ['-r', src, join(WATCH, 'benign-copy')]);
  await sleep(20_000);
  const extra = (await count()).length - n0;
  if (extra) fail(`benign tar and copy of 2,000 files triggered ${extra} detection(s)`);
  const { data: ov } = await call('GET', `${RW}/overview?days=1`, { token: admin });
  await call('PUT', `${RW}/policy`, { token: admin, json: { device_group: 'local-pilot', policy: { enabled: false } } });
  sh('rm', ['-rf', WATCH]);
  writeFileSync(join(OUT, 'ransomware.json'), JSON.stringify({ results, overview: ov.measurements, benign_detections: extra }, null, 2));
  prove(`ransomware guard (Linux agent, fanotify): the safe simulator at 200 files/s was stopped with its tree after ${results[0].files_changed_on_disk} files `
    + `changed on disk, ${results[0].stop_ms} ms after the first change (binary ${results[0].quarantine}); the shadow-copy pattern was stopped after `
    + `${results[1].files_changed_on_disk} files; benign tar and copy of 2,000 files: no detection; guard disabled again`);
}
