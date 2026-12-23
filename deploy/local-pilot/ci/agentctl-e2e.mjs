// Lane agentctl: agent control and guardrails, end to end with the real
// Linux agent of the local pilot (docs/agent/AGENT-CONTROL-GUARDRAILS.md E).
//
// Proves, in this order:
//   1. safe mode turns enforcement off (a blocked USB stick of the device-
//      control fixture is released; TERMINATE_PROCESS is refused) and back on;
//   2. the circuit breaker trips on the fixture (more blocks per minute than
//      the policy allows) and devicecontrol is audit-only until
//      RESET_CIRCUIT_BREAKER;
//   3. a protected device refuses isolation (server), and the agent reports
//      itself protected (the signed agentctl section reached it);
//   4. under systemd units with the watchdog (agent unit Restart=no, so only
//      the watchdog can bring it back): kill -9 -> restarted by the watchdog;
//   5. that kill becomes agent_tamper agent_killed and an alert;
//   6. a staged update rolls back on injected bad health (two kills while the
//      rollout's version is staged): ROLLBACK_AGENT_UPDATE unstages it;
//   7. authorize-uninstall refuses without a token, allows with an approved
//      one, refuses its replay; the planned stop is not restarted.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const NETNS = process.env.SIQ_NETNS || 'siqagent';
const STATE = process.env.SIQ_AGENT_STATE || '/var/tmp/siq-agent-state';
const BIN = process.env.SIQ_AGENT_BIN || join(process.env.RUNNER_TEMP || '/tmp', 'devctl-agent', 'securityiq-agent-linux-amd64');
const KIT = resolve(process.env.SIQ_AGENT_KIT || 'deploy/local-pilot/.state/agent');
const PROXY = process.env.SIQ_PROXY_URL || 'https://10.200.1.1:8443';
const DEVCTL_DIR = process.env.SIQ_DEVCTL_DIR || '/tmp/siq-devctl';
const AGENT_UNIT = 'securityiq-agent.service';
const DOG_UNIT = 'securityiq-agent-watchdog.service';

const stick = (n) => ({ key: `siq-cb-${n}`, vendor_id: '0781', product_id: '5581', serial: `SIQCB${String(n).padStart(4, '0')}`,
  device_class: 'mass_storage', bus: 'usb', name: `Breaker stick ${n} (simulated)`, instance_id: `fixture:siq-cb-${n}` });

function sudo(args, input) {
  const r = spawnSync('sudo', args, { encoding: 'utf8', input, timeout: 120000 });
  return { ok: r.status === 0, status: r.status, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
}
function plugIn(devices) {
  mkdirSync(DEVCTL_DIR, { recursive: true });
  writeFileSync(join(DEVCTL_DIR, 'devices.json.tmp'), JSON.stringify(devices));
  spawnSync('mv', [join(DEVCTL_DIR, 'devices.json.tmp'), join(DEVCTL_DIR, 'devices.json')]);
}
function enforced() {
  const r = sudo(['cat', join(DEVCTL_DIR, 'enforcement.json')]);
  try { return JSON.parse(r.out || '{}'); } catch { return {}; }
}
function mainPid() { return Number(sudo(['systemctl', 'show', '-p', 'MainPID', '--value', AGENT_UNIT]).out || 0); }
function active(unit) { return sudo(['systemctl', 'is-active', unit]).out === 'active'; }

export async function agentctlE2E(ctx) {
  const { call, until, prove, log, fail, sleep, admin, approver, dev, API, ADMIN, OUT, waitCommand, device, commands, G } = ctx;
  const RESP = `${API}/api/v1/response`;
  const DC = `${ADMIN}/device-control`;
  const guardOf = async () => (await call('GET', `${G}/devices/${encodeURIComponent(dev)}/guard`, { token: admin })).data;
  const policyCurrent = (what) => until(`the agent to apply the policy (${what})`, 180, async () => {
    const d = await device(admin, dev);
    return d.policy.applied && d.policy.applied === d.policy.latest ? d : null;
  });
  const reported = (what, pred) => until(`the agent's guard_state: ${what}`, 180, async () => {
    const g = await guardOf();
    return g.reported && pred(g.reported) ? g.reported : null;
  });
  /** Propose, approve (second person) and execute; return the dispatch result without failing. */
  const tryAction = async (actionType, parameters) => {
    const { data: a } = await call('POST', `${RESP}/actions`, { token: admin, json: {
      actionType, targetType: 'endpoint', targetId: dev, automationLevel: 'one_click_approve', parameters } });
    await call('POST', `${RESP}/actions/${a.actionKey}/approve`, { token: approver });
    const { data: ex } = await call('POST', `${RESP}/actions/${a.actionKey}/execute`, { token: admin, ok: [200, 201, 400, 409] });
    return { key: a.actionKey, dispatch: ex?.dispatch ?? ex };
  };
  const evidence = {};

  // ── 1 and 2: safe mode and the circuit breaker on the device-control fixture ──
  await call('PUT', `${G}/settings`, { token: admin, json: { circuit_breaker: { max_enforcements_per_minute: 5 } } });
  await policyCurrent('circuit_breaker.max_enforcements_per_minute 5');
  await call('PUT', `${DC}/policy`, { token: admin, json: { policy: { classes: { mass_storage: 'block' }, notify_text: 'Blocked (agentctl e2e).' } } });
  const { data: pub } = await call('POST', `${DC}/publish`, { token: admin, json: { device_group: 'local-pilot' } });
  const apply = (pub.commands ?? []).find((c) => c.device_id === dev && c.type === 'APPLY_DEVICE_CONTROL');
  if (!apply?.command_id) fail(`no APPLY_DEVICE_CONTROL for ${dev}: ${JSON.stringify(pub).slice(0, 400)}`);
  await waitCommand(admin, dev, apply.command_id, 240);
  const A = stick(0);
  plugIn([A]);
  await until('the fixture stick to be blocked', 90, async () => (enforced().blocked?.[A.key] === 'block' ? true : null));

  const { data: on } = await call('POST', `${G}/devices/${encodeURIComponent(dev)}/safe-mode`, { token: admin, json: { state: 'on', reason: 'agentctl e2e: maintenance' } });
  await waitCommand(admin, dev, on.command_id, 180);
  await until('safe mode to release the blocked stick', 90, async () => (enforced().blocked?.[A.key] ? null : true));
  const smState = await reported('safe mode on', (r) => r.safe_mode === true && r.features_off?.device_control && !r.features_off?.isolation);
  // TERMINATE_PROCESS allows one_click_approve (BLOCK_HASH stops at recommend_only); the pid does not exist.
  const refused = await tryAction('TERMINATE_PROCESS', { pid: 999999, processName: 'siq-e2e-none' });
  if (refused.dispatch?.dispatched || !String(refused.dispatch?.detail ?? '').includes('safe_mode')) {
    fail(`TERMINATE_PROCESS in safe mode: ${JSON.stringify(refused.dispatch).slice(0, 400)}`);
  }
  const { data: off } = await call('POST', `${G}/devices/${encodeURIComponent(dev)}/safe-mode`, { token: admin, json: { state: 'off', reason: 'agentctl e2e: done' } });
  await waitCommand(admin, dev, off.command_id, 180);
  await until('the stick to be blocked again after safe mode', 90, async () => (enforced().blocked?.[A.key] === 'block' ? true : null));
  await reported('safe mode off', (r) => r.safe_mode === false && !r.features_off?.device_control);
  evidence.safe_mode = { sources: smState.safe_mode_sources, features_off: Object.keys(smState.features_off), refused: refused.dispatch?.detail };
  prove(`safe mode: SET_SAFE_MODE on released the stick the device-control fixture had blocked, the agent reported safe_mode with `
    + `${Object.keys(smState.features_off).length} features off (isolation kept), TERMINATE_PROCESS was refused (safe_mode); off: the stick is blocked again`);

  plugIn([A, ...[1, 2, 3, 4, 5, 6, 7].map(stick)]);
  const trip = await until('the devicecontrol circuit breaker to trip', 120, async () => {
    const { data } = await call('GET', `${G}/breakers`, { token: admin });
    return (data.items ?? []).find((b) => b.device_id === dev && b.module === 'devicecontrol' && b.state === 'tripped') ?? null;
  });
  await until('every stick released while audit-only', 90, async () => (Object.keys(enforced().blocked ?? {}).length ? null : true));
  const tripped = await reported('devicecontrol tripped', (r) => r.tripped?.devicecontrol);
  plugIn([]);
  const { data: rs } = await call('POST', `${G}/breakers/reset`, { token: admin, json: { device_id: dev, module: 'devicecontrol' } });
  await waitCommand(admin, dev, rs.command_id, 180);
  plugIn([A]);
  await until('enforcement back after the reset', 90, async () => (enforced().blocked?.[A.key] === 'block' ? true : null));
  evidence.circuit_breaker = { trip: trip.detail, reported: tripped.tripped.devicecontrol };
  prove(`circuit breaker: 8 simulated sticks blocked in one minute (> 5) tripped devicecontrol (${trip.reason}, ${trip.detail?.enforcements_in_minute} `
    + `enforcements); it went audit-only and released every stick; RESET_CIRCUIT_BREAKER ${rs.command_id} restored enforcement`);
  const { data: bg } = await call('POST', `${DC}/endpoints/${dev}/break-glass`, { token: admin, json: { reason: 'agentctl e2e cleanup' } });
  await waitCommand(admin, dev, bg.id, 180);
  plugIn([]);
  await call('PUT', `${G}/settings`, { token: admin, json: { circuit_breaker: { max_enforcements_per_minute: 60 } } });

  // ── 3: protected device ──
  const { data: asset } = await call('POST', `${G}/protected-assets`, { token: admin, json: { kind: 'device', value: dev, reason: 'agentctl e2e: stands in for a domain controller' } });
  await policyCurrent('protected device');
  await reported('protected', (r) => r.protected === true);
  const iso = await tryAction('ISOLATE_ENDPOINT', {});
  if (iso.dispatch?.dispatched || !String(iso.dispatch?.detail ?? '').includes('protected_device')) fail(`ISOLATE on a protected device: ${JSON.stringify(iso.dispatch).slice(0, 400)}`);
  const { data: rm } = await call('POST', `${G}/requests`, { token: admin, json: { kind: 'protected_removal', asset_id: asset.id, reason: 'agentctl e2e cleanup' } });
  await call('POST', `${G}/requests/${rm.id}/approve`, { token: admin, ok: [403] });
  await call('POST', `${G}/requests/${rm.id}/approve`, { token: approver });
  await reported('not protected', (r) => r.protected === false);
  evidence.protected = iso.dispatch?.detail;
  prove('protected device: ISOLATE_ENDPOINT approved by two people was still refused by the guardrail (protected_device); the agent reported '
    + 'itself protected from the signed agentctl section; removing the protection needed a second person (the requester got 403)');

  // ── 4 and 5: systemd units with the watchdog; kill -> restart -> tamper -> alert ──
  const cmdline = ['/usr/sbin/ip', 'netns', 'exec', NETNS, '/usr/bin/env', `SECURITYIQ_DEVCTL_FIXTURE=${DEVCTL_DIR}`,
    `SECURITYIQ_ASSIST_FIXTURE=${process.env.SIQ_ASSIST_DIR || '/tmp/siq-assist'}`, `SECURITYIQ_CONTAINERS_FIXTURE=${process.env.SIQ_CONTAINERS_DIR || '/tmp/siq-containers'}`,
    BIN, 'serve', '--server', PROXY, '--ca', join(KIT, 'ca.pem'), '--rules', join(KIT, 'rules', 'baseline.json'), '--state', STATE].join(' ');
  const logFile = resolve('agent.log');
  sudo(['tee', `/run/systemd/system/${AGENT_UNIT}`], `[Unit]\nDescription=SecurityIQ agent (local pilot CI)\n[Service]\nExecStart=${cmdline}\n`
    + `Restart=no\nKillMode=mixed\nStandardOutput=append:${logFile}\nStandardError=append:${logFile}\n`);
  sudo(['tee', `/run/systemd/system/${DOG_UNIT}`], `[Unit]\nDescription=SecurityIQ watchdog (local pilot CI)\n[Service]\n`
    + `ExecStart=${BIN} watchdog --state ${STATE}\nRestart=always\nRestartSec=2\nStandardOutput=append:${resolve('watchdog.log')}\nStandardError=append:${resolve('watchdog.log')}\n`);
  sudo(['systemctl', 'daemon-reload']);
  // The bracket keeps the pattern from matching the sudo process that runs pkill/pgrep itself.
  const NOHUP = '[s]ecurityiq-agent-linux-amd64 serve';
  sudo(['pkill', '-TERM', '-f', NOHUP]);
  await until('the nohup agent to stop', 60, async () => (sudo(['pgrep', '-f', NOHUP]).ok ? null : true), 1000);
  const startedAt = Date.now();
  if (!sudo(['systemctl', 'start', AGENT_UNIT]).ok || !sudo(['systemctl', 'start', DOG_UNIT]).ok) fail('could not start the systemd units');
  // A heartbeat received after `since` (by default now): one from the process
  // that was just killed must not count, or the next kill can land before the
  // new process has sent its agent_tamper event.
  const online = (since = Date.now()) => until('a heartbeat from the restarted agent', 180, async () => {
    const d = await device(admin, dev);
    return Date.parse(d.heartbeat?.receivedAt ?? 0) > since ? d : null;
  });
  const killedSince = async (iso) => {
    const { data } = await call('GET', `${G}/tamper?days=1&device_id=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).filter((t) => t.kind === 'agent_killed' && new Date(t.occurred_at).getTime() >= Date.parse(iso)).length;
  };
  await until('a heartbeat from the agent under systemd', 180, async () => {
    const d = await device(admin, dev);
    return Date.parse(d.heartbeat?.receivedAt ?? 0) > startedAt ? d : null;
  });
  const killAndWait = async (why) => {
    const before = mainPid();
    if (!before) fail('the agent unit has no main PID');
    const at = Date.now();
    sudo(['systemctl', 'kill', '-s', 'KILL', AGENT_UNIT]);
    const back = await until(`the watchdog to restart the agent (${why})`, 90, async () => {
      const p = mainPid();
      return active(AGENT_UNIT) && p && p !== before ? p : null;
    }, 1000);
    return { before, after: back, seconds: Math.round((Date.now() - at) / 1000) };
  };
  const killedAt = new Date().toISOString();
  const k1 = await killAndWait('kill -9');
  await online();
  prove(`watchdog: kill -9 of the agent (pid ${k1.before}; its unit has Restart=no) -> the watchdog unit started it again in ${k1.seconds}s (pid ${k1.after})`);
  const tamper = await until('agent_tamper agent_killed and service_stopped from the restarted agent', 180, async () => {
    const { data } = await call('GET', `${G}/tamper?days=1&device_id=${encodeURIComponent(dev)}`, { token: admin });
    const recent = (data.items ?? []).filter((t) => t.occurred_at >= killedAt || t.raw_event?.recorded_at >= killedAt);
    const killed = recent.find((t) => t.kind === 'agent_killed');
    const stopped = recent.find((t) => t.kind === 'service_stopped' && t.raw_event?.source === 'watchdog');
    return killed && stopped ? { killed, stopped } : null;
  });
  await call('POST', `${G}/tamper/sweep`, { token: admin });
  const alert = await until('the tamper alert', 120, async () => {
    const { data } = await call('GET', `${API}/api/v1/alerts?deviceId=${encodeURIComponent(dev)}&limit=200`, { token: admin });
    return (data.alerts ?? []).find((a) => a.sourceRuleId === 'agentctl.tamper.agent_killed') ?? null;
  });
  evidence.tamper = { killed: tamper.killed.raw_event, watchdog: tamper.stopped.raw_event, alert: { id: alert.id, title: alert.title, severity: alert.severity } };
  prove(`tamper -> alert: the restarted agent reported agent_tamper agent_killed, the watchdog's service_stopped record arrived, `
    + `and alert "${alert.title}" (${alert.severity}, rule agentctl.tamper.agent_killed) was raised`);

  // ── 6: staged update, injected bad health, automatic rollback ──
  const version = `2026.12.${Math.floor(Date.now() / 1000)}`;
  const body = randomBytes(4096);
  const res = await fetch(`${ADMIN}/artifacts/ARTIFACT_KIND_AGENT_BINARY/${version}?platform=linux&arch=any`, {
    method: 'POST', headers: { Authorization: `Bearer ${admin}`, 'Content-Type': 'application/octet-stream' }, body });
  if (res.status !== 201 && res.status !== 200) fail(`publish agent binary ${version}: HTTP ${res.status} ${await res.text()}`);
  const rel = await res.json();
  const { data: ro } = await call('POST', `${G}/rollouts`, { token: admin, json: { version, rings: [{ name: 'pilot', percent: 100 }], soak_minutes: 600 } });
  const staged = await until('the agent to stage the rollout version', 180, async () => {
    const d = await device(admin, dev);
    const u = d.heartbeat?.updateStatus?.ARTIFACT_KIND_AGENT_BINARY;
    return u && u.version === version && u.state === 'downloaded' ? u : null;
  });
  if (!sudo(['test', '-e', `${STATE}/artifacts/ARTIFACT_KIND_AGENT_BINARY/current`]).ok) fail('no staged binary on the device');
  const opened = ro.ring_opened_at ?? ro.created_at;
  const base = await killedSince(opened);
  const k2 = await killAndWait('injected crash 1');
  await until('injected crash 1 reported', 180, async () => ((await killedSince(opened)) >= base + 1 ? true : null));
  const k3 = await killAndWait('injected crash 2');
  await until('injected crash 2 reported', 180, async () => ((await killedSince(opened)) >= base + 2 ? true : null));
  await online();
  // The minute sweep may roll it back first; either way the state must be rolled_back.
  const { data: ev } = await call('POST', `${G}/rollouts/evaluate`, { token: admin });
  await until('the rollout to be rolled back', 120, async () => {
    const { data } = await call('GET', `${G}/rollouts`, { token: admin });
    return data.items.find((x) => x.id === ro.id && x.state === 'rolled_back') ?? null;
  });
  log(`rollouts/evaluate: ${JSON.stringify(ev)}`);
  const rb = await until('ROLLBACK_AGENT_UPDATE to the device', 60, async () => (await commands(admin, dev)).find((c) => c.type === 'ROLLBACK_AGENT_UPDATE' && c.params?.version === version) ?? null);
  const done = await waitCommand(admin, dev, rb.id, 180);
  if (done.result?.output?.unstaged !== true) fail(`rollback result: ${JSON.stringify(done.result)}`);
  if (sudo(['test', '-e', `${STATE}/artifacts/ARTIFACT_KIND_AGENT_BINARY/current`]).ok) fail('the staged binary is still there after the rollback');
  if (!sudo(['grep', '-qx', rel.sha256, `${STATE}/update/rejected`]).ok) fail('the rolled-back build is not in the updater\'s rejected list');
  const { data: after } = await call('GET', `${G}/rollouts`, { token: admin });
  const roAfter = after.items.find((x) => x.id === ro.id);
  evidence.rollout = { version, staged, reason: roAfter.state_reason, command: done.result };
  prove(`staged update rollback: release ${version} (pilot ring 100%) was staged by the agent (${staged.state}); two injected crashes `
    + `(watchdog restarts in ${k2.seconds}s and ${k3.seconds}s) -> ${roAfter.state_reason}; ROLLBACK_AGENT_UPDATE ${rb.id}: ${done.result?.detail}; `
    + 'the build is in the updater\'s rejected list');

  // Three unclean exits in 10 minutes is a crash loop: every enforcing
  // module goes audit-only until reset (AGENT-CONTROL-GUARDRAILS.md C.4).
  const loop = await guardOf();
  const loopTripped = Object.entries(loop.reported?.tripped ?? {}).filter(([, t]) => t.reason === 'crash_loop').map(([m]) => m);
  if (loopTripped.length) {
    prove(`crash loop: three kills within 10 minutes tripped ${loopTripped.length} enforcing modules (${loopTripped.join(', ')}) to audit-only`);
  }
  const { data: ra } = await call('POST', `${G}/breakers/reset`, { token: admin, json: { device_id: dev, module: 'all' } });
  await waitCommand(admin, dev, ra.command_id, 180);

  // ── 7: uninstall token ──
  const auth = (...args) => sudo([BIN, 'authorize-uninstall', '--state', STATE, ...args]);
  const none = auth();
  if (none.status !== 4) fail(`authorize-uninstall without a token: exit ${none.status} ${none.out} ${none.err}`);
  const { data: tr } = await call('POST', `${G}/requests`, { token: admin, json: { kind: 'uninstall_token', device_id: dev, purpose: 'uninstall', validity_minutes: 60, reason: 'agentctl e2e: decommission test' } });
  await call('POST', `${G}/requests/${tr.id}/approve`, { token: admin, ok: [403] });
  const { data: ap } = await call('POST', `${G}/requests/${tr.id}/approve`, { token: approver });
  const tokenDir = mkdtempSync(join(tmpdir(), 'siq-ut-'));
  const tokenFile = join(tokenDir, 'uninstall.token');
  writeFileSync(tokenFile, String(ap.result.token));
  chmodSync(tokenFile, 0o600);
  const ok = auth('--token-file', tokenFile);
  if (ok.status !== 0) fail(`authorize-uninstall with a token: exit ${ok.status} ${ok.out} ${ok.err}`);
  const replay = auth('--token-file', tokenFile);
  rmSync(tokenDir, { recursive: true, force: true });
  if (replay.status !== 4) fail(`replayed token: exit ${replay.status}`);
  const stopAt = Date.now();
  sudo(['systemctl', 'stop', AGENT_UNIT]);
  await sleep(25000);
  if (active(AGENT_UNIT)) fail('the watchdog restarted an authorised stop');
  sudo(['rm', '-f', `${STATE}/guard/planned-stop.json`]);
  sudo(['systemctl', 'start', AGENT_UNIT]);
  await online();
  const planned = await until('the planned_stop report', 120, async () => {
    const g = await guardOf();
    return (g.last_events ?? []).find((e) => e.kind === 'planned_stop' && Date.parse(e.at) >= stopAt - 60000) ?? null;
  });
  const refusedEvt = await until('uninstall_refused tamper events', 180, async () => {
    const { data } = await call('GET', `${G}/tamper?days=1&device_id=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).filter((t) => t.kind === 'uninstall_refused').length >= 2 ? true : null;
  });
  evidence.uninstall = { without: none.out, with: ok.out, replay: replay.out, planned };
  writeFileSync(join(OUT, 'agentctl.json'), JSON.stringify(evidence, null, 2));
  prove(`uninstall protection: authorize-uninstall without a token exited 4 (refused, reported as uninstall_refused); a token requested by one `
    + `person and approved by another (requester 403) exited 0; its replay exited 4; the authorised stop was not restarted by the watchdog `
    + 'and was reported as planned_stop');
  void refusedEvt;
}
