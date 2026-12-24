// End-to-end proof of the local pilot stack (.github/workflows/local-pilot.yml).
//
// Drives the SAME admin and response APIs the console uses, as the seeded
// pilot users, against a real Linux agent that runs as root in the network
// namespace SIQ_NETNS (so isolating it cannot cut the CI runner off):
//
//   device appears -> RUN_APPROVED_QUERY processes -> ISOLATE_ENDPOINT
//   (proposed, approved by another user, gates, executed; the namespace can
//   still reach the proxy, nothing else) -> RELEASE_ISOLATION (reversal with
//   a reason) -> automatic quarantine of the harmless SIQ_Test_Marker file and
//   RESTORE -> COLLECT_ARTEFACT triage (approved) uploaded and downloaded ->
//   console pages -> revoke. After enrolment it also proves decision 13: the
//   console's pages read the agent only (consoleOnAgent, consolePagesClean).
//
// Node 22, no dependencies. Writes a summary to $GITHUB_STEP_SUMMARY.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hostFirewall } from './hostfw-e2e.mjs';
import { experienceMonitoring } from './experience-e2e.mjs';
import { netdataE2E } from './netdata-e2e.mjs';
import { scopeNetdata } from './scope-netdata.mjs';
import { scopeDetect } from './scope-detect.mjs';
import { remoteAssistance } from './assist-e2e.mjs';
import { scopeItops } from './scope-itops.mjs';
import { socScope } from './scope-soc.mjs';
import { scopeVulnmgmtAgent } from './scope-vulnmgmt.mjs';
import { scopeAgentctl } from './scope-agentctl.mjs';
import { scopeTi } from './scope-ti.mjs';
import { scopeAppctl } from './scope-appctl.mjs';
import { scopeBitransom } from './scope-bitransom.mjs';
import { scopeIdp } from './scope-idp.mjs';
import { scopePipeline } from './scope-pipeline.mjs';

const API = process.env.SIQ_API || 'http://127.0.0.1:8000';
const WEB = process.env.SIQ_WEB || 'http://127.0.0.1:3100';
const ADMIN = `${API}/api/v1/agent-control/admin`;
const RESP = `${API}/api/v1/response`;
const NETNS = process.env.SIQ_NETNS || 'siqagent';
const PROXY = process.env.SIQ_PROXY_URL || 'https://10.200.1.1:8443';
const OUTSIDE = process.env.SIQ_OUTSIDE_URL || 'http://10.200.2.1:18080/';
const CA = process.env.SIQ_CA;
const MARKER_DIR = process.env.SIQ_MARKER_DIR || '/tmp/siq-marker';
const OUT = process.env.SIQ_OUT || 'e2e-out';
const proven = [];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function log(msg) { console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`); }
function prove(what) { proven.push(what); log(`PROVEN: ${what}`); }
function fail(msg) { throw new Error(msg); }

async function call(method, url, { token, json, ok = [200, 201] } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (json !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(url, { method, headers, body: json === undefined ? undefined : JSON.stringify(json) });
  const buf = Buffer.from(await res.arrayBuffer());
  let data = null;
  try { data = buf.length ? JSON.parse(buf.toString('utf8')) : null; } catch { data = null; }
  if (!ok.includes(res.status)) fail(`${method} ${url}: HTTP ${res.status} ${buf.toString('utf8').slice(0, 500)}`);
  return { status: res.status, data, buf, headers: res.headers };
}

async function until(what, secs, fn, every = 3000) {
  const end = Date.now() + secs * 1000;
  let last;
  while (Date.now() < end) {
    try { last = await fn(); } catch (err) { last = err; }
    if (last && !(last instanceof Error)) return last;
    await sleep(every);
  }
  fail(`timed out after ${secs}s waiting for ${what}${last instanceof Error ? `: ${last.message}` : ''}`);
}

/** curl from inside the agent's namespace; true when an HTTP answer came back. */
function reachFromAgentNs(url, extra = []) {
  const r = spawnSync('sudo', ['ip', 'netns', 'exec', NETNS, 'curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}',
    '--max-time', '6', ...extra, url], { encoding: 'utf8' });
  const code = (r.stdout || '').trim();
  return { ok: r.status === 0 && code !== '000' && code !== '', code, err: (r.stderr || '').trim() };
}

async function login(email) {
  const { data } = await call('POST', `${API}/api/v1/auth/dev-login`, { json: { email } });
  return data.token;
}

async function commands(t, dev) {
  return (await call('GET', `${ADMIN}/devices/${dev}/commands?limit=100`, { token: t })).data.items;
}

async function waitCommand(t, dev, id, secs = 180, want = ['succeeded']) {
  return until(`command ${id} to finish`, secs, async () => {
    const c = (await commands(t, dev)).find((x) => x.id === id);
    if (!c) return null;
    if (['failed', 'rejected', 'unsupported', 'expired'].includes(c.status)) fail(`command ${c.type} ${id} ended ${c.status}: ${JSON.stringify(c.result)}`);
    return want.includes(c.status) ? c : null;
  });
}

async function device(t, dev) {
  return (await call('GET', `${ADMIN}/devices/${dev}`, { token: t })).data;
}

/** The device list item of one device (Agent Fleet -> Devices). */
async function fleetRow(t, dev) {
  const { data } = await call('GET', `${ADMIN}/devices?q=${encodeURIComponent(dev)}&limit=50`, { token: t });
  return (data.items ?? []).find((x) => x.device_id === dev) ?? null;
}

/** What GET devices/:id says about isolation, for logs and artefacts. */
function isolationEvidence(d) {
  const hb = d.heartbeat ?? {};
  return { isolation: d.isolation ?? null, heartbeat: { receivedAt: hb.receivedAt, isolated: hb.isolated,
    isolationReported: hb.isolationReported, isolatedSince: hb.isolatedSince, isolationMethod: hb.isolationMethod } };
}

async function responseAction(admin, approver, dev, actionType, parameters) {
  const { data: a } = await call('POST', `${RESP}/actions`, { token: admin, json: {
    actionType, targetType: 'endpoint', targetId: dev, automationLevel: 'one_click_approve', parameters } });
  log(`${actionType}: proposed ${a.actionKey} by pilot-admin`);
  // Separation of duties: the proposer may not approve.
  const self = await call('POST', `${RESP}/actions/${a.actionKey}/approve`, { token: admin, ok: [403] });
  if (self.status !== 403) fail('the proposer approved their own action');
  await call('POST', `${RESP}/actions/${a.actionKey}/approve`, { token: approver });
  log(`${actionType}: approved by pilot-approver (the proposer's own approval is refused: 403)`);
  const { data: pf } = await call('GET', `${RESP}/actions/${a.actionKey}/preflight`, { token: admin });
  if (!pf.decision.allowed) fail(`${actionType} gates blocked: ${JSON.stringify(pf.decision.remediation)} context ${JSON.stringify(pf.context)}`);
  const { data: ex } = await call('POST', `${RESP}/actions/${a.actionKey}/execute`, { token: admin });
  if (!ex.dispatch?.dispatched) fail(`${actionType} not dispatched: ${ex.dispatch?.detail}`);
  log(`${actionType}: all eight gates passed; executed: ${ex.dispatch.detail}`);
  return { key: a.actionKey, commandId: ex.dispatch.reference };
}

// ── Private access and web filtering (decision 14) ───────────────────────────

const ACCESS = `${ADMIN}/access`;
const GW_HOST = (process.env.SIQ_PILOT_HOSTS || '10.200.1.1').split(',')[0].trim();
const APP_URL = 'http://app.siq-internal.test:8080/pilot';
const APP_DIRECT_URL = `http://${process.env.SIQ_INTERNAL_APP_IP || '172.30.232.20'}:8080/`;
const DNS_UPSTREAM = process.env.SIQ_DNS_UPSTREAM || '10.200.2.1:5300';
const BLOCKED_DOMAIN = 'blocked.siq-test.example';

/** Run a command in the agent's namespace; stdout trimmed, ok = exit 0. */
function inNs(cmd, args, input) {
  const r = spawnSync('sudo', ['ip', 'netns', 'exec', NETNS, cmd, ...args], { encoding: 'utf8', input, timeout: 30000 });
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: (r.stderr || '').trim(), status: r.status };
}

/** The internal app through the agent's SOCKS5 proxy (names resolved by the gateway). */
function viaSocks() {
  return inNs('curl', ['-sS', '--max-time', '15', '--socks5-hostname', '127.0.0.1:1080', APP_URL]);
}

/** Raw TCP through the per-app loopback forward 127.0.0.1:17000 -> app:7000 (echo). */
function viaForward() {
  return inNs('python3', ['-c', `import socket
s = socket.create_connection(("127.0.0.1", 17000), timeout=10)
s.sendall(b"siq-raw-tcp-echo")
buf = b""
while len(buf) < 16:
    d = s.recv(64)
    if not d: break
    buf += d
print(buf.decode())`]);
}

function dnsA(name) {
  return inNs('python3', ['deploy/local-pilot/ci/dnsq.py', name, '127.0.0.1', '53']).out;
}

async function accessEvents(t, kind, pred) {
  const { data } = await call('GET', `${ACCESS}/${kind}?limit=200`, { token: t });
  return (data.items ?? []).find(pred) ?? null;
}

/**
 * Set up private access the way the console does (Access page), start the
 * gateway with its one-time code, publish the agent sections, and prove the
 * agent reaches an internal app only through its proxy and the gateway, and
 * that the DNS filter blocks a listed domain and resolves others.
 */
async function accessAndWebFilter(admin, dev) {
  await call('POST', `${ACCESS}/apps`, { token: admin, json: {
    app_key: 'pilot-app', name: 'Local pilot internal app', hosts: ['app.siq-internal.test'], ports: ['8080', '7000'] } });
  await call('POST', `${ACCESS}/rules`, { token: admin, json: {
    rule_key: 'pilot-allow', app_key: 'pilot-app', priority: 100, action: 'allow', device_groups: ['local-pilot'],
    require: { max_state_age_seconds: 300 } } });
  const { data: gw } = await call('POST', `${ACCESS}/gateways`, { token: admin, json: {
    gateway_key: 'gw-pilot', name: 'Local pilot gateway', address: `${GW_HOST}:8444` } });
  if (!gw.registration_code || !gw.enrolment_token) fail('gateway creation returned no registration code or token');
  log(`gateway gw-pilot created (registration code and single-use token shown once)`);

  const composeUp = () => spawnSync('docker', ['compose', '-f', 'deploy/local-pilot/docker-compose.yml', '--profile', 'access', 'up', '-d',
    '--pull', 'never', 'access-app', 'access-gateway'], { encoding: 'utf8', stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, SIQ_GATEWAY_TOKEN: gw.enrolment_token, SIQ_GATEWAY_CODE: gw.registration_code,
      SIQ_GATEWAY_ID: 'gw-pilot', SIQ_GATEWAY_NAMES: GW_HOST } });
  let up = composeUp();
  if (up.status !== 0) { await sleep(5000); up = composeUp(); }
  if (up.status !== 0) fail('docker compose --profile access up failed');
  const online = await until('the gateway to register and poll its signed policy', 180, async () => {
    const { data } = await call('GET', `${ACCESS}/gateways`, { token: admin });
    const g = (data.items ?? []).find((x) => x.gateway_key === 'gw-pilot');
    return g?.state === 'online' && g.policy_version ? g : null;
  });
  prove(`access gateway gw-pilot enrolled like an agent (device ${online.device_id}), registered its certificate with the one-time code `
    + `and polls the signed access policy (version ${online.policy_version}) over outbound mTLS`);

  const { data: pub } = await call('POST', `${ACCESS}/publish`, { token: admin, json: {
    device_group: 'local-pilot',
    options: { forwards: [{ listen: '127.0.0.1:17000', app: 'pilot-app', target: 'app.siq-internal.test:7000' }] },
    webfilter: { enabled: true, listen: '127.0.0.1:53', upstreams: [DNS_UPSTREAM], block_domains: [BLOCKED_DOMAIN], log_queries: 'blocked' },
  } });
  if (!pub.sections.includes('access') || !pub.sections.includes('respond')) fail(`publish kept the wrong sections: ${pub.sections}`);
  await until('the access and webfilter modules to apply the new policy', 240, async () => {
    const d = await device(admin, dev);
    const h = Object.fromEntries((d.heartbeat?.moduleHealth ?? []).map((m) => [m.module, m]));
    return String(d.policy.applied) === String(pub.version) && h.access?.state === 'healthy' && h.webfilter?.state === 'healthy' ? d : null;
  });
  log(`policy ${pub.version} applied: access and webfilter healthy`);

  // The app is NOT reachable directly from the agent's namespace.
  const direct = inNs('curl', ['-sS', '--max-time', '6', APP_DIRECT_URL]);
  if (direct.ok) fail(`the internal app is reachable directly (${direct.out}); the test network is wrong`);
  // HTTP through SOCKS5 and through the HTTP proxy; raw TCP through a forward.
  const socks = await until('the internal app through SOCKS5 and the gateway', 90, async () => {
    const r = viaSocks();
    return r.ok && r.out.includes('SIQ-INTERNAL-APP-OK') ? r : null;
  });
  const httpProxy = inNs('curl', ['-sS', '--max-time', '15', '-x', 'http://127.0.0.1:3128', APP_URL]);
  if (!httpProxy.ok || !httpProxy.out.includes('SIQ-INTERNAL-APP-OK')) fail(`HTTP proxy: ${httpProxy.err || httpProxy.out}`);
  const tcp = viaForward();
  if (tcp.out !== 'siq-raw-tcp-echo') fail(`raw TCP through the forward: ${tcp.err || tcp.out}`);
  const pac = inNs('curl', ['-sS', '--max-time', '5', 'http://127.0.0.1:3128/proxy.pac']);
  if (!pac.out.includes('"app.siq-internal.test"')) fail(`PAC: ${pac.out}`);
  const gwAllow = await until('the gateway allow event', 90, async () => accessEvents(admin, 'connections',
    (e) => e.raw_event?.decided_by === 'gateway' && e.raw_event?.decision === 'allow' && e.raw_event?.client_device_id === dev));
  await until('the agent allow event', 90, async () => accessEvents(admin, 'connections',
    (e) => e.device_id === dev && e.raw_event?.decided_by === 'gateway' && e.module === 'access' && e.raw_event?.decision === 'allow'));
  prove(`private access: the app (${APP_DIRECT_URL}) is unreachable directly, reachable through SOCKS5 ("${socks.out}"), the HTTP proxy and `
    + `a raw TCP forward (echo), all via gateway gw-pilot (rule ${gwAllow.raw_event.rule_id}); the PAC routes the app host; `
    + 'access_connection events from the agent and the gateway');

  // Policy deny: a higher-priority deny rule for the group, applied at the gateway within one poll.
  await call('POST', `${ACCESS}/rules`, { token: admin, json: {
    rule_key: 'pilot-deny', app_key: 'pilot-app', priority: 1, action: 'deny', device_groups: ['local-pilot'] } });
  await until('the deny rule to block the app', 90, async () => (viaSocks().ok ? null : true));
  const deny = await until('the rule_deny event', 90, async () => accessEvents(admin, 'connections',
    (e) => e.raw_event?.reason === 'rule_deny' && e.raw_event?.decided_by === 'gateway' && e.raw_event?.client_device_id === dev));
  await call('DELETE', `${ACCESS}/rules/pilot-deny`, { token: admin });
  await until('the app to be reachable again after the deny rule is removed', 90, async () => (viaSocks().ok ? true : null));
  prove(`policy deny: rule pilot-deny refused the connection at the gateway (rule ${deny.raw_event.rule_id}); removing it restored access`);

  // DNS filter.
  const blockedAnswer = await until('the DNS filter to answer', 60, async () => { const a = dnsA(BLOCKED_DOMAIN); return a ? a : null; });
  if (blockedAnswer !== '0.0.0.0') fail(`${BLOCKED_DOMAIN} resolved to ${blockedAnswer}, want the block address 0.0.0.0`);
  const sub = dnsA(`www.${BLOCKED_DOMAIN}`);
  const allowed = dnsA('allowed.siq-test.example');
  if (sub !== '0.0.0.0' || allowed !== '10.200.2.1') fail(`DNS filter: subdomain ${sub}, allowed name ${allowed}`);
  const wb = await until('the web_block event', 90, async () => accessEvents(admin, 'web-blocks',
    (e) => e.device_id === dev && e.domain === BLOCKED_DOMAIN));
  prove(`web filter: ${BLOCKED_DOMAIN} and its subdomain answer 0.0.0.0 (reason ${wb.raw_event.reason}), allowed.siq-test.example `
    + `resolves through the upstream (${allowed}); web_block reported`);
}

/** While isolated: no private access (refused by the agent), web filtering still answers. */
async function accessWhileIsolated(admin, dev) {
  const r = viaSocks();
  if (r.ok) fail(`isolated device still reaches the internal app: ${r.out}`);
  const ev = await until('the device_isolated access event', 90, async () => accessEvents(admin, 'connections',
    (e) => e.device_id === dev && e.raw_event?.reason === 'device_isolated'));
  const a = dnsA(BLOCKED_DOMAIN);
  if (a !== '0.0.0.0') fail(`while isolated the DNS filter answered ${a} for ${BLOCKED_DOMAIN}`);
  prove(`isolation: private access refused (reason device_isolated, decided by ${ev.raw_event.decided_by}); the DNS filter still blocks`);
}

async function accessAfterRelease() {
  await until('private access after release', 120, async () => (viaSocks().ok ? true : null));
  prove('after release: the internal app is reachable again through the gateway');
}

// ── Configuration enforcement (decision 14, batch F3) ────────────────────────

const CONFIG = `${ADMIN}/config`;
const SYSCTL_PROC = '/proc/sys/net/ipv4/conf/all/send_redirects';
const SYSCTL_DROPIN = '/etc/sysctl.d/90-securityiq-send-redirects.conf';

/** The running value of net.ipv4.conf.all.send_redirects in the agent's namespace. */
function sendRedirects() { return inNs('cat', [SYSCTL_PROC]).out; }
function setSendRedirects(v) {
  const r = inNs('sh', ['-c', `echo ${Number(v)} > ${SYSCTL_PROC}`]);
  if (!r.ok) fail(`could not set send_redirects in the namespace: ${r.err}`);
}

async function configItem(t, dev, id) {
  const { data } = await call('GET', `${CONFIG}/devices/${encodeURIComponent(dev)}`, { token: t });
  return { view: data, item: (data.items ?? []).find((i) => i.id === id) };
}

/**
 * Apply a baseline item through the Configuration API (baseline, assignment,
 * signed APPLY_CONFIG_BASELINE), see its posture check pass, cause a drift
 * and see it re-enforced, then REVERT_CONFIG and get the original value back.
 * The item is a per-namespace sysctl, so the CI runner itself is untouched.
 */
async function configEnforcement(admin, approver, dev) {
  const ID = 'linux.sysctl.send_redirects';
  // A fresh namespace has the kernel default 1; make sure the test starts non-compliant.
  if (sendRedirects() !== '1') setSendRedirects(1);
  const original = sendRedirects();
  if (existsSync(SYSCTL_DROPIN)) fail(`${SYSCTL_DROPIN} exists before the test`);

  // Editing baselines needs config:write: the approver (CISO) is refused.
  const baseline = { baseline_key: 'pilot-hardening', name: 'Local pilot hardening', items: [{ id: ID, mode: 'enforce_continuous' }] };
  await call('POST', `${CONFIG}/baselines`, { token: approver, json: baseline, ok: [403] });
  const { data: b } = await call('POST', `${CONFIG}/baselines`, { token: admin, json: baseline });
  const { data: asg } = await call('POST', `${CONFIG}/assignments`, { token: admin, json: { device_group: 'local-pilot', baseline_key: 'pilot-hardening' } });
  const sent = (asg.dispatched ?? []).find((d) => d.device_id === dev);
  if (asg.approval !== 'not_required' || !sent?.command_id) fail(`assignment did not dispatch to ${dev}: ${JSON.stringify(asg)}`);
  const applied = await waitCommand(admin, dev, sent.command_id, 180);
  const res = (applied.result?.output?.items ?? []).find((i) => i.remediation_id === ID);
  if (res?.outcome !== 'applied' || res.post_check !== 'pass' || res.check_id !== 'EP-CFG-L-SYSCTL-SR') fail(`apply result: ${JSON.stringify(applied.result)}`);
  if (sendRedirects() !== '0') fail(`after APPLY_CONFIG_BASELINE send_redirects is ${sendRedirects()}`);
  if (!readFileSync(SYSCTL_DROPIN, 'utf8').includes('net.ipv4.conf.all.send_redirects = 0')) fail('persistence drop-in missing');
  const compliant = await until('the item to be compliant from the agent post-check', 120, async () => {
    const { item } = await configItem(admin, dev, ID);
    return item?.status === 'compliant' ? item : null;
  });
  prove(`configuration: baseline pilot-hardening v${b.version} assigned to local-pilot; APPLY_CONFIG_BASELINE ${sent.command_id} set `
    + `send_redirects ${original} -> 0 (persisted in ${SYSCTL_DROPIN}); posture check ${compliant.check_id} passed on the agent `
    + `(${compliant.last_result.outcome}, post-check ${compliant.last_result.post_check}) and the item is compliant; the approver may not edit baselines (403)`);

  // Drift: something sets it back; enforce_continuous re-applies it at the next drift check.
  setSendRedirects(1);
  const drift = await until('the drift to be re-enforced', 150, async () => {
    if (sendRedirects() !== '0') return null;
    const { data } = await call('GET', `${CONFIG}/drift?device_id=${encodeURIComponent(dev)}&limit=20`, { token: admin });
    return (data.items ?? []).find((e) => e.raw_event?.remediation_id === ID && e.raw_event?.reapplied === true && e.raw_event?.outcome === 'applied') ?? null;
  }, 5000);
  prove(`configuration drift: send_redirects set back to 1 in the namespace was re-enforced to 0 by the agent (config_drift ${drift.event_key}, `
    + `reapplied, check ${drift.rule_id})`);

  // High impact: never dispatched directly; the device view asks for an approved response action.
  await call('POST', `${CONFIG}/baselines`, { token: admin, json: { ...baseline,
    items: [...baseline.items, { id: 'linux.sshd.password_auth', mode: 'enforce_once' }] } });
  const { view } = await configItem(admin, dev, ID);
  if (view.plan?.action !== 'needs_approval' || view.approval_request?.actionType !== 'APPLY_CONFIG_BASELINE') fail(`high impact plan: ${JSON.stringify(view.plan)}`);
  const open = (await commands(admin, dev)).filter((c) => c.type === 'APPLY_CONFIG_BASELINE' && c.params?.items?.includes('sshd'));
  if (open.length) fail('a baseline with a high-impact item was dispatched without approval');
  prove('configuration: a baseline with a high-impact item (sshd password authentication) is not dispatched; the console offers it as a response action for a second person');

  // Revert: the original value is back and the drop-in is gone.
  await call('POST', `${CONFIG}/devices/${encodeURIComponent(dev)}/revert`, { token: admin, json: { reason: '' }, ok: [400] });
  const { data: rv } = await call('POST', `${CONFIG}/devices/${encodeURIComponent(dev)}/revert`, { token: admin,
    json: { reason: 'local pilot CI: restore the original value', remediation_ids: [ID] } });
  const reverted = await waitCommand(admin, dev, rv.command_id, 180);
  const rres = (reverted.result?.output?.items ?? []).find((i) => i.remediation_id === ID);
  if (rres?.outcome !== 'reverted') fail(`revert result: ${JSON.stringify(reverted.result)}`);
  if (sendRedirects() !== original) fail(`after REVERT_CONFIG send_redirects is ${sendRedirects()}, original ${original}`);
  if (existsSync(SYSCTL_DROPIN)) fail(`${SYSCTL_DROPIN} still exists after revert`);
  await sleep(40_000); // longer than one drift check: nothing re-applies after a revert
  if (sendRedirects() !== original) fail('the agent re-applied the item after REVERT_CONFIG');
  await call('DELETE', `${CONFIG}/assignments/local-pilot`, { token: admin });
  writeFileSync(join(OUT, 'config-enforcement.json'), JSON.stringify({ apply: applied.result, drift, revert: reverted.result }, null, 2));
  prove(`configuration revert: REVERT_CONFIG ${rv.command_id} (reason required) restored send_redirects to ${original} and removed the drop-in; `
    + 'no re-apply at the next drift check');
}

// ── Device control (decision 14, batch F1) ───────────────────────────────────
//
// The CI agent is built with the devctlfixture tag and reads its "attached"
// devices from SIQ_DEVCTL_DIR/devices.json; it writes what it enforced to
// enforcement.json there instead of changing the runner. No real USB device.

const DC = `${ADMIN}/device-control`;
const DEVCTL_DIR = process.env.SIQ_DEVCTL_DIR || '/tmp/siq-devctl';
const STICK = { key: 'siq-stick', vendor_id: '0781', product_id: '5581', serial: 'SIQFIXTURE01', device_class: 'mass_storage', bus: 'usb',
  name: 'SanDisk Ultra (simulated)', instance_id: 'fixture:siq-stick' };
const KEYBOARD = { key: 'siq-kbd', vendor_id: '046d', product_id: 'c31c', device_class: 'hid', bus: 'usb', has_hid: true,
  name: 'Logitech keyboard (simulated)', instance_id: 'fixture:siq-kbd' };
const STICK_ID = `${STICK.vendor_id}:${STICK.product_id}:${STICK.serial}`;

function plugIn(devices) {
  mkdirSync(DEVCTL_DIR, { recursive: true });
  writeFileSync(join(DEVCTL_DIR, 'devices.json.tmp'), JSON.stringify(devices));
  spawnSync('mv', [join(DEVCTL_DIR, 'devices.json.tmp'), join(DEVCTL_DIR, 'devices.json')]);
}

/** What the agent enforced (the file is the agent's, root-owned). */
function enforced() {
  const r = spawnSync('sudo', ['cat', join(DEVCTL_DIR, 'enforcement.json')], { encoding: 'utf8' });
  try { return JSON.parse(r.stdout || '{}'); } catch { return {}; }
}

async function dcBlocks(t, pred) {
  const { data } = await call('GET', `${DC}/blocks?limit=200`, { token: t });
  return (data.items ?? []).find(pred) ?? null;
}

async function deviceControl(admin, approver, dev) {
  plugIn([KEYBOARD, STICK]);
  const seen = await until('the agent to report the simulated keyboard and USB stick', 120, async () => {
    const { data } = await call('GET', `${DC}/devices?limit=200`, { token: admin });
    const mine = (data.items ?? []).filter((d) => d.device_id === dev);
    return mine.some((d) => d.id === STICK_ID) && mine.some((d) => d.device_class === 'hid') ? mine : null;
  });
  if (enforced().blocked?.[STICK.key]) fail('the stick was blocked before any APPLY_DEVICE_CONTROL');
  prove(`device control monitoring: ${seen.length} simulated devices reported (${seen.map((d) => `${d.id ?? '?'} ${d.device_class}`).join(', ')}), nothing blocked without a command`);

  // Policy: config:write (the approver role does not hold it), audited.
  const policy = { classes: { mass_storage: 'block' }, notify_text: 'USB storage is blocked by Quest Global policy (local pilot).', max_exception_hours: 4 };
  await call('PUT', `${DC}/policy`, { token: approver, json: { policy }, ok: [403] });
  await call('PUT', `${DC}/policy`, { token: admin, json: { policy: { classes: { hid: 'block' } } }, ok: [400] });
  await call('PUT', `${DC}/policy`, { token: admin, json: { policy } });
  const { data: pub } = await call('POST', `${DC}/publish`, { token: admin, json: { device_group: 'local-pilot' } });
  const apply = (pub.commands ?? []).find((c) => c.device_id === dev && c.type === 'APPLY_DEVICE_CONTROL');
  if (!apply?.command_id) fail(`publish sent no APPLY_DEVICE_CONTROL to ${dev}: ${JSON.stringify(pub)}`);
  const applied = await waitCommand(admin, dev, apply.command_id, 240);
  const block = await until('the device_blocked event for the stick', 120, async () => dcBlocks(admin,
    (e) => e.device_id === dev && e.response_status === 'blocked' && e.device?.serial === STICK.serial));
  const st = enforced();
  if (st.blocked?.[STICK.key] !== 'block' || st.blocked?.[KEYBOARD.key]) fail(`enforcement after APPLY: ${JSON.stringify(st)}`);
  prove(`APPLY_DEVICE_CONTROL ${apply.command_id} (section ${pub.published[0].sha256.slice(0, 12)}, policy v${pub.published[0].version}): `
    + `${applied.result?.detail}; the stick is blocked (device_blocked, reason ${block.raw_event?.reason}, user message recorded), the keyboard is not`);

  // Temporary exception: proposed by one person, approved by another, single use.
  const expiresAt = Math.floor(Date.now() / 1000) + 150;
  const ex = await responseAction(admin, approver, dev, 'ALLOW_DEVICE_TEMPORARILY', { device: STICK_ID, expiresAt: String(expiresAt) });
  await waitCommand(admin, dev, ex.commandId, 180);
  await until('the stick to be allowed by the exception', 60, async () => (enforced().blocked?.[STICK.key] ? null : true));
  const listed = await until('the exception to be listed as active', 60, async () => {
    const { data } = await call('GET', `${DC}/exceptions`, { token: admin });
    return (data.items ?? []).find((x) => x.action_key === ex.key && x.state === 'active') ?? null;
  });
  const again = await call('POST', `${RESP}/actions/${ex.key}/execute`, { token: admin, ok: [200, 201, 400, 409] });
  if (again.status < 300 && again.data?.dispatch?.dispatched) fail('the same exception approval issued a second command');
  prove(`ALLOW_DEVICE_TEMPORARILY ${ex.key}: approved by a second user, command ${ex.commandId} succeeded, the stick is usable until `
    + `${listed.expires_at}; executing the same approval again issued nothing (single use: ${again.data?.dispatch?.detail?.slice(0, 80) ?? `HTTP ${again.status}`})`);

  // Expiry: the agent removes the exception itself at expiresAt.
  const waitMs = expiresAt * 1000 - Date.now();
  log(`waiting ${Math.ceil(waitMs / 1000)} s for the exception to expire`);
  await sleep(Math.max(0, waitMs));
  await until('the stick to be blocked again after expiry', 90, async () => (enforced().blocked?.[STICK.key] === 'block' ? true : null));
  await until('the device_blocked event after expiry', 90, async () => dcBlocks(admin,
    (e) => e.device_id === dev && e.raw_event?.trigger === 'exception_expired' && e.device?.serial === STICK.serial));
  await until('the exception to be listed as expired', 60, async () => {
    const { data } = await call('GET', `${DC}/exceptions`, { token: admin });
    return (data.items ?? []).some((x) => x.action_key === ex.key && x.state === 'expired') ? true : null;
  });
  prove('exception expiry: at expiresAt the agent removed the exception by its own clock and blocked the stick again (trigger exception_expired)');

  // Break glass: reason required, no approval, removes everything; the sweep does not undo it.
  await call('POST', `${DC}/endpoints/${dev}/break-glass`, { token: admin, json: { reason: '' }, ok: [400] });
  const { data: bg } = await call('POST', `${DC}/endpoints/${dev}/break-glass`, { token: admin,
    json: { reason: 'local pilot CI: break-glass test' } });
  await waitCommand(admin, dev, bg.id, 180);
  const after = enforced();
  if (Object.keys(after.blocked ?? {}).length || after.global) fail(`enforcement after break glass: ${JSON.stringify(after)}`);
  writeFileSync(join(OUT, 'device-control.json'), JSON.stringify({ apply: applied.result, exception: listed, after_break_glass: after }, null, 2));
  prove(`break glass: REMOVE_DEVICE_CONTROL ${bg.id} (reason required, no approval) removed every block; nothing enforced`);
  plugIn([]);
}

const OPEN_SOURCE_TEXT = [/wazuh/i, /greenbone/i, /\bAWX\b/, /velociraptor/i, /osquery/i, /clamav/i, /netbird/i, /openziti/i];
const openSourceHits = (text) => OPEN_SOURCE_TEXT.filter((re) => re.test(text)).map(String);

/**
 * Decision 13 (the console runs on the SecurityIQ agent only), proven against
 * the real enrolled agent: Endpoint Management reports it healthy (not "no
 * agent"), Endpoint Security counts it, the open-source connector routes are
 * gone, the coverage map and vulnerability page are honest, and the evidence
 * upload directory passes the readiness check.
 */
async function consoleOnAgent(admin, dev) {
  const EM = `${API}/api/v1/endpoint-management`;
  const row = await until('Endpoint Management to report the agent healthy', 120, async () => {
    const { data } = await call('GET', `${EM}/endpoints?q=${encodeURIComponent(dev)}&limit=50`, { token: admin });
    const r = (data.items ?? []).find((x) => x.deviceId === dev);
    return r && r.agentStatus === 'healthy' ? r : null;
  });
  if (!row.agentVersion || row.protected !== true) fail(`endpoint row: ${JSON.stringify(row)}`);
  const { data: detail } = await call('GET', `${EM}/endpoints/${encodeURIComponent(dev)}`, { token: admin });
  if (detail.management?.agentStatus !== 'healthy' || !detail.agent || !(detail.agent.moduleHealth ?? []).length) {
    fail(`endpoint detail: ${JSON.stringify({ management: detail.management, agent: detail.agent })}`);
  }
  const { data: emo } = await call('GET', `${EM}/overview`, { token: admin });
  if (!(emo.summary?.healthy >= 1) || !(emo.summary?.withAgent >= 1)) fail(`EM overview: ${JSON.stringify(emo.summary)}`);
  const { data: anomalies } = await call('GET', `${EM}/anomalies`, { token: admin });
  if ((anomalies.missingAgents?.items ?? []).some((x) => x.deviceId === dev)) fail('the device with our agent is listed as missing an agent');
  // Decision 15: sync is back, rebuilt on the agent's own records (no connector behind it).
  const { data: synced } = await call('POST', `${EM}/sync`, { token: admin });
  if (!/SecurityIQ agent/.test(synced.source ?? '') || !synced.lifecycle) fail(`sync: ${JSON.stringify(synced)}`);
  writeFileSync(join(OUT, 'endpoint-management.json'), JSON.stringify({ row, overview: emo.summary, management: detail.management }, null, 2));
  prove(`Endpoint Management reports ${dev} as agent status "healthy" (version ${row.agentVersion}, ${detail.agent.moduleHealth.length} modules reporting); overview healthy ${emo.summary.healthy}; not in "missing agents"; Sync reads the SecurityIQ agent records only`);

  // Overview: no open-source connectors any more; fleet health instead.
  for (const path of ['/api/v1/integrations/health', '/api/v1/integrations/dashboards', '/api/v1/integrations']) {
    await call('GET', `${API}${path}`, { token: admin, ok: [404] });
  }
  const { data: fo } = await call('GET', `${ADMIN}/fleet/overview`, { token: admin });
  if (!(fo.states?.online >= 1) || !(fo.modules ?? []).length) fail(`fleet overview: ${JSON.stringify(fo)}`);
  prove(`Overview: the integrations (open-source connector) routes answer 404; agent fleet health has ${fo.states.online} online device(s) and ${fo.modules.length} modules`);

  // Endpoint Security counts reflect the device, from heartbeats.
  const { data: es } = await call('GET', `${API}/api/v1/endpoint-security/overview`, { token: admin });
  const sum = es.summary ?? {};
  if (!(sum.totalEndpoints >= 1) || !(sum.healthy >= 1) || typeof sum.disconnected !== 'number') fail(`endpoint security summary: ${JSON.stringify(sum)}`);
  const esHits = openSourceHits(JSON.stringify(es));
  if (esHits.length) fail(`endpoint security overview names ${esHits.join(', ')}`);
  if (!(es.capability?.edr?.gaps ?? []).some((g) => /machine-learning/.test(g))) fail('capability footnotes missing');
  writeFileSync(join(OUT, 'endpoint-security.json'), JSON.stringify(sum, null, 2));
  prove(`Endpoint Security counts the device: total ${sum.totalEndpoints}, healthy ${sum.healthy}, disconnected ${sum.disconnected} (from heartbeats); no open-source text; honest capability footnotes`);

  // Coverage map and vulnerability page.
  const { data: cov } = await call('GET', `${API}/api/v1/coverage`, { token: admin });
  const covHits = openSourceHits(JSON.stringify(cov));
  if (covHits.length) fail(`coverage map names ${covHits.join(', ')}`);
  const spotlight = (cov.mappings ?? []).find((m) => m.module === 'Falcon Spotlight');
  const ztna = (cov.mappings ?? []).find((m) => m.module === 'Platform Bundle (ZIA + ZPA)');
  // Decision 14: CVE matching (V1) and the network scanner (V2) are built: covered, with honest gaps named.
  if (spotlight?.status !== 'covered' || spotlight.decisionPending || !/TCP only/.test(spotlight.shortfall ?? '')) fail(`coverage map Spotlight: ${JSON.stringify(spotlight)}`);
  // Decision 14, batch Z: ZTNA/SWG is partial (never "covered"), and its shortfall names what the incumbent does that we do not.
  if (ztna?.status !== 'partial' || ztna.decisionPending || !/no TLS/.test(ztna.shortfall ?? '') || !/PoP/.test(ztna.shortfall ?? '')) {
    fail(`coverage map ZTNA/SWG entry is not an honest partial: ${JSON.stringify(ztna)}`);
  }
  const { data: vs } = await call('GET', `${API}/api/v1/vulnerability/summary`, { token: admin });
  if (!/CVE matching is built/.test(vs.notice ?? '') || vs.cveMatching?.built !== true) fail(`vulnerability notice: ${vs.notice}`);
  await call('GET', `${API}/api/v1/vulnerability/exposure?deviceId=${encodeURIComponent(dev)}`, { token: admin });
  // Decision 15: /vulnerability/scans is served again, by the SecurityIQ scanner's jobs (not the old external scanner).
  const { data: vsc } = await call('GET', `${API}/api/v1/vulnerability/scans`, { token: admin });
  if (!Array.isArray(vsc.items) || vsc.items.some((j) => !/^nsj-/.test(j.request_key))) fail(`scan requests: ${JSON.stringify(vsc).slice(0, 300)}`);
  // Decision 14, batch F1: device control is partial with the macOS gap named.
  const devctl = (cov.mappings ?? []).find((m) => m.module === 'Falcon Device Control');
  if (devctl?.status !== 'partial' || !/macOS has no pre-mount block/.test(devctl.shortfall ?? '')) fail(`coverage map device control: ${JSON.stringify(devctl)}`);
  prove('Coverage map is incumbent -> SecurityIQ agent: vulnerability management covered (CVE matching and network scanner, gaps named), ZTNA/SWG partial with its gaps named (decision 14, batch Z); /vulnerability/scans lists SecurityIQ scanner jobs only (decision 15)');

  // Evidence upload directory: readiness has no storage problem.
  const { data: ready } = await call('GET', `${ADMIN}/readiness`, { token: admin });
  const storage = (ready.problems ?? []).filter((p) => p.check === 'storage_reachable');
  writeFileSync(join(OUT, 'readiness.json'), JSON.stringify(ready, null, 2));
  if (storage.length) fail(`readiness storage problems: ${JSON.stringify(storage)}`);
  prove('readiness: AGENT_ARTIFACT_DIR and AGENT_ARTEFACT_UPLOAD_DIR are readable and writable (no storage_reachable problem)');
}

/** The rewritten console pages and every script they load contain no open-source tool name. */
async function consolePagesClean(dev) {
  const pages = ['/', '/endpoints', '/endpoint-security', '/endpoint-security/hunt', '/endpoint-management',
    `/endpoint-management/${encodeURIComponent(dev)}`, '/endpoint-management/reports', '/vulnerability', '/compliance', '/governance', '/access', '/device-control', '/configuration', '/firewall', '/experience',
    '/perimeter', '/data-protection', '/assist', '/it-ops', `/it-ops/${encodeURIComponent(dev)}`];
  const scripts = new Set();
  const bad = [];
  for (const path of pages) {
    const res = await fetch(`${WEB}${path}`);
    const html = await res.text();
    if (res.status !== 200) fail(`console ${path}: HTTP ${res.status}`);
    for (const h of openSourceHits(html)) bad.push(`${path}: ${h}`);
    for (const m of html.matchAll(/<script[^>]+src="([^"]+)"/g)) scripts.add(m[1]);
  }
  for (const src of scripts) {
    const res = await fetch(new URL(src, WEB));
    const js = await res.text();
    for (const h of openSourceHits(js)) bad.push(`${src}: ${h}`);
  }
  if (bad.length) fail(`console text names open-source tools: ${bad.join('; ')}`);
  prove(`console pages ${pages.length} and their ${scripts.size} scripts fetched over HTTP: no Wazuh, Greenbone, AWX, Velociraptor, osquery, ClamAV, NetBird or OpenZiti text`);
}

/**
 * CVE matching end to end: the runner has the synthetic package
 * siq-vuln-fixture 1.0-1 installed (local-pilot.yml); the agent reports its
 * software inventory (inventory_snapshot); the CI fixture bundle (one
 * synthetic OSV advisory, SIQ-TEST-2026-0001, fixed in 1.0-2) is imported
 * as an offline bundle through the admin action; the matcher must produce a
 * finding for this device, visible through the API.
 */
async function cveMatching(admin, dev) {
  const CVE = `${API}/api/v1/vulnerability/cve`;
  const inv = await until('the agent software inventory snapshot', 420, async () => {
    const { data } = await call('GET', `${CVE}/devices/${encodeURIComponent(dev)}`, { token: admin });
    return data.inventory && data.inventory.row_count > 0 ? data.inventory : null;
  }, 5000);
  log(`inventory snapshot ${inv.snapshot_id}: ${inv.row_count} item(s), os ${JSON.stringify(inv.os)}, complete ${inv.complete}`);
  const before = (await call('GET', `${CVE}/feeds`, { token: admin })).data;
  if (!before.bundles.some((b) => b.name === 'ci-fixture')) fail(`bundle ci-fixture not offered: ${JSON.stringify(before.bundles)}`);
  await call('POST', `${CVE}/feeds/import`, { token: admin, json: { bundle: 'ci-fixture' }, ok: [202] });
  // Importing needs config:write: the approver (CISO) is refused.
  const approver = await login('pilot-approver@securityiq.dev');
  await call('POST', `${CVE}/feeds/import`, { token: approver, json: { bundle: 'ci-fixture' }, ok: [403] });
  const feeds = await until('the bundle import', 120, async () => {
    const { data } = await call('GET', `${CVE}/feeds`, { token: admin });
    const osv = data.feeds.find((f) => f.feed === 'osv');
    return osv?.last_success && /ci-fixture/.test(osv.last_success.source) ? data : null;
  });
  const osv = feeds.feeds.find((f) => f.feed === 'osv');
  if (osv.state !== 'fresh' || osv.last_success.files[0].verified !== 'bundle-manifest') fail(`osv feed: ${JSON.stringify(osv)}`);
  // The other feeds were never imported: the API says so instead of implying coverage.
  if (!feeds.feeds.filter((f) => f.feed !== 'osv').every((f) => f.state === 'missing')) fail(`feed states: ${JSON.stringify(feeds.feeds.map((f) => [f.feed, f.state]))}`);
  const finding = await until('the CVE finding for siq-vuln-fixture', 180, async () => {
    const { data } = await call('GET', `${CVE}/findings?device_id=${encodeURIComponent(dev)}&q=SIQ-TEST-2026-0001`, { token: admin });
    return data.items.find((f) => f.vuln_id === 'SIQ-TEST-2026-0001') ?? null;
  }, 5000);
  const bad = [];
  if (finding.component !== 'siq-vuln-fixture' || finding.installed_version !== '1.0-1' || finding.fixed_version !== '1.0-2') bad.push('component/versions');
  if (finding.state !== 'open' || finding.match_source !== 'osv' || finding.confidence !== 'high') bad.push('state/source/confidence');
  if (finding.severity !== 'critical' || finding.cvss?.score !== 9.8) bad.push('severity');
  if (!(finding.evidence?.installed ?? []).some((r) => r.name === 'siq-vuln-fixture' && r.source === 'dpkg')) bad.push('evidence');
  if (bad.length) fail(`finding ${bad.join(', ')}: ${JSON.stringify(finding)}`);
  const { data: sum } = await call('GET', `${CVE}/summary`, { token: admin });
  if (!(sum.findings.open.critical >= 1) || !(sum.coverage.devices_with_inventory >= 1)) fail(`summary: ${JSON.stringify(sum)}`);
  const { data: top } = await call('GET', `${CVE}/top-software`, { token: admin });
  if (!top.items.some((t) => t.component === 'siq-vuln-fixture')) fail(`top software: ${JSON.stringify(top)}`);
  const { data: list } = await call('GET', `${API}/api/v1/vulnerability?deviceId=${encodeURIComponent(dev)}`, { token: admin });
  if (!list.items.some((v) => v.sourceSystem === 'securityiq-agent-cve')) fail('the vulnerability list does not include the agent CVE finding');
  const { data: devView } = await call('GET', `${CVE}/devices/${encodeURIComponent(dev)}`, { token: admin });
  const rem = devView.findings.items.find((f) => f.id === finding.id)?.remediation;
  if (!rem || typeof rem.available !== 'boolean') fail(`no remediation decision: ${JSON.stringify(rem)}`);
  writeFileSync(join(OUT, 'cve-finding.json'), JSON.stringify({ inventory: inv, finding, remediation: rem, feeds: feeds.feeds }, null, 2));
  prove(`CVE matching: the agent reported ${inv.row_count} installed item(s); the offline bundle ci-fixture imported (manifest verified); `
    + `finding SIQ-TEST-2026-0001 on ${dev}: siq-vuln-fixture 1.0-1 -> 1.0-2, critical (CVSS 9.8), osv/high, open; `
    + `summary, top software and /api/v1/vulnerability include it; NVD, MSRC and KEV honestly "missing"; remediation: ${rem.available ? rem.actionType : rem.reason}`);
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  const admin = await login('pilot-admin@securityiq.dev');
  const approver = await login('pilot-approver@securityiq.dev');

  // 1. The device appears in the admin device list (Agent Fleet -> Devices).
  const row = await until('the agent to appear in the device list', 240, async () => {
    const { data } = await call('GET', `${ADMIN}/devices?limit=50`, { token: admin });
    return (data.items ?? []).find((d) => d.status === 'active' && (d.states ?? []).includes('online')) ?? null;
  });
  const dev = row.device_id;
  prove(`device ${dev} (${row.hostname}, ${row.platform}) enrolled through the mTLS proxy and is online in the device list`);
  writeFileSync(join(OUT, 'device-id.txt'), dev);

  // Respond healthy and the first posture report (identity confidence for the gates).
  await until('respond module healthy and the pilot policy applied', 240, async () => {
    const d = await device(admin, dev);
    const respond = (d.heartbeat?.moduleHealth ?? []).find((m) => m.module === 'respond');
    return respond?.state === 'healthy' && d.policy.applied && d.policy.applied === d.policy.latest ? d : null;
  });
  const ep = await until('the first posture report', 240, async () => {
    const { data } = await call('GET', `${API}/api/v1/endpoints`, { token: admin });
    const e = (data.items ?? []).find((x) => x.deviceId === dev);
    return e && Number(e.identityConfidence) > 0 ? e : null;
  });
  log(`identity confidence ${ep.identityConfidence} (${ep.confidenceBand})`);

  // 1b. Decision 13: every console page reads the SecurityIQ agent only.
  await consoleOnAgent(admin, dev);
  // 1c. Lane pipeline: ingest service, NATS JetStream, ClickHouse (scope-pipeline.mjs).
  await scopePipeline({ call, until, prove, log, fail, sleep, admin, dev, API, OUT });

  // 2. RUN_APPROVED_QUERY (no approval needed: agent_command:issue).
  {
    const { data: c } = await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'RUN_APPROVED_QUERY', params: { queryId: 'processes' } } });
    const done = await waitCommand(admin, dev, c.id);
    const rows = done.result?.output?.rows ?? [];
    const self = rows.find((r) => String(r.name ?? '').includes('securityiq') || String(r.path ?? '').includes('securityiq-agent'));
    if (!rows.length || !self) fail(`processes query returned ${rows.length} rows without the agent itself`);
    prove(`RUN_APPROVED_QUERY processes succeeded: ${done.result.detail}, including the agent (pid ${self.pid})`);
  }

  // 2b. Private access and web filtering (decision 14).
  await accessAndWebFilter(admin, dev);
  // 2b1. Lane idp: identity-provider sign-in with MFA, roles, tokens, user-bound private access (scope-idp.mjs).
  await scopeIdp({ call, until, prove, log, fail, inNs, sleep, admin, dev, API, ADMIN, WEB, OUT });

  // 2b2. View-only remote assistance through the gateway's relay (decision 14,
  // batch D2): deploy/local-pilot/ci/assist-e2e.mjs.
  await remoteAssistance({ call, until, prove, log, fail, sleep, commands, device, admin, approver, dev, API, OUT });

  // 2c. Device control with a simulated USB device (decision 14, batch F1).
  await deviceControl(admin, approver, dev);

  // 2d. Configuration enforcement (decision 14, batch F3).
  await configEnforcement(admin, approver, dev);

  // 2e. Host firewall (decision 14, batch F2): deploy/local-pilot/ci/hostfw-e2e.mjs.
  await hostFirewall({ call, until, inNs, prove, log, fail, sleep, commands, device, admin, dev, API, ADMIN, NETNS, CA, PROXY });

  // 2f. Digital experience monitoring (decision 14, batch D1): deploy/local-pilot/ci/experience-e2e.mjs.
  await experienceMonitoring({ call, until, prove, log, fail, admin, approver, dev, ADMIN, OUT });

  // 2g. Decision 15, lane netdata: scope routes, then perimeter and DLP with the real agent
  // (deploy/local-pilot/ci/scope-netdata.mjs, netdata-e2e.mjs).
  await scopeNetdata({ call, prove, log, fail, admin, approver, API });
  await netdataE2E({ call, until, inNs, prove, log, fail, sleep, device, waitCommand, plugIn, admin, approver, dev, API, ADMIN, OUT });
  // 2g. Decision 15, scope lane itops: every itops endpoint (deploy/local-pilot/ci/scope-itops.mjs).
  await scopeItops({ call, until, prove, log, fail, admin, approver, dev, API, ADMIN, commands, device, readFile: (p) => readFileSync(p, 'utf8') });

  // 3. ISOLATE through the response flow and its gates.
  if (!reachFromAgentNs(OUTSIDE).ok) fail(`before isolation the namespace cannot reach ${OUTSIDE}`);
  const iso = await responseAction(admin, approver, dev, 'ISOLATE_ENDPOINT', {});
  const isoCmd = await waitCommand(admin, dev, iso.commandId, 180);
  const isolatedAt = Date.now();
  // The proof is the command result, the network itself, and the agent's
  // own heartbeat report (heartbeat.isolation, WIRE.md "Heartbeat isolation").
  log(`ISOLATE_ENDPOINT result: ${JSON.stringify(isoCmd.result).slice(0, 300)}`);
  const blocked = reachFromAgentNs(OUTSIDE);
  if (blocked.ok) fail(`isolated device still reaches ${OUTSIDE} (HTTP ${blocked.code})`);
  const proxy = reachFromAgentNs(`${PROXY}/api/v1/agent-control/session`, ['--cacert', CA, '-X', 'POST']);
  if (!proxy.ok) fail(`isolated device cannot reach the proxy: ${proxy.err}`);
  const hbAfter = await until('a heartbeat reporting isolation', 180, async () => {
    const d = await device(admin, dev);
    const at = Date.parse(d.heartbeat?.receivedAt ?? d.agent.lastHeartbeatAt ?? 0);
    return at > isolatedAt + 1000 && d.heartbeat?.isolationReported === true ? d : null;
  }, 5000);
  const isoReport = isolationEvidence(hbAfter);
  if (!hbAfter.heartbeat.isolated || !hbAfter.isolation?.isolated || hbAfter.isolation.source !== 'heartbeat'
      || hbAfter.isolation.method !== 'nft' || !hbAfter.isolation.since) {
    fail(`device API does not report isolation from the heartbeat: ${JSON.stringify(isoReport)}`);
  }
  const listedIso = await fleetRow(admin, dev);
  if (!listedIso?.isolated || !(listedIso.states ?? []).includes('isolated') || listedIso.isolation?.source !== 'heartbeat') {
    fail(`device list does not show the device isolated: ${JSON.stringify(listedIso)}`);
  }
  const ovIso = (await call('GET', `${ADMIN}/fleet/overview`, { token: admin })).data;
  if (!(ovIso.states?.isolated >= 1)) fail(`fleet overview isolated count ${ovIso.states?.isolated}`);
  await accessWhileIsolated(admin, dev);
  writeFileSync(join(OUT, 'isolation-after-isolate.json'), JSON.stringify({ device: isoReport, list: listedIso.isolation, overview_isolated: ovIso.states.isolated }, null, 2));
  prove(`ISOLATE_ENDPOINT ${iso.key}: proposed, approved by a second user, 8 gates passed, executed; device isolated `
    + `(other hosts blocked, proxy still reachable: HTTP ${proxy.code}); the heartbeat reports isolated `
    + `(method ${hbAfter.isolation.method}, since ${hbAfter.isolation.since}) and the device API, the device list and the overview count show it`);

  // 4. Release: single-person reversal with a reason.
  {
    const missing = await call('POST', `${ADMIN}/devices/${dev}/reversals`, { token: admin, json: { response_action_key: iso.key, reason: '' }, ok: [400] });
    if (missing.status !== 400) fail('a reversal without a reason was accepted');
    const { data: r } = await call('POST', `${ADMIN}/devices/${dev}/reversals`, { token: admin,
      json: { response_action_key: iso.key, reason: 'local pilot CI: isolation test finished' } });
    await waitCommand(admin, dev, r.id, 180);
    const releasedAt = Date.now();
    await until('the namespace to reach other hosts again', 60, async () => (reachFromAgentNs(OUTSIDE).ok ? true : null));
    const hbRel = await until('a heartbeat reporting the release', 180, async () => {
      const d = await device(admin, dev);
      const at = Date.parse(d.heartbeat?.receivedAt ?? 0);
      return at > releasedAt + 1000 && d.heartbeat?.isolationReported === true ? d : null;
    }, 5000);
    if (hbRel.heartbeat.isolated || hbRel.isolation?.isolated !== false || hbRel.isolation.source !== 'heartbeat') {
      fail(`device API still reports isolation after release: ${JSON.stringify(isolationEvidence(hbRel))}`);
    }
    const listedRel = await fleetRow(admin, dev);
    if (listedRel?.isolated !== false || (listedRel.states ?? []).includes('isolated')) fail(`device list still isolated: ${JSON.stringify(listedRel)}`);
    writeFileSync(join(OUT, 'isolation-after-release.json'), JSON.stringify({ device: isolationEvidence(hbRel), list: listedRel.isolation }, null, 2));
    prove(`RELEASE_ISOLATION ${r.id} (reversal of ${iso.key}, reason required) succeeded; other hosts reachable again; `
      + 'the heartbeat reports not isolated and the device API and list agree');
    await accessAfterRelease();
  }

  // 5. Automatic quarantine of the harmless SIQ_Test_Marker file, then restore.
  {
    await until('the SIQ_Test_Marker YARA set to be applied', 240, async () => {
      const d = await device(admin, dev);
      return d.heartbeat?.updateStatus?.ARTIFACT_KIND_YARA_SET?.state === 'applied' ? true : null;
    });
    // A new policy version makes prevent reload its signature sets now
    // instead of at its next 5-minute poll.
    const pol = spawnSync('scripts/local-pilot.sh', ['policy'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
    if (pol.status !== 0) fail('republishing the policy failed');
    await until('prevent to load the YARA set', 180, async () => {
      const d = await device(admin, dev);
      const p = (d.heartbeat?.moduleHealth ?? []).find((m) => m.module === 'prevent');
      return p?.state === 'healthy' && /yara_set:/.test(p.detail ?? '') ? true : null;
    });
    mkdirSync(MARKER_DIR, { recursive: true });
    const marker = join(MARKER_DIR, 'siq-marker.txt');
    writeFileSync(marker, 'SIQ-TEST-MALWARE-MARKER-7F3A2C');
    const { data: scan } = await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'SCAN_PATH', params: { path: MARKER_DIR } } });
    const q = await until('the automatic quarantine to be reported', 180, async () => {
      const { data } = await call('GET', `${ADMIN}/devices/${dev}/quarantines`, { token: admin });
      return (data.items ?? []).find((x) => x.outcome === 'quarantined' && x.detection?.name === 'SIQ_Test_Marker') ?? null;
    });
    await waitCommand(admin, dev, scan.id, 120);
    if (existsSync(marker)) fail('the marker file is still in place after the automatic quarantine');
    const { data: rs } = await call('POST', `${ADMIN}/devices/${dev}/quarantines/${q.quarantine_id}/restore`, { token: admin,
      json: { reason: 'local pilot CI: harmless test marker' } });
    await waitCommand(admin, dev, rs.id, 120);
    if (readFileSync(marker, 'utf8') !== 'SIQ-TEST-MALWARE-MARKER-7F3A2C') fail('restored file content differs');
    prove(`automatic quarantine of ${marker} (rule SIQ_Test_Marker, ${q.quarantine_id}) and RESTORE_FILE ${rs.id}: file back with the same content`);
  }

  // 6. Evidence: COLLECT_ARTEFACT triage (approved), upload, download.
  {
    const col = await responseAction(admin, approver, dev, 'COLLECT_ARTEFACT', { artefactId: 'triage' });
    await waitCommand(admin, dev, col.commandId, 300);
    const art = await until('the triage bundle upload', 300, async () => {
      const { data } = await call('GET', `${ADMIN}/devices/${dev}/artefacts`, { token: admin });
      return (data.items ?? []).find((x) => x.command_id === col.commandId && x.state === 'complete') ?? null;
    });
    const dl = await call('GET', `${ADMIN}/artefacts/${art.artefact_ref}`, { token: admin });
    const sha = createHash('sha256').update(dl.buf).digest('hex');
    if (sha !== art.sha256 || dl.headers.get('x-securityiq-artefact-sha256') !== sha) fail('downloaded bundle hash mismatch');
    const bundle = JSON.parse(dl.buf.toString('utf8'));
    writeFileSync(join(OUT, 'triage-bundle.json'), dl.buf);
    prove(`COLLECT_ARTEFACT triage ${col.key}: approved, uploaded (${art.size} bytes) and downloaded, sha256 ${sha.slice(0, 16)}... matches; `
      + `format ${bundle.format ?? '?'}`);
  }

  // 7a. The rewritten pages, over HTTP, name no open-source tool.
  await consolePagesClean(dev);

  // 7. Console pages over HTTP.
  for (const [path, text] of [['/agent-fleet', 'Agent Fleet'], [`/agent-fleet/devices/${dev}`, 'Agent Fleet · Device'], ['/login', 'pilot-admin@securityiq.dev'], ['/access', 'Access'], ['/configuration', 'Configuration']]) {
    const res = await fetch(`${WEB}${path}`);
    const html = await res.text();
    if (res.status !== 200 || !html.includes(text)) fail(`console ${path}: HTTP ${res.status}, "${text}" ${html.includes(text) ? 'found' : 'missing'}`);
  }
  prove('console pages /agent-fleet, the device page and /login answer 200 with the expected text');

  // 7b. Decision 14 (batch V1): CVE matching from the agent's inventory.
  await cveMatching(admin, dev);
  // Decision 15, lane vulnmgmt: deploy/local-pilot/ci/scope-vulnmgmt.mjs (after the CVE fixture finding).
  await scopeVulnmgmtAgent({ call, until, prove, log, fail, admin, approver, dev, API, OUT });

  // 7c. Decision 15, detect lane: deploy/local-pilot/ci/scope-detect.mjs.
  await scopeDetect({ call, until, prove, log, fail, admin, approver, dev, API, ADMIN, OUT });
  // 7c. Decision 15, soc lane: every SOC endpoint, with the agent's marker detection (scope-soc.mjs).
  await socScope({ call, until, prove, log, fail, API, ADMIN, WEB, admin, approver, dev, login, waitCommand, MARKER_DIR });
  // 7d. Lane ti: threat intelligence end to end with the real agent (scope-ti.mjs).
  await scopeTi({ call, until, inNs, prove, log, fail, sleep, admin, dev, API, ADMIN, OUT, waitCommand });

  // 7d. Lane bitransom: BitLocker escrow and the ransomware guard with the real agent (scope-bitransom.mjs).
  await scopeBitransom({ call, until, prove, log, fail, sleep, admin, approver, dev, API, ADMIN, OUT, waitCommand, responseAction });

  // 7d. Lane appctl: Windows App Control with the agent's fixture backend (scope-appctl.mjs).
  await scopeAppctl({ call, until, prove, log, fail, sleep, admin, approver, dev, API, ADMIN, OUT, waitCommand });

  // 7d. Lane agentctl: agent control and guardrails (scope-agentctl.mjs; ends with the agent under systemd units).
  await scopeAgentctl({ call, until, prove, log, fail, sleep, admin, approver, dev, API, ADMIN, OUT, waitCommand, device, commands });

  // 8. Revoke.
  {
    const { data: r } = await call('POST', `${ADMIN}/devices/${dev}/revoke`, { token: admin, json: { reason: 'local pilot CI: end of test' } });
    if (!r.revoked || r.certificates_revoked < 1) fail(`revoke: ${JSON.stringify(r)}`);
    const d = await device(admin, dev);
    if (d.agent.status !== 'revoked') fail(`device status ${d.agent.status} after revoke`);
    if (r.last_reported_isolated !== false || r.warning || r.isolation?.source !== 'heartbeat') fail(`revoke isolation: ${JSON.stringify(r)}`);
    prove(`revoke: ${r.certificates_revoked} certificate(s) revoked, ${r.commands_closed} open command(s) closed; device status revoked; `
      + 'no isolation warning (the heartbeat reported the release)');
  }

  const summary = ['## Local pilot end-to-end', '', ...proven.map((p) => `- ${p}`)].join('\n');
  console.log(`\n${summary}`);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
}

main().catch((err) => {
  console.error(`E2E FAILED: ${err.message}`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## Local pilot end-to-end FAILED\n\n${err.message}\n\nProven before the failure:\n${proven.map((p) => `- ${p}`).join('\n')}\n`);
  }
  process.exit(1);
});
