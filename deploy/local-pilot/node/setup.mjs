// LOCAL PILOT ONLY: what the console's Agent Fleet pages would do by hand
// after the first start, through the same admin APIs:
//
//   up       check both pilot users can sign in, create a fleet enrolment
//            token, publish the harmless SIQ_Test_Marker YARA set (for the
//            quarantine demo) and the pilot policy for device group
//            "local-pilot" with the local values filled in
//   token    create a new fleet enrolment token only
//   policy   publish the pilot policy again (a new version: modules reload)
//   status   readiness and the enrolled devices
//
// Runs in the stack's network (docker compose run pilot-setup ...).
// Prints KEY=VALUE lines the local-pilot scripts read: SIQ_TOKEN=...,
// SIQ_TOKEN_EXPIRES=..., SIQ_POLICY_VERSION=...
import { readFileSync } from 'node:fs';
import { refuseProduction } from './pilot-env.mjs';

refuseProduction();
const API = process.env.SIQ_API_URL || 'http://security-api:8000';
const ADMIN = `${API}/api/v1/agent-control/admin`;
export const GROUP = 'local-pilot';
export const ADMIN_USER = 'pilot-admin@securityiq.dev';
export const APPROVER_USER = 'pilot-approver@securityiq.dev';
const YARA_VERSION = '2026.12.11.1';
const POLICY_TEMPLATE = process.env.SIQ_POLICY_TEMPLATE || '/local-pilot-policy/pilot-policy.json';
const MARKER_RULE = process.env.SIQ_MARKER_RULE || '/local-pilot/siq-test-marker.yar';

async function call(method, path, { token, json, raw, ok = [200, 201] } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  let body;
  if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
  if (raw !== undefined) { headers['Content-Type'] = 'application/octet-stream'; body = raw; }
  const res = await fetch(path.startsWith('http') ? path : `${API}${path}`, { method, headers, body });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { text }; }
  if (!ok.includes(res.status)) {
    const why = data?.detail || data?.message || data?.title || text.slice(0, 300);
    throw Object.assign(new Error(`${method} ${path}: HTTP ${res.status}: ${why}`), { status: res.status, data });
  }
  return { status: res.status, data };
}

async function login(email) {
  const { data } = await call('POST', '/api/v1/auth/dev-login', { json: { email } });
  return data;
}

async function createToken(t) {
  const { data } = await call('POST', `${ADMIN}/enrolment-tokens`, { token: t, json: {
    kind: 'reusable', label: `local pilot ${new Date().toISOString().slice(0, 16)}`,
    device_group: GROUP, max_devices: 20, expires_in_days: 14,
  } });
  console.log(`SIQ_TOKEN=${data.token}`);
  console.log(`SIQ_TOKEN_EXPIRES=${data.expires_at}`);
}

/** IP literals only: allow_hosts are resolved at isolation time otherwise. */
function allowHosts() {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const hosts = (process.env.SIQ_ALLOW_HOSTS || '').split(',').map((s) => s.trim()).filter((s) => ipv4.test(s) || s.includes(':'));
  if (!hosts.length) throw new Error('SIQ_ALLOW_HOSTS is empty: isolation would cut the agent off its control plane (the agent refuses that too)');
  return [...new Set(hosts)];
}

function pilotSections() {
  const p = JSON.parse(readFileSync(POLICY_TEMPLATE, 'utf8'));
  const strip = (o) => {
    if (Array.isArray(o)) return o.map(strip);
    if (o && typeof o === 'object') {
      return Object.fromEntries(Object.entries(o).filter(([k]) => !k.startsWith('_')).map(([k, v]) => [k, strip(v)]));
    }
    return o;
  };
  const s = strip(p);
  s.respond.allow_hosts = allowHosts();
  // No software is installed in the local pilot; a placeholder that matches
  // no real signer keeps INSTALL_SOFTWARE refused (fail closed).
  s.software.allowed_publishers = ['LOCAL PILOT placeholder - no software installs'];
  const left = JSON.stringify(s).match(/CHANGE-ME/g);
  if (left) throw new Error('pilot policy still holds CHANGE-ME values');
  return s;
}

async function publishPolicy(t) {
  const { data } = await call('POST', `${ADMIN}/policies`, { token: t, json: { device_group: GROUP, sections: pilotSections() } });
  console.log(`policy version ${data.version} published for group ${GROUP} (allow_hosts ${allowHosts().join(', ')}; ${data.devices_targeted} device(s) now)`);
  console.log(`SIQ_POLICY_VERSION=${data.version}`);
}

async function publishMarkerSet(t) {
  const rule = readFileSync(MARKER_RULE);
  const doc = JSON.stringify({
    format: 'securityiq.prevent.artefact/v1', kind: 'yara_set', version: YARA_VERSION,
    issued_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), payload: rule.toString('base64'),
  });
  const r = await call('POST', `${ADMIN}/artifacts/ARTIFACT_KIND_YARA_SET/${YARA_VERSION}?platform=any&arch=any`,
    { token: t, raw: doc, ok: [200, 201, 409] });
  console.log(r.status === 409 ? `YARA set ${YARA_VERSION} (SIQ_Test_Marker) already published`
    : `YARA set ${YARA_VERSION} (harmless SIQ_Test_Marker rule) published`);
}

async function status(t) {
  const { data: r } = await call('GET', `${ADMIN}/readiness`, { token: t });
  console.log(`readiness: ${r.ready ? 'READY' : 'not ready (expected for the local pilot: development mode)'}`);
  for (const p of r.problems ?? []) console.log(`  ${p.severity.padEnd(7)} ${p.check}: ${p.detail}`);
  const { data: d } = await call('GET', `${ADMIN}/devices?limit=50`, { token: t });
  console.log(`devices: ${d.total ?? (d.items ?? []).length}`);
  for (const x of d.items ?? []) {
    console.log(`  ${x.device_id}  ${String(x.hostname).padEnd(20)} ${String(x.platform).padEnd(8)} ${x.status.padEnd(8)} `
      + `${(x.states ?? []).join(',')}${x.isolated ? ' ISOLATED' : ''}  last heartbeat ${x.last_heartbeat_at ?? '-'}`);
  }
}

async function main() {
  const mode = process.argv[2] || 'up';
  const admin = await login(ADMIN_USER);
  const t = admin.token;
  if (mode === 'up') {
    for (const cap of ['response:execute', 'response:recommend', 'endpoint:agent_manage', 'agent_policy:publish', 'agent_command:issue']) {
      if (!admin.user.capabilities.includes(cap)) throw new Error(`${ADMIN_USER} lacks ${cap}`);
    }
    const approver = await login(APPROVER_USER);
    if (!approver.user.capabilities.includes('response:approve')) throw new Error(`${APPROVER_USER} lacks response:approve`);
    await publishMarkerSet(t);
    await publishPolicy(t);
    await createToken(t);
  } else if (mode === 'token') {
    await createToken(t);
  } else if (mode === 'policy') {
    await publishPolicy(t);
  } else if (mode === 'status') {
    await status(t);
  } else {
    throw new Error(`unknown mode ${mode} (up | token | policy | status)`);
  }
}

main().catch((err) => {
  console.error(`local pilot setup: ${err.message}`);
  process.exit(1);
});
