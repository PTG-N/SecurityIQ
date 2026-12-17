// Decision 15, lane netdata (docs/agent/scope/netdata.md): every exists/build
// endpoint of the lane is called against the local pilot stack as the seeded
// pilot users, and each answer is checked against its documented shape. Fails
// on 404, any 5xx, or a shape mismatch. The two gateway-authenticated routes
// must refuse an operator token (401/403).
//
// Usage: node deploy/local-pilot/ci/scope-netdata.mjs   (standalone; SIQ_API)
//    or: import { scopeNetdata } and pass { call, prove, log, fail, admin, approver, API } (e2e.mjs).
// Node 22, no dependencies.

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

function shape(fail, what, v, check) {
  const why = check(v);
  if (why) fail(`${what}: ${why}: ${JSON.stringify(v).slice(0, 400)}`);
}
const items = (v) => (isObj(v) && Array.isArray(v.items) ? null : 'want { items: [] }');
const hasKeys = (...keys) => (v) => (isObj(v) && keys.every((k) => k in v) ? null : `want keys ${keys.join(', ')}`);

export async function scopeNetdata({ call, prove, log, fail, admin, approver, API }) {
  const I = `${API}/api/v1/integrations`;
  const DS = `${API}/api/v1/data-security`;
  const t = admin;
  const checked = [];
  const get = async (path, check, token = t) => {
    const { data } = await call('GET', `${path}`, { token });
    shape(fail, `GET ${path}`, data, check);
    checked.push(`GET ${path.replace(API, '')}`);
    return data;
  };
  const send = async (method, path, json, check, ok = [200, 201], token = t) => {
    const r = await call(method, path, { token, json, ok });
    if (check) shape(fail, `${method} ${path}`, r.data, check);
    checked.push(`${method} ${path.replace(API, '')}`);
    return r.data;
  };

  // ── Private access ─────────────────────────────────────────────────────
  await get(`${I}/policies`, hasKeys('apps', 'gateways', 'posture', 'web', 'host_firewall'));

  // ── Web gateway ────────────────────────────────────────────────────────
  await send('POST', `${I}/web-gateway/rules`, { rule_key: 'ci-web-block', kind: 'url', value: 'https://ci-blocked.siq-test.example/', action: 'block' },
    hasKeys('rule_key', 'value', 'enforced_as'));
  await send('POST', `${I}/web-gateway/rules`, { rule_key: 'ci-web-path', kind: 'url', value: 'https://x.example/path', action: 'block' }, null, [400]);
  await get(`${I}/web-gateway/rules`, (v) => items(v) ?? (v.items.some((r) => r.rule_key === 'ci-web-block' && r.value === 'ci-blocked.siq-test.example') ? null : 'rule missing'));
  await send('PATCH', `${I}/web-gateway/rules/ci-web-block`, { enabled: false }, (v) => (v.enabled === false ? null : 'not disabled'));
  await send('PATCH', `${I}/web-gateway/rules/ci-web-block`, { enabled: true }, (v) => (v.enabled === true ? null : 'not enabled'));
  const acl = await send('POST', `${I}/web-gateway/acl-check`, { host: 'www.ci-blocked.siq-test.example', port: 443 },
    (v) => (v.decision === 'deny' && v.reason === 'block_list' && v.rule_id === 'ci-web-block' ? null : 'want deny by ci-web-block'));
  await send('POST', `${I}/web-gateway/acl-check`, { host: 'allowed.siq-test.example', port: 443 }, (v) => (v.decision === 'allow' ? null : 'want allow'));
  await get(`${I}/web-gateway/events`, items);
  await get(`${I}/web-gateway/status`, hasKeys('rules', 'gateways', 'health', 'last_24h'));
  for (const p of ['ingest/access-log', 'gateway/acl-check']) {
    await send('POST', `${I}/web-gateway/${p}`, { records: [] }, null, [401, 403]);
  }

  // ── DNS security ───────────────────────────────────────────────────────
  await send('POST', `${I}/dns-security/rules`, { rule_key: 'ci-dns-block', kind: 'domain', value: 'ci-dns-blocked.siq-test.example', action: 'block' },
    hasKeys('rule_key'));
  await send('POST', `${I}/dns-security/rules`, { rule_key: 'ci-dns-cat', kind: 'category', value: 'gambling', action: 'block' }, hasKeys('rule_key'));
  await get(`${I}/dns-security/rules`, (v) => items(v) ?? (v.items.length >= 2 ? null : 'want 2 rules'));
  await send('PATCH', `${I}/dns-security/rules/ci-dns-cat`, { enabled: false }, (v) => (v.enabled === false ? null : 'not disabled'));
  await send('DELETE', `${I}/dns-security/rules/ci-dns-cat`, undefined, (v) => (v.deleted === 'ci-dns-cat' ? null : 'not deleted'));
  const rpz = await call('GET', `${I}/dns-security/rpz-zone`, { token: t });
  const zone = rpz.buf.toString('utf8');
  if (!zone.includes(' IN SOA ') || !zone.includes('ci-dns-blocked.siq-test.example CNAME .') || !zone.includes('ci-blocked.siq-test.example CNAME .')) {
    fail(`rpz-zone: ${zone.slice(0, 400)}`);
  }
  checked.push('GET /api/v1/integrations/dns-security/rpz-zone');
  await get(`${I}/dns-security/events`, items);
  await send('POST', `${I}/dns-security/ingest/query-log`, {}, (v) => (v.status === 'not_applicable' && v.accepted === 0 ? null : 'want not_applicable'));
  await get(`${I}/dns-security/status`, hasKeys('rules', 'health', 'last_24h'));

  // ── Network security ───────────────────────────────────────────────────
  await send('POST', `${I}/network-security/rules`, { rule_key: 'ci-block-telnet', position: 10, direction: 'inbound', action: 'block',
    protocol: 'tcp', local_ports: ['23'] }, hasKeys('rule_key', 'local_ports'));
  await send('POST', `${I}/network-security/rules`, { rule_key: 'ci-bad', direction: 'inbound', action: 'block', application: { path: '/bin/sh' } }, null, [400]);
  await get(`${I}/network-security/rules`, (v) => items(v) ?? (v.items.some((r) => r.rule_key === 'ci-block-telnet') ? null : 'rule missing'));
  await send('PATCH', `${I}/network-security/rules/ci-block-telnet`, { enabled: true }, (v) => (v.enabled === true ? null : 'not enabled'));
  await get(`${I}/network-security/ruleset-preview?mode=audit`,
    (v) => (/^[0-9a-f]{64}$/.test(v?.sha256 ?? '') && v.summary?.rules >= 1 && v.section?.mode === 'audit' ? null : 'want section, sha256, summary'));
  await get(`${I}/network-security/events`, items);
  await send('POST', `${I}/network-security/ingest/suricata-alerts`, {}, (v) => (v.status === 'not_applicable' ? null : 'want not_applicable'));
  await get(`${I}/network-security/status`, hasKeys('rules', 'firewall_devices', 'health', 'last_24h', 'detection_basis'));
  // apply is proven with the real agent in netdata-e2e.mjs; here: a group with no devices.
  await send('POST', `${I}/network-security/apply`, { device_group: 'ci-empty-group', mode: 'audit', reason: 'scope route check' },
    (v) => (v.policy?.policy_key === 'network-security' && v.rollout?.id ? null : 'want policy and rollout'));
  await send('DELETE', `${I}/network-security/rules/ci-block-telnet`, undefined, (v) => (v.deleted ? null : 'not deleted'));

  // ── Perimeter summary ──────────────────────────────────────────────────
  await get(`${I}/perimeter/summary`, (v) => (v?.window_hours === 24 && isObj(v.sources) && 'web_filter' in v.sources && 'network_detections' in v.sources
    ? null : 'want window_hours 24 and sources'));

  // ── DLP ────────────────────────────────────────────────────────────────
  await send('POST', `${I}/dlp/rules`, { id: 'ci-cards', kind: 'builtin', builtin: 'card_number', severity: 'high' }, hasKeys('detector_key'));
  await send('POST', `${I}/dlp/rules`, { id: 'ci-project', kind: 'keywords', keywords: ['Project Falcon'], min_matches: 1 }, hasKeys('detector_key'));
  await send('POST', `${I}/dlp/rules`, { id: 'ci-bad', kind: 'regex', pattern: '(a)\\1' }, null, [400]);
  await get(`${I}/dlp/rules`, (v) => items(v) ?? (Array.isArray(v.builtins) && v.items.length >= 2 ? null : 'want detectors and builtins'));
  await send('PATCH', `${I}/dlp/rules/ci-project`, { enabled: false }, (v) => (v.enabled === false ? null : 'not disabled'));
  await send('POST', `${I}/dlp/test`, { text: 'pay 4111 1111 1111 1111 now' },
    (v) => (v.would_report === true && v.results?.find((r) => r.id === 'ci-cards')?.matches === 1 ? null : 'want 1 card match'));
  await send('DELETE', `${I}/dlp/rules/ci-project`, undefined, (v) => (v.deleted ? null : 'not deleted'));
  await get(`${I}/dlp/events`, items);
  await get(`${I}/dlp/status`, hasKeys('detectors', 'settings', 'health', 'last_24h', 'not_covered'));
  await get(`${I}/dlp/settings`, hasKeys('enabled', 'watched_folders', 'removable_action'));
  await get(`${I}/dlp/section`, (v) => (/^[0-9a-f]{64}$/.test(v?.sha256 ?? '') ? null : 'want sha256'));
  await get(`${I}/dlp/enforcement`, items);

  // ── Data security (exists: reads SecurityIQ data) ──────────────────────
  await get(`${DS}/summary`, hasKeys('decisions', 'destinations', 'dlp'));
  await get(`${DS}/decisions`, items);
  await get(`${DS}/movement`, (v) => (Array.isArray(v) ? null : 'want a list'));
  await get(`${DS}/assets`, (v) => (isObj(v) && Array.isArray(v.items) && Array.isArray(v.discovered) ? null : 'want items and discovered'));
  await get(`${DS}/policy-rules`, items);

  // Read-only users cannot write.
  if (approver) await send('POST', `${I}/dns-security/rules`, { rule_key: 'x', kind: 'domain', value: 'x.example', action: 'block' }, null, [403], approver);

  // Clean up the rules this check made (the e2e makes its own).
  for (const [s, k] of [['web-gateway', 'ci-web-block'], ['dns-security', 'ci-dns-block']]) await call('DELETE', `${I}/${s}/rules/${k}`, { token: t });
  await call('DELETE', `${I}/dlp/rules/ci-cards`, { token: t });

  prove(`scope netdata: ${checked.length} calls over the lane's 39 endpoints answered with their documented shapes `
    + `(acl-check denied www.ci-blocked.siq-test.example by ${acl.rule_id}; the two gateway routes refuse operator tokens)`);
  return checked;
}

// Standalone run.
if (import.meta.url === `file://${process.argv[1]}`) {
  const API = process.env.SIQ_API || 'http://127.0.0.1:8000';
  const fail = (m) => { throw new Error(m); };
  const call = async (method, url, { token, json, ok = [200, 201] } = {}) => {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (json !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, { method, headers, body: json === undefined ? undefined : JSON.stringify(json) });
    const buf = Buffer.from(await res.arrayBuffer());
    let data = null;
    try { data = buf.length ? JSON.parse(buf.toString('utf8')) : null; } catch { data = null; }
    if (!ok.includes(res.status)) fail(`${method} ${url}: HTTP ${res.status} ${buf.toString('utf8').slice(0, 500)}`);
    return { status: res.status, data, buf };
  };
  const login = async (email) => (await call('POST', `${API}/api/v1/auth/dev-login`, { json: { email } })).data.token;
  const admin = await login('pilot-admin@securityiq.dev');
  const approver = await login('pilot-approver@securityiq.dev');
  await scopeNetdata({ call, prove: (m) => console.log(`PROVEN: ${m}`), log: console.log, fail, admin, approver, API });
}
