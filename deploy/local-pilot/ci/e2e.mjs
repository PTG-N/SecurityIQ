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
  for (const route of ['sync']) await call('POST', `${EM}/${route}`, { token: admin, ok: [404] });
  writeFileSync(join(OUT, 'endpoint-management.json'), JSON.stringify({ row, overview: emo.summary, management: detail.management }, null, 2));
  prove(`Endpoint Management reports ${dev} as agent status "healthy" (version ${row.agentVersion}, ${detail.agent.moduleHealth.length} modules reporting); overview healthy ${emo.summary.healthy}; not in "missing agents"; the Sync agents route is gone (404)`);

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
  if (ztna?.status !== 'gap' || !ztna.decisionPending) fail('coverage map claims ZTNA coverage');
  const { data: vs } = await call('GET', `${API}/api/v1/vulnerability/summary`, { token: admin });
  if (!/CVE matching is built/.test(vs.notice ?? '') || vs.cveMatching?.built !== true) fail(`vulnerability notice: ${vs.notice}`);
  await call('GET', `${API}/api/v1/vulnerability/exposure?deviceId=${encodeURIComponent(dev)}`, { token: admin });
  await call('GET', `${API}/api/v1/vulnerability/scans`, { token: admin, ok: [404] });
  prove('Coverage map is incumbent -> SecurityIQ agent: vulnerability management covered (CVE matching and network scanner, gaps named), ZTNA/SWG a gap (decision pending); the old scan routes are gone (404)');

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
    `/endpoint-management/${encodeURIComponent(dev)}`, '/endpoint-management/reports', '/vulnerability', '/compliance', '/governance'];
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

  // 2. RUN_APPROVED_QUERY (no approval needed: agent_command:issue).
  {
    const { data: c } = await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'RUN_APPROVED_QUERY', params: { queryId: 'processes' } } });
    const done = await waitCommand(admin, dev, c.id);
    const rows = done.result?.output?.rows ?? [];
    const self = rows.find((r) => String(r.name ?? '').includes('securityiq') || String(r.path ?? '').includes('securityiq-agent'));
    if (!rows.length || !self) fail(`processes query returned ${rows.length} rows without the agent itself`);
    prove(`RUN_APPROVED_QUERY processes succeeded: ${done.result.detail}, including the agent (pid ${self.pid})`);
  }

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
  for (const [path, text] of [['/agent-fleet', 'Agent Fleet'], [`/agent-fleet/devices/${dev}`, 'Agent Fleet · Device'], ['/login', 'pilot-admin@securityiq.dev']]) {
    const res = await fetch(`${WEB}${path}`);
    const html = await res.text();
    if (res.status !== 200 || !html.includes(text)) fail(`console ${path}: HTTP ${res.status}, "${text}" ${html.includes(text) ? 'found' : 'missing'}`);
  }
  prove('console pages /agent-fleet, the device page and /login answer 200 with the expected text');

  // 7b. Decision 14 (batch V1): CVE matching from the agent's inventory.
  await cveMatching(admin, dev);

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
