// End-to-end proof of the in-house network scanner (decision 14, 1b;
// docs/agent/SCANNER.md), against the local pilot stack and a real
// scanner node (.github/workflows/netscan.yml):
//
//   approve a range -> scanner enrolment token -> scanner node enrols
//   through the mTLS proxy and registers -> a job outside the range is
//   refused -> "Start scan" (standard profile) is proposed, self-approval is
//   refused, another person approves -> the scanner pulls the signed job,
//   verifies it, scans the targets and uploads -> the expected findings are
//   in the shared findings store (vulnerability) and in the host view ->
//   the probe log digest matches the scanner's local log -> a recurring
//   schedule, approved once, runs its own job.
//
// Node 22, no dependencies. Environment:
//   SIQ_API              API base (default http://127.0.0.1:8000)
//   SIQ_PROXY_URL        mTLS proxy the scanner talks to (https://...)
//   SIQ_CA               CA file the scanner pins
//   SIQ_SCANNER_BIN      securityiq-scanner binary
//   SIQ_SCANNER_STATE    scanner state directory
//   SIQ_SCAN_RANGE       range to approve (e.g. 172.30.240.0/28)
//   SIQ_SCANNER_ALLOW    the scanner's --allow list (default SIQ_SCAN_RANGE)
//   SIQ_TLS_TARGET       address of the nginx (self-signed TLS) target
//   SIQ_REDIS_TARGET     address of the Redis (no auth) target
//   SIQ_OUTSIDE_TARGET   an address outside the range (must be refused)
//   SIQ_OUT              output folder (default netscan-out)
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scopeVulnmgmtScanner } from './scope-vulnmgmt.mjs';

const API = process.env.SIQ_API || 'http://127.0.0.1:8000';
const NS = `${API}/api/v1/network-scan`;
const PROXY = process.env.SIQ_PROXY_URL || 'https://127.0.0.1:8443';
const CA = process.env.SIQ_CA;
const BIN = process.env.SIQ_SCANNER_BIN;
const STATE = process.env.SIQ_SCANNER_STATE || '/var/tmp/siq-scanner-state';
const RANGE = process.env.SIQ_SCAN_RANGE;
const ALLOW = process.env.SIQ_SCANNER_ALLOW || RANGE;
const TLS_T = process.env.SIQ_TLS_TARGET;
const REDIS_T = process.env.SIQ_REDIS_TARGET;
const OUTSIDE = process.env.SIQ_OUTSIDE_TARGET || '198.51.100.7';
const OUT = process.env.SIQ_OUT || 'netscan-out';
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
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (!ok.includes(res.status)) fail(`${method} ${url}: HTTP ${res.status} ${text.slice(0, 500)}`);
  return { status: res.status, data };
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

async function login(email) {
  return (await call('POST', `${API}/api/v1/auth/dev-login`, { json: { email } })).data.token;
}

function startScanner(token) {
  mkdirSync(STATE, { recursive: true, mode: 0o700 });
  const out = openSync(join(OUT, 'scanner.log'), 'a');
  const child = spawn(BIN, ['serve', '--server', PROXY, '--ca', CA, '--state', STATE, '--allow', ALLOW, '--poll', '5'], {
    env: { ...process.env, SECURITYIQ_ENROLMENT_SECRET: token }, stdio: ['ignore', out, out], detached: true,
  });
  child.unref();
  writeFileSync(join(OUT, 'scanner.pid'), String(child.pid));
  return child;
}

async function waitJob(t, key, secs, want = ['completed']) {
  return until(`scan job ${key} to finish`, secs, async () => {
    const { data } = await call('GET', `${NS}/jobs/${key}`, { token: t });
    const s = data.job.status;
    if (['failed', 'refused', 'rejected', 'expired', 'cancelled', 'partial'].includes(s) && !want.includes(s)) {
      fail(`scan job ${key} ended ${s}: ${data.job.refusal_reason ?? ''} ${JSON.stringify(data.job.result_summary)}`);
    }
    return want.includes(s) ? data : null;
  }, 4000);
}

function has(findings, host, port, check) {
  return findings.find((f) => f.host_address === host && (port === null || f.port === port) && f.detection_method === `netscan:${check}`);
}

async function main() {
  for (const [k, v] of Object.entries({ SIQ_CA: CA, SIQ_SCANNER_BIN: BIN, SIQ_SCAN_RANGE: RANGE, SIQ_TLS_TARGET: TLS_T, SIQ_REDIS_TARGET: REDIS_T })) {
    if (!v) fail(`${k} is required`);
  }
  mkdirSync(OUT, { recursive: true });
  const admin = await login('pilot-admin@securityiq.dev');
  const approver = await login('pilot-approver@securityiq.dev');

  // 1. Approved range (config:write), audited.
  const r = await call('POST', `${NS}/ranges`, { token: admin, json: { cidr: RANGE, label: 'CI network-scan targets (docker network)' }, ok: [201, 409] });
  prove(`range ${RANGE} approved by pilot-admin (${r.status === 201 ? 'new' : 'already approved'})`);
  const bad = await call('POST', `${NS}/ranges`, { token: admin, json: { cidr: '0.0.0.0/0', label: 'everything' }, ok: [400] });
  if (bad.status !== 400) fail('0.0.0.0/0 accepted as a range');
  prove('a range covering every address is refused (400)');

  // 2. Scanner token and node.
  const scannerName = `ci-scanner-${Date.now()}`;
  const { data: tok } = await call('POST', `${NS}/scanners/tokens`, { token: admin, json: { name: scannerName } });
  startScanner(tok.token);
  const scanner = await until('the scanner to enrol, register and come online', 180, async () => {
    const { data } = await call('GET', `${NS}/scanners`, { token: admin });
    return (data.items ?? []).find((s) => s.status === 'active' && s.online && s.name === scannerName) ?? null;
  });
  prove(`scanner ${scanner.device_id} enrolled through the mTLS proxy with a single-use scanner token, registered (allow ${scanner.allow_ranges.join(', ')}) and is online`);

  // 3. Scope enforcement at request time.
  const out = await call('POST', `${NS}/jobs`, { token: admin, ok: [400], json: { scanner_id: scanner.device_id, targets: [OUTSIDE], profile: 'standard', reason: 'must be refused' } });
  if (!/outside/.test(JSON.stringify(out.data))) fail(`out-of-range refusal did not say why: ${JSON.stringify(out.data)}`);
  prove(`a job for ${OUTSIDE} (outside every approved range) is refused: ${out.data.detail}`);

  // 3b. CPE -> CVE: the offline NVD fixture (one synthetic CVE for redis 7.x)
  // is imported into the agent CVE matching's feed tables, which the
  // scanner's results are matched against.
  const CVE = `${API}/api/v1/vulnerability/cve`;
  const feeds0 = (await call('GET', `${CVE}/feeds`, { token: admin })).data;
  if (!feeds0.bundles.some((b) => b.name === 'netscan-fixture')) fail(`bundle netscan-fixture not offered: ${JSON.stringify(feeds0.bundles)}`);
  await call('POST', `${CVE}/feeds/import`, { token: admin, json: { bundle: 'netscan-fixture' }, ok: [202] });
  await until('the NVD fixture import', 120, async () => {
    const { data } = await call('GET', `${CVE}/feeds`, { token: admin });
    const nvd = data.feeds.find((f) => f.feed === 'nvd');
    return nvd?.last_success && /netscan-fixture/.test(nvd.last_success.source) ? nvd : null;
  });
  prove('offline NVD fixture (synthetic CVE-2026-990001, redis 7.0.0 to 99) imported into the CVE-matching feed tables');

  // 4. Start scan -> approval by another person.
  const { data: job } = await call('POST', `${NS}/jobs`, { token: admin, json: {
    scanner_id: scanner.device_id, targets: [TLS_T, REDIS_T], profile: 'standard', top_ports: 100,
    rate: { max_probes_per_second: 300, max_probes_per_host_per_second: 50, max_concurrency: 32 }, window_minutes: 30,
    reason: 'CI: standard scan of the docker test targets' } });
  if (job.status !== 'pending_approval') fail(`new job is ${job.status}`);
  const self = await call('POST', `${NS}/jobs/${job.id}/approve`, { token: admin, json: {}, ok: [403] });
  if (self.status !== 403) fail('the requester approved their own scan');
  await call('POST', `${NS}/jobs/${job.id}/approve`, { token: approver, json: { note: 'CI approval' } });
  prove(`scan ${job.id} requested by pilot-admin (scan:execute); self-approval refused (403); approved by pilot-approver`);

  // 5. The scanner runs it.
  const done = await waitJob(admin, job.id, 600);
  writeFileSync(join(OUT, 'job.json'), JSON.stringify(done, null, 2));
  const j = done.job;
  log(`job ${j.id}: ${j.status}, ${j.hosts_up} host(s) up, ${j.findings_count} finding(s), ${j.probe_count} probe(s)`);
  if (!j.dispatched_at || !j.acknowledged_at || !j.issued_at || !j.expires_at) fail('job lacks its dispatch record');
  prove(`the scanner pulled the signed job, verified it, ran it and reported '${j.status}': ${j.hosts_up} hosts up, ${j.findings_count} findings, ${j.probe_count} probes audited`);

  const f = done.findings;
  const expect = [
    [TLS_T, 443, 'tls.self_signed'], [TLS_T, 443, 'http.security_headers'], [TLS_T, 80, 'http.default_page'], [REDIS_T, 6379, 'redis.no_auth'],
  ];
  const missing = expect.filter(([h, p, c]) => !has(f, h, p, c));
  if (missing.length) fail(`expected findings missing: ${JSON.stringify(missing)}; got ${JSON.stringify(f.map((x) => [x.host_address, x.port, x.detection_method]))}`);
  prove(`expected findings present: ${expect.map(([h, p, c]) => `${c} on ${h}:${p}`).join(', ')}`);
  const cve = f.find((x) => x.host_address === REDIS_T && x.port === 6379 && x.cve === 'CVE-2026-990001');
  if (!cve || cve.finding_type !== 'vulnerability' || cve.severity !== 'critical' || !/^cpe:2\.3:a:redis:redis:7\./.test(cve.cpe ?? '')) {
    fail(`CPE -> CVE finding missing: ${JSON.stringify(f.filter((x) => x.host_address === REDIS_T))}`);
  }
  if (j.result_summary?.cve_matching !== 'matched') fail(`job summary: ${JSON.stringify(j.result_summary)}`);
  prove(`banner CPE ${cve.cpe} matched to ${cve.cve} (${cve.severity}) through the CVE-matching feed tables`);
  const hostRows = done.hosts.map((h) => h.address).sort();
  if (!hostRows.includes(TLS_T) || !hostRows.includes(REDIS_T)) fail(`hosts seen: ${hostRows}`);
  const tlsPorts = done.hosts.find((h) => h.address === TLS_T).ports;
  const nginx = tlsPorts.find((p) => p.port === 443);
  if (!nginx?.tls || !/^cpe:2\.3:a:f5:nginx:/.test(nginx.cpe ?? '')) fail(`nginx fingerprint: ${JSON.stringify(nginx)}`);
  prove(`service fingerprint: ${TLS_T}:443 ${nginx.product} ${nginx.version} (${nginx.cpe}), TLS`);
  if (done.findings.some((x) => x.host_address === OUTSIDE)) fail('a finding outside the range was stored');

  // 6. Probe audit log: the digest uploaded is the scanner's local log.
  const logPath = join(STATE, 'probes', `${j.id}.jsonl`);
  if (!existsSync(logPath)) fail(`probe log ${logPath} missing`);
  const raw = readFileSync(logPath);
  const digest = createHash('sha256').update(raw).digest('hex');
  const lines = raw.toString('utf8').trim().split('\n');
  if (digest !== j.probe_log_sha256 || lines.length !== j.probe_count) fail(`probe log ${digest}/${lines.length} vs job ${j.probe_log_sha256}/${j.probe_count}`);
  const outsideProbes = lines.map((l) => JSON.parse(l)).filter((p) => p.result === 'sent' && p.host !== TLS_T && p.host !== REDIS_T);
  if (outsideProbes.length) fail(`probes to other hosts: ${JSON.stringify(outsideProbes.slice(0, 3))}`);
  prove(`probe log ${logPath}: ${lines.length} probes, SHA-256 equals the uploaded digest, every probe to an approved target only`);

  // 7. Shared findings store and host view.
  const { data: vulns } = await call('GET', `${API}/api/v1/vulnerability`, { token: admin });
  const net = (vulns.items ?? []).filter((v) => v.sourceSystem === 'securityiq-netscan');
  if (net.length < expect.length) fail(`vulnerability list has ${net.length} network findings`);
  prove(`${net.length} network findings are in the shared findings store (GET /api/v1/vulnerability, source securityiq-netscan)`);
  const { data: hosts } = await call('GET', `${NS}/hosts`, { token: admin });
  const redisHost = (hosts.items ?? []).find((h) => h.address === REDIS_T);
  if (!redisHost || redisHost.high_findings < 1) fail(`host view: ${JSON.stringify(hosts.items)}`);
  const { data: hf } = await call('GET', `${NS}/hosts/${REDIS_T}/findings`, { token: admin });
  if (!hf.items.some((x) => x.detection_method === 'netscan:redis.no_auth' && x.severity === 'critical')) fail('findings by host lacks redis.no_auth');
  prove(`findings by host: ${REDIS_T} has ${redisHost.open_findings} open finding(s), ${redisHost.high_findings} critical/high`);

  // 8. A recurring schedule: approved once, then it runs its own job.
  const { data: sch } = await call('POST', `${NS}/schedules`, { token: admin, json: {
    name: 'CI recurring', scanner_id: scanner.device_id, targets: [TLS_T, REDIS_T], profile: 'tls-only', interval_hours: 24, window_minutes: 30 } });
  await call('POST', `${NS}/schedules/${sch.id}/approve`, { token: admin, json: {}, ok: [403] });
  await call('POST', `${NS}/schedules/${sch.id}/approve`, { token: approver, json: {} });
  const sj = await until('the schedule to create its job', 150, async () => {
    const { data } = await call('GET', `${NS}/jobs?limit=20`, { token: admin });
    return (data.items ?? []).find((x) => x.schedule_id === sch.id) ?? null;
  });
  if (sj.approval_ref !== `schedule:${sch.id}`) fail(`scheduled job approval_ref ${sj.approval_ref}`);
  const sdone = await waitJob(admin, sj.id, 300);
  if (!has(sdone.findings, TLS_T, 443, 'tls.self_signed')) fail('tls-only scheduled scan lost the self-signed finding');
  prove(`schedule approved once (self-approval refused); its job ${sj.id} (approval_ref schedule:…) ran the tls-only profile: ${sdone.job.status}`);
  await call('POST', `${NS}/schedules/${sch.id}/disable`, { token: admin, json: { note: 'CI done' } });

  // 9. Decision 15, lane vulnmgmt: deploy/local-pilot/ci/scope-vulnmgmt.mjs.
  await scopeVulnmgmtScanner({ call, until, prove, fail, admin, approver, API, scanner: scanner.device_id, TLS_T, REDIS_T });

  const summary = ['## Network scanner end to end', '', ...proven.map((p) => `- ${p}`), ''].join('\n');
  writeFileSync(join(OUT, 'summary.md'), summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  log(`all ${proven.length} checks proven`);
}

main().catch((err) => {
  console.error(`::error::${err.message}`);
  process.exit(1);
});
