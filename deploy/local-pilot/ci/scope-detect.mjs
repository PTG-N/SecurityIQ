// Decision 15, detect lane (docs/agent/scope/detect.md): every exists/build
// endpoint of the lane, called against the local pilot stack as the seeded
// pilot users, with the real Linux agent. Fails on 404, 5xx or a response
// that does not have the documented shape. Called from e2e.mjs.
//
// Proves end to end with the agent:
//   - SCAN_DEVICE quick scan (new command) runs on the agent and reports
//     per-root summaries; a custom scan covers an approved location only;
//   - the server file scanner (siq-filescan, the agent's own prevent engine)
//     flags the harmless SIQ_Test_Marker in an uploaded file;
//   - a live query from the catalogue returns the agent's own process;
//   - a telemetry profile is published, applied, reported in sync by the
//     agent's heartbeat, and rolled back;
//   - the device export is a ZIP with a manifest; the response lifecycle
//     routes reject, cancel and refuse to resolve a known outcome.
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MARKER = 'SIQ-TEST-MALWARE-MARKER-7F3A2C';

/** Minimal stored-ZIP reader (the export writes stored entries). */
function zipEntries(buf) {
  const out = [];
  let p = 0;
  while (p + 30 <= buf.length && buf.readUInt32LE(p) === 0x04034b50) {
    const size = buf.readUInt32LE(p + 18);
    const nlen = buf.readUInt16LE(p + 26);
    const xlen = buf.readUInt16LE(p + 28);
    const name = buf.subarray(p + 30, p + 30 + nlen).toString('ascii');
    const start = p + 30 + nlen + xlen;
    out.push({ name, data: buf.subarray(start, start + size) });
    p = start + size;
  }
  return out;
}

export async function scopeDetect({ call, until, prove, log, fail, admin, approver, dev, API, ADMIN, OUT }) {
  const V1 = `${API}/api/v1`;
  const ES = `${V1}/endpoint-security`;
  const DEV = `${V1}/endpoints/${encodeURIComponent(dev)}`;
  const results = [];
  const get = async (path, keys, { token = admin, ok = [200] } = {}) => {
    const { status, data } = await call('GET', path.startsWith('http') ? path : `${V1}${path}`, { token, ok });
    for (const k of keys) {
      if (data === null || typeof data !== 'object' || !(k in data)) fail(`GET ${path}: answer lacks "${k}": ${JSON.stringify(data).slice(0, 300)}`);
    }
    results.push({ method: 'GET', path, status });
    return data;
  };
  const post = async (path, json, { token = admin, ok = [200, 201] } = {}) => {
    const r = await call('POST', path.startsWith('http') ? path : `${V1}${path}`, { token, json, ok });
    results.push({ method: 'POST', path, status: r.status });
    return r;
  };
  const command = async (id, secs = 240, want = ['succeeded']) => until(`command ${id}`, secs, async () => {
    const { data } = await call('GET', `${ADMIN}/devices/${dev}/commands?limit=200`, { token: admin });
    const c = (data.items ?? []).find((x) => x.id === id);
    if (c && ['failed', 'rejected', 'unsupported', 'expired'].includes(c.status)) fail(`command ${c.type} ${id} ended ${c.status}: ${JSON.stringify(c.result)}`);
    return c && want.includes(c.status) ? c : null;
  }, 3000);

  // ── 1. Every GET of the lane answers with its documented shape ────────
  const ov = await get('/endpoint-security/av/overview', ['service', 'coverage', 'ruleSets', 'last7d', 'dataState']);
  if (ov.service.devicesEnrolled < 1 || ov.dataState !== 'LIVE') fail(`av overview without the agent: ${JSON.stringify(ov.service)}`);
  const avEps = await get('/endpoint-security/av/endpoints', ['items', 'dataState']);
  const me = avEps.items.find((d) => d.deviceId === dev);
  if (!me || !me.installed || !me.prevent) fail(`av endpoints: ${JSON.stringify(me)}`);
  const avDet = await get('/endpoint-security/av/detections', ['items']);
  await get('/endpoint-security/av/scans', ['items']);
  await get('/endpoint-security/malware', ['agent', 'server', 'dataState']);
  await get('/endpoint-security/malware/scan-config', ['locations', 'scanKinds', 'agentLimits', 'uploadLimits']);
  await get('/endpoint-security/malware/scans', ['items']);
  const mstatus = await get('/endpoint-security/malware/status', ['serverScanner', 'agentScanners']);
  await get('/endpoint-security/ngav', ['scanner', 'ioc', 'behavioural', 'gaps']);
  const ps = await get('/endpoint-security/protection-status', ['items', 'summary']);
  if (!ps.items.some((d) => d.deviceId === dev)) fail('protection-status lacks the device');
  await get('/endpoint-security/ransomware', ['monitoring', 'detections', 'posture', 'gaps']);
  await get('/endpoint-security/exploit-protection', ['scriptAndLolbin', 'attackSurfaceReduction', 'gaps']);
  const si = await get('/endpoint-security/sensor-integrity', ['items', 'summary']);
  if (!si.items.some((d) => d.deviceId === dev)) fail('sensor-integrity lacks the device');
  await get('/endpoint-security/overview', ['summary', 'capability', 'dataState']);
  await get('/endpoint-security/agents', ['byStatus']);
  await get('/endpoint-security/capability', ['edr', 'prevention', 'gaps']);
  await get('/endpoint-security/native-controls', ['items']);
  await get('/endpoint-security/response-capability', ['actions', 'executor']);
  await get(`/endpoint-security/endpoints/${encodeURIComponent(dev)}/process-tree`, ['tree', 'dataState']);
  const queries = await get('/endpoint-security/queries', ['items']);
  if (!queries.items.some((q) => q.id === 'processes')) fail('query catalogue lacks processes');
  await get('/endpoint-security/live-query', ['items']);
  await get('/endpoints', ['items']);
  await get(`/endpoints/${encodeURIComponent(dev)}`, ['endpoint', 'agent']);
  for (const [view, keys] of [['detections', ['items', 'correlatedAlerts']], ['events', ['items']], ['iocs', ['observed', 'threatIntelMatches']],
    ['malware', ['verdicts', 'quarantines']], ['mitre', ['techniques']], ['network', ['remotes', 'domains']], ['persistence', ['telemetry', 'inventoryChanges']],
    ['processes', ['running', 'postureSnapshot']], ['timeline', ['items']], ['users', ['users', 'authentication']],
    ['response-capabilities', ['items']], ['coverage', ['coverage', 'modules']], ['posture', ['security']], ['risk', ['assessed', 'drivers']],
    ['agent-jobs', ['items']], ['telemetry-profile', ['state']]]) {
    await get(`${DEV}/${view}`, keys);
  }
  const events = await get(`${DEV}/events?since=24h`, ['items']);
  if (!events.items.length) fail('the device has no agent events in the last 24 h');
  const cov = await get(`${DEV}/coverage`, ['coverage']);
  if (!(cov.coverage.healthy >= 3)) fail(`coverage: ${JSON.stringify(cov.coverage)}`);
  const caps = await get(`${DEV}/response-capabilities`, ['items']);
  if (!caps.items.find((i) => i.type === 'ISOLATE_ENDPOINT')?.enforceable) fail(`ISOLATE_ENDPOINT not enforceable: ${JSON.stringify(caps.items.find((i) => i.type === 'ISOLATE_ENDPOINT'))}`);
  await get('/telemetry-profiles/configs', ['items', 'activations']);
  await get('/telemetry-profiles/devices', ['items', 'summary']);
  await get('/response/actions', ['items']);
  await get('/response/catalogue', ['items']);
  prove(`detect lane: ${results.length} GET routes answered 200 with their documented shape on agent data (AV coverage ${ov.coverage.protectedDevices}/${ov.coverage.totalDevices}, `
    + `${events.items.length} agent events in 24 h, ${cov.coverage.healthy}/${cov.coverage.expected} modules healthy)`);

  // An agent detection resolves through the existing detection-context route.
  if (avDet.items.length) {
    const ctx = await get(`/endpoint-security/detections/${encodeURIComponent(avDet.items[0].detectionKey)}/context`, ['detection', 'window']);
    if (ctx.detection.origin !== 'agent') fail(`detection context origin ${ctx.detection.origin}`);
  }

  // ── 2. Status check, quick scan (SCAN_DEVICE), custom scan, cancel ────
  const { data: sc } = await post('/endpoint-security/av/status-checks', { deviceId: dev });
  await command(sc.commandId);
  const { data: quick } = await post('/endpoint-security/av/scans', { deviceId: dev, kind: 'quick', reason: 'local pilot CI: quick scan' });
  if (quick.commands[0]?.type !== 'SCAN_DEVICE' || quick.commands[0].params.scope !== 'quick') fail(`quick scan: ${JSON.stringify(quick.commands)}`);
  const quickCmd = await command(quick.commands[0].commandId, 600);
  const quickDone = await until('the quick scan summaries', 120, async () => {
    const { data } = await call('GET', `${ES}/av/scans/${quick.scanId}`, { token: admin });
    return data.status === 'completed' && data.totals?.roots >= 1 ? data : null;
  });
  await post('/endpoint-security/av/scans', { deviceId: dev, kind: 'custom', path: '/etc', reason: 'x' }, { ok: [400] });
  await post('/endpoint-security/av/locations', { locationId: 'ci-marker', label: 'CI marker folder', platform: 'linux', path: '/tmp/siq-marker' }, { ok: [201, 400] });
  await post('/endpoint-security/av/locations', { locationId: 'ci-unc', label: 'x', platform: 'windows', path: '\\\\fs\\share' }, { ok: [400] });
  await get('/endpoint-security/av/locations', ['items']);
  const { data: custom } = await post('/endpoint-security/av/scans', { deviceId: dev, kind: 'custom', locationIds: ['ci-marker'], reason: 'local pilot CI: custom scan' });
  await command(custom.commands[0].commandId, 300);
  const { data: second } = await post('/endpoint-security/av/scans', { deviceId: dev, kind: 'custom', locationIds: ['ci-marker'], reason: 'local pilot CI: cancel' });
  const cancel = await post(`/endpoint-security/av/scans/${second.scanId}/cancel`, { reason: 'local pilot CI' }, { ok: [200, 400] });
  log(`cancel of ${second.scanId}: HTTP ${cancel.status} (${cancel.status === 200 ? 'withdrawn before delivery' : 'already delivered: cannot be recalled'})`);
  await get(`/endpoint-security/av/scans/${quick.scanId}`, ['commands', 'summaries', 'files']);
  prove(`SCAN_DEVICE quick ${quickCmd.id}: the agent scanned ${quickDone.totals.roots} root(s), ${quickDone.totals.filesScanned} files `
    + `(${quickCmd.result?.detail ?? ''}); custom scan of the approved location only; a free path and a UNC location are refused; cancel answered ${cancel.status}`);

  // ── 3. Server-side malware scan of uploaded files (siq-filescan) ──────
  if (!mstatus.serverScanner.available) fail(`server scanner not available: ${mstatus.serverScanner.reason}`);
  const { data: up } = await post('/endpoint-security/malware/scans', { files: [
    { name: 'marker.txt', contentBase64: Buffer.from(`x ${MARKER} x`).toString('base64') },
    { name: 'clean.txt', contentBase64: Buffer.from('nothing to see').toString('base64') }] });
  const marker = up.files.find((f) => f.name === 'marker.txt');
  const clean = up.files.find((f) => f.name === 'clean.txt');
  if (up.status !== 'completed' || marker?.verdict !== 'malicious' || !marker.findings.some((f) => f.rule === 'SIQ_Test_Marker') || clean?.verdict !== 'clean') {
    fail(`upload scan: ${JSON.stringify(up).slice(0, 800)}`);
  }
  await get(`/endpoint-security/malware/scans/${up.runKey}`, ['files', 'summary']);
  const { data: dirScan } = await post('/endpoint-security/malware/scans', { deviceId: dev, locationId: 'ci-marker', reason: 'local pilot CI' });
  await command(dirScan.commands[0].commandId, 300);
  prove(`server file scanner (the agent's prevent engine) on uploads: marker.txt malicious (SIQ_Test_Marker, rule sets ${up.ruleSetVersions.join(', ')}), clean.txt clean; `
    + `approved-directory scan ${dirScan.scanId} ran on the agent`);

  // ── 4. Live query from the catalogue ──────────────────────────────────
  await post('/endpoint-security/live-query', { deviceId: dev, queryId: 'processes', sql: 'SELECT 1', reason: 'x' }, { ok: [400] });
  const { data: lq } = await post('/endpoint-security/live-query', { deviceId: dev, queryId: 'processes',
    filters: { name_contains: 'securityiq' }, reason: 'local pilot CI: live query' });
  const lqDone = await until('the live query result', 180, async () => {
    const { data } = await call('GET', `${ES}/live-query/${lq.runKey}`, { token: admin });
    if (['failed', 'expired'].includes(data.status)) fail(`live query ${data.status}: ${data.detail}`);
    return data.status === 'completed' ? data : null;
  });
  if (!(lqDone.matchedRows >= 1)) fail(`live query matched ${lqDone.matchedRows} of ${lqDone.rowCount}`);
  prove(`live query processes (filter name_contains=securityiq): ${lqDone.matchedRows} of ${lqDone.rowCount} rows; query text is refused`);

  // ── 5. Telemetry profile: publish, apply, in sync, roll back ──────────
  const devState = await get(`${DEV}/telemetry-profile`, ['state', 'targetPolicy']);
  await post('/telemetry-profiles/configs', { name: 'bad', document: { event_types: ['detection'] } }, { ok: [400] });
  const base = { enabled: true, event_types: ['process_start', 'process_exit', 'network_connect', 'network_listen', 'dns_query', 'logon', 'logoff', 'fim_change'],
    hash_processes: true, rate_limit: { events_per_second: 200, burst: 1000 } };
  const { data: v1 } = await post('/telemetry-profiles/configs', { name: 'pilot baseline', document: base });
  const { data: v2 } = await post('/telemetry-profiles/configs', { name: 'pilot plus file creates', document: { ...base, event_types: [...base.event_types, 'file_create'] } });
  if (!v2.integrity?.signatureValid) fail(`profile signature: ${JSON.stringify(v2.integrity)}`);
  await post('/telemetry-profiles/configs/' + v2.version + '/activate', { reason: 'x' }, { token: approver, ok: [403] });
  await post(`${DEV}/telemetry-profile/apply`, { version: v2.version, confirmGroup: true, reason: 'local pilot CI: apply profile' });
  const synced = await until('the device to apply profile v2', 300, async () => {
    const { data } = await call('GET', `${DEV}/telemetry-profile`, { token: admin });
    return data.state === 'in_sync' && data.activeProfile?.version === v2.version && (data.collecting ?? []).includes('file_create') ? data : null;
  }, 5000);
  const { data: rb } = await post(`/telemetry-profiles/configs/${v1.version}/activate`, { deviceGroup: devState.deviceGroup ?? null, reason: 'local pilot CI: roll back' });
  await until('the device to apply the rollback', 300, async () => {
    const { data } = await call('GET', `${DEV}/telemetry-profile`, { token: admin });
    return data.state === 'in_sync' && data.activeProfile?.version === v1.version ? data : null;
  }, 5000);
  const chk = await post(`${DEV}/telemetry-profile/check`, {});
  await get(`/telemetry-profiles/configs/${v1.version}`, ['document', 'integrity', 'activations']);
  prove(`telemetry profile v${v2.version} applied to ${dev} (policy ${synced.appliedPolicy.version}, heartbeat in sync, collecting file_create), `
    + `rolled back to v${v1.version} (policy ${rb.policyVersion}) and in sync again; check sent ${chk.data.commandId}; the approver cannot activate (403)`);

  // ── 6. Agent jobs, export ─────────────────────────────────────────────
  await post(`${DEV}/agent-jobs`, { type: 'ISOLATE_ENDPOINT', reason: 'x' }, { ok: [400] });
  const { data: job } = await post(`${DEV}/agent-jobs`, { type: 'RUN_APPROVED_QUERY', params: { queryId: 'listening_ports' }, reason: 'local pilot CI' });
  await command(job.jobId);
  const res = await fetch(`${DEV}/export?since=24h`, { headers: { Authorization: `Bearer ${admin}` } });
  if (res.status !== 200 || res.headers.get('content-type') !== 'application/zip') fail(`export: HTTP ${res.status} ${res.headers.get('content-type')}`);
  const zip = Buffer.from(await res.arrayBuffer());
  const entries = zipEntries(zip);
  const manifest = JSON.parse(entries.find((e) => e.name === 'manifest.json')?.data.toString('utf8') ?? 'null');
  if (!manifest || manifest.deviceId !== dev || !entries.some((e) => e.name === 'events.ndjson') || !(manifest.events > 0)) fail(`export manifest: ${JSON.stringify(manifest)}`);
  writeFileSync(join(OUT, 'device-export.zip'), zip);
  results.push({ method: 'GET', path: '/endpoints/:deviceId/export', status: 200 });
  prove(`read-only agent job ${job.jobId} succeeded (a response action is refused as a job); export ZIP ${zip.length} bytes, ${manifest.events} events, ${entries.length} files`);

  // ── 7. Response lifecycle ─────────────────────────────────────────────
  const sha = 'ab'.repeat(32);
  const { data: a1 } = await post('/response/actions', { actionType: 'BLOCK_HASH', targetType: 'endpoint', targetId: dev, parameters: { sha256: sha } });
  await get(`/response/actions/${a1.actionKey}/preflight`, ['decision']);
  await post(`/response/actions/${a1.actionKey}/reject`, { reason: 'self' }, { ok: [403] });
  const { data: rej } = await post(`/response/actions/${a1.actionKey}/reject`, { reason: 'local pilot CI: not justified' }, { token: approver });
  if (rej.status !== 'rejected') fail(`reject: ${JSON.stringify(rej)}`);
  const { data: a2 } = await post('/response/actions', { actionType: 'BLOCK_HASH', targetType: 'endpoint', targetId: dev, parameters: { sha256: sha } });
  await post(`/response/actions/${a2.actionKey}/approve`, {}, { token: approver });
  const { data: can } = await post(`/response/actions/${a2.actionKey}/cancel`, { reason: 'local pilot CI: no longer needed' });
  if (can.status !== 'cancelled') fail(`cancel: ${JSON.stringify(can)}`);
  // A cancelled action can be neither approved nor executed again.
  await post(`/response/actions/${a2.actionKey}/execute`, {}, { ok: [400] });
  await post(`/response/actions/${a2.actionKey}/approve`, {}, { token: approver, ok: [400] });
  const { data: actions } = await call('GET', `${V1}/response/actions`, { token: admin });
  const done = (actions.items ?? []).find((x) => x.targetId === dev && x.status === 'completed');
  if (done) {
    await get(`/response/actions/${done.actionKey}/dispatch`, ['unknown', 'why']);
    await post(`/response/actions/${done.actionKey}/dispatch/resolve`, { outcome: 'took_effect', reason: 'x' }, { token: approver, ok: [400, 403] });
  }
  prove(`response lifecycle: ${a1.actionKey} rejected by the approver (self-reject 403), ${a2.actionKey} cancelled after approval; `
    + `${done ? `resolving known outcome ${done.actionKey} is refused` : 'no completed action to test resolve'}`);

  // ── 8. Agent ingest routes: device authentication, never open ─────────
  const tel = await fetch(`${V1}/agent/telemetry`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ device_id: dev, schema_version: '2.7.0', events: [] }) });
  if (tel.status !== 401) fail(`unauthenticated agent/telemetry answered ${tel.status}`);
  const enrol = await fetch(`${V1}/agent/enrol`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrolment_token: 'not-the-token', device_id: dev, public_key: 'x', hostname: 'x', platform: 'linux', agent_version: '0' }) });
  if (![400, 403].includes(enrol.status)) fail(`agent/enrol with a wrong token answered ${enrol.status}`);
  const st = await fetch(`${V1}/agent/status/${encodeURIComponent(dev)}`);
  if (st.status !== 403) fail(`unsigned agent/status answered ${st.status}`);
  const rep = await fetch(`${V1}/agent/report`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  if (rep.status !== 410) fail(`agent/report answered ${rep.status} (expected 410 Gone while INGEST_V1_AGENT_REPORT_ENABLED is off)`);
  results.push({ method: 'POST', path: '/agent/telemetry', status: tel.status }, { method: 'POST', path: '/agent/enrol', status: enrol.status },
    { method: 'GET', path: '/agent/status/:deviceId', status: st.status }, { method: 'POST', path: '/agent/report', status: rep.status });
  prove(`agent ingest: telemetry without device authentication 401, enrol with a wrong token ${enrol.status}, unsigned status ${st.status}, v1 report 410`);

  const bad = results.filter((r) => r.status === 404 || r.status >= 500);
  if (bad.length) fail(`detect routes answered 404/5xx: ${JSON.stringify(bad)}`);
  writeFileSync(join(OUT, 'scope-detect.json'), JSON.stringify({ routes: results, quick: quickDone.totals, liveQuery: { matched: lqDone.matchedRows },
    profile: { applied: v2.version, rolledBackTo: v1.version } }, null, 2));
  prove(`detect lane: ${results.length} calls, none 404 or 5xx`);
}
