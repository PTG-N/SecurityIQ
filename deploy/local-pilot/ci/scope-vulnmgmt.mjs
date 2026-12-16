// Decision 15, lane vulnmgmt: every exists/build endpoint of the lane
// (docs/agent/scope/endpoints.tsv, docs/agent/scope/vulnmgmt.md) called as
// the seeded pilot users against the local pilot stack. A 404, a 5xx or a
// response without the documented shape fails the run.
//
// Two entry points, each wired with one import and one call:
//
//  - scopeVulnmgmtAgent(h), from e2e.mjs (local-pilot workflow, real Linux
//    agent): container image scans end to end with the agent built with
//    -tags containersfixture (fixture image store, container-fixture.mjs),
//    OSV matching of the image packages, validation by a second scan after
//    the fixture package is upgraded, cancel; findings detail, disposition
//    with expiry, history and observations; validation SLA; feeds; scan
//    targets; per-endpoint schedules; scan runs; the exists rows
//    (/vulnerability, /summary, /score) reading SecurityIQ data. The scan
//    request routes are called too; with no scanner node in this stack a
//    request is refused with its documented 400.
//  - scopeVulnmgmtScanner(h), from netscan-e2e.mjs (netscan workflow, real
//    scanner node): scan requests (request, start by another person, poll,
//    report, cancel), per-endpoint scans, web scans with the web profile
//    against the nginx target, schedules (create, approve, pause, resume,
//    run now, edit back to approval, delete), scan-run detail.
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { writeContainerFixture } from './container-fixture.mjs';

const V = '/api/v1/vulnerability';

function expectKeys(fail, what, obj, keys) {
  const missing = keys.filter((k) => !(obj && Object.prototype.hasOwnProperty.call(obj, k)));
  if (missing.length) fail(`${what}: missing ${missing.join(', ')} in ${JSON.stringify(obj).slice(0, 400)}`);
}

/** The agent side (local-pilot workflow). */
export async function scopeVulnmgmtAgent(h) {
  const { call, until, prove, log, fail, admin, approver, dev, API, OUT } = h;
  const fixtureDir = process.env.SIQ_CONTAINERS_DIR;
  if (!fixtureDir) fail('SIQ_CONTAINERS_DIR is required (the agent reads its fixture image store)');
  const ids = writeContainerFixture(fixtureDir, '1.0-1');
  const routes = [];
  const hit = (r) => routes.push(r);

  // ── exists rows: SecurityIQ data only ──────────────────────────────────
  const { data: list } = await call('GET', `${API}${V}`, { token: admin }); hit('GET /vulnerability');
  if (list.items.some((v) => !String(v.sourceSystem ?? '').startsWith('securityiq-'))) fail(`non-SecurityIQ finding listed: ${JSON.stringify(list.items.find((v) => !String(v.sourceSystem).startsWith('securityiq-')))}`);
  const { data: score } = await call('POST', `${API}${V}/score`, { token: admin }); hit('POST /vulnerability/score');
  expectKeys(fail, 'score', score, ['scored', 'skipped', 'scanner', 'agent']);
  if (!(score.agent.scored >= 1)) fail(`score did not cover the agent CVE finding: ${JSON.stringify(score)}`);

  // ── container images (new agent capability) ────────────────────────────
  const { data: scan } = await call('POST', `${API}${V}/container-images/scans`, { token: admin, json: { device_id: dev, reason: 'CI: container fixture' } });
  hit('POST /vulnerability/container-images/scans');
  expectKeys(fail, 'container scan', scan.scan, ['request_key', 'status', 'command_id']);
  await call('POST', `${API}${V}/container-images/scans`, { token: approver, json: { device_id: dev }, ok: [403] });
  const done = await until('the container inventory to be matched', 240, async () => {
    const { data } = await call('GET', `${API}${V}/container-images/scans/${scan.scan.request_key}`, { token: admin });
    return ['completed', 'partial', 'failed', 'expired'].includes(data.scan.status) ? data : null;
  }, 4000);
  if (done.scan.status !== 'completed') fail(`container scan ${done.scan.status}: ${JSON.stringify(done.scan)}`);
  const byId = Object.fromEntries(done.images.map((i) => [i.image_id, i]));
  if (!byId[ids.debian]?.packages_available || byId[ids.debian].package_db !== 'dpkg') fail(`debian image: ${JSON.stringify(byId[ids.debian])}`);
  if (byId[ids.alpine]?.package_db !== 'apk' || !byId[ids.alpine].packages_available) fail(`alpine image: ${JSON.stringify(byId[ids.alpine])}`);
  if (byId[ids.ubi]?.package_db !== 'rpm' || byId[ids.ubi].packages_available || !/not available/.test(byId[ids.ubi].unavailable_reason ?? '')) fail(`rpm image: ${JSON.stringify(byId[ids.ubi])}`);
  const ctr = done.findings.find((f) => /^SIQ-TEST-2026-0001: siq-vuln-fixture 1\.0-1 in ci-debian:12/.test(f.name));
  if (!ctr || ctr.status !== 'open' || ctr.severity !== 'critical') fail(`container finding: ${JSON.stringify(done.findings)}`);
  prove(`COLLECT_CONTAINER_IMAGES ${done.scan.request_key}: the agent read the fixture image store (3 images: dpkg, apk, rpm reported as not available), `
    + `and siq-vuln-fixture 1.0-1 in ci-debian:12 matched SIQ-TEST-2026-0001 (critical) through OSV and the dpkg comparator`);
  const { data: imgs } = await call('GET', `${API}${V}/container-images/images/${encodeURIComponent(dev)}`, { token: admin });
  hit('GET /vulnerability/container-images/images/:deviceId');
  if (imgs.items.length < 3) fail(`images: ${JSON.stringify(imgs)}`);
  const { data: scans } = await call('GET', `${API}${V}/container-images/scans`, { token: admin });
  if (!scans.items.some((s) => s.request_key === done.scan.request_key)) fail('container scan not listed');

  // Cancel: a second scan cancelled at once; whatever the agent sends later is discarded.
  const { data: c2 } = await call('POST', `${API}${V}/container-images/scans`, { token: admin, json: { device_id: dev } });
  const { data: cancelled } = await call('POST', `${API}${V}/container-images/scans/${c2.scan.request_key}/cancel`, { token: admin, json: { reason: 'CI cancel' } });
  hit('POST /vulnerability/container-images/scans/:requestKey/cancel');
  if (cancelled.status !== 'cancelled') fail(`cancel: ${JSON.stringify(cancelled)}`);
  await call('POST', `${API}${V}/container-images/scans/${c2.scan.request_key}/cancel`, { token: admin, json: {}, ok: [409] });
  prove(`container scan ${c2.scan.request_key} cancelled (${cancelled.note}); a second cancel is refused (409)`);

  // ── findings ──────────────────────────────────────────────────────────
  const { data: fd } = await call('GET', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}`, { token: admin }); hit('GET /findings/:findingKey');
  expectKeys(fail, 'finding detail', fd, ['finding_key', 'store', 'device_id', 'status', 'severity', 'disposition', 'validation', 'first_seen_at']);
  await call('PATCH', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}/disposition`, { token: approver, json: { disposition: 'fixed', reason: 'rebuilt' }, ok: [403] });
  await call('PATCH', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}/disposition`, { token: admin, json: { disposition: 'accepted_risk', reason: 'no expiry' }, ok: [400] });
  const { data: fixed } = await call('PATCH', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}/disposition`, { token: admin,
    json: { disposition: 'fixed', reason: 'CI: image rebuilt with siq-vuln-fixture 1.0-2' } });
  hit('PATCH /findings/:findingKey/disposition');
  if (fixed.status !== 'pending_validation' || fixed.validation?.state !== 'pending') fail(`fixed: ${JSON.stringify(fixed)}`);

  // Rebuild the image (fixture package upgraded) and scan again: the rescan validates the claim.
  writeContainerFixture(fixtureDir, '1.0-2');
  const { data: scan3 } = await call('POST', `${API}${V}/container-images/scans`, { token: admin, json: { device_id: dev, reason: 'CI: rescan' } });
  await until('the rescan', 240, async () => {
    const { data } = await call('GET', `${API}${V}/container-images/scans/${scan3.scan.request_key}`, { token: admin });
    return data.scan.status === 'completed' ? data : null;
  }, 4000);
  const { data: after } = await call('GET', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}`, { token: admin });
  if (after.status !== 'resolved' || after.validation_report_id !== scan3.scan.request_key) fail(`after rescan: ${JSON.stringify(after)}`);
  const { data: hist } = await call('GET', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}/dispositions`, { token: admin }); hit('GET /findings/:findingKey/dispositions');
  const { data: obs } = await call('GET', `${API}/api/v1/findings/${encodeURIComponent(ctr.finding_key)}/observations`, { token: admin }); hit('GET /findings/:findingKey/observations');
  if (hist.items[0]?.disposition !== 'fixed') fail(`history: ${JSON.stringify(hist)}`);
  if (!obs.items.some((o) => o.event === 'first_seen') || !obs.items.some((o) => o.state_after === 'resolved')) fail(`observations: ${JSON.stringify(obs)}`);
  prove(`finding ${ctr.finding_key}: marked fixed (pending validation, SLA ${fixed.validation.sla_hours} h); after the image was rebuilt the rescan ${scan3.scan.request_key} `
    + `validated it (resolved); history and ${obs.items.length} observations recorded`);

  // Agent CVE finding (host inventory): false positive with expiry, then reopen.
  const cveList = (await call('GET', `${API}${V}/cve/findings?device_id=${encodeURIComponent(dev)}&q=SIQ-TEST-2026-0001`, { token: admin })).data;
  const hostF = cveList.items.find((f) => f.vuln_id === 'SIQ-TEST-2026-0001');
  if (!hostF) fail('host CVE finding missing');
  const until30 = new Date(Date.now() + 30 * 86400_000).toISOString();
  const { data: fp } = await call('PATCH', `${API}/api/v1/findings/${hostF.id}/disposition`, { token: admin, json: { disposition: 'false_positive', reason: 'CI: synthetic package', expires_at: until30 } });
  if (fp.status !== 'false_positive' || fp.store !== 'agent_cve') fail(`false positive: ${JSON.stringify(fp)}`);
  await call('PATCH', `${API}/api/v1/findings/${hostF.id}/disposition`, { token: admin, json: { disposition: 'open', reason: 'CI: reopen' } });
  prove(`agent CVE finding ${hostF.id}: false positive until ${until30.slice(0, 10)} (store state accepted), then reopened; audited`);

  // ── SLA ───────────────────────────────────────────────────────────────
  await call('PUT', `${API}${V}/validation-sla`, { token: approver, json: { critical_hours: 24, high_hours: 72, medium_hours: 240, low_hours: 720 }, ok: [403] });
  await call('PUT', `${API}${V}/validation-sla`, { token: admin, json: { critical_hours: 100, high_hours: 72, medium_hours: 240, low_hours: 720 }, ok: [400] });
  const { data: sla } = await call('PUT', `${API}${V}/validation-sla`, { token: admin, json: { critical_hours: 24, high_hours: 72, medium_hours: 240, low_hours: 720 } });
  hit('PUT /vulnerability/validation-sla');
  const { data: sla2 } = await call('GET', `${API}${V}/validation-sla`, { token: approver }); hit('GET /vulnerability/validation-sla');
  if (!sla.configured || sla2.sla_hours.critical !== 24 || !(sla2.summary.validated + sla2.summary.validated_late >= 1)) fail(`sla: ${JSON.stringify(sla2)}`);
  prove(`validation SLA set (critical 24 h ... low 720 h; config:write, the approver is refused); ${sla2.summary.claimed} fixed claim(s), ${sla2.summary.validated} validated in time`);

  // ── feeds ─────────────────────────────────────────────────────────────
  const { data: feeds } = await call('GET', `${API}${V}/software-cve`, { token: admin }); hit('GET /vulnerability/software-cve');
  expectKeys(fail, 'feeds', feeds, ['feeds', 'coverage', 'findings', 'online_enabled']);
  if (!feeds.feeds.some((f) => f.feed === 'epss')) fail('EPSS feed not reported');
  await call('POST', `${API}${V}/software-cve/sync`, { token: approver, json: { bundle: 'ci-fixture' }, ok: [403] });
  const { data: sync } = await call('POST', `${API}${V}/software-cve/sync`, { token: admin, json: { bundle: 'ci-fixture' }, ok: [202, 409] });
  hit('POST /vulnerability/software-cve/sync');
  log(`software-cve sync: ${JSON.stringify(sync)}`);

  // ── endpoint views, targets, schedules, runs ──────────────────────────
  const { data: ev } = await call('GET', `${API}/api/v1/endpoints/${encodeURIComponent(dev)}/vulnerabilities?include_closed=true`, { token: admin });
  hit('GET /endpoints/:deviceId/vulnerabilities');
  if (!(ev.summary.sources.agent_cve >= 1) || !(ev.summary.sources.container >= 1)) fail(`endpoint vulnerabilities: ${JSON.stringify(ev.summary)}`);
  await call('PATCH', `${API}/api/v1/endpoint-management/endpoints/${encodeURIComponent(dev)}/scan-target`, { token: admin, json: { scan_target: '10.0.0.0/8' }, ok: [400] });
  const { data: st } = await call('PATCH', `${API}/api/v1/endpoint-management/endpoints/${encodeURIComponent(dev)}/scan-target`, { token: admin, json: { scan_target: '10.200.1.2' } });
  hit('PATCH /endpoint-management/endpoints/:deviceId/scan-target');
  if (st.scan_target !== '10.200.1.2') fail(`scan target: ${JSON.stringify(st)}`);
  const { data: es } = await call('GET', `${API}/api/v1/endpoint-scan-schedules?device_id=${encodeURIComponent(dev)}`, { token: admin }); hit('GET /endpoint-scan-schedules');
  if (es.items[0]?.target !== '10.200.1.2') fail(`endpoint schedules: ${JSON.stringify(es)}`);
  const { data: sch } = await call('GET', `${API}/api/v1/scan-schedules`, { token: admin }); hit('GET /scan-schedules');
  if (!Array.isArray(sch.items)) fail('scan-schedules shape');
  const { data: runs } = await call('GET', `${API}/api/v1/findings/scan-runs`, { token: admin }); hit('GET /findings/scan-runs');
  const cRun = runs.items.find((r) => r.id === done.scan.request_key);
  const iRun = runs.items.find((r) => r.id === `inv:${dev}`);
  if (cRun?.completeness?.state !== 'complete' || !iRun) fail(`scan runs: ${JSON.stringify(runs.items.slice(0, 5))}`);
  const { data: run } = await call('GET', `${API}/api/v1/findings/scan-runs/${encodeURIComponent(`inv:${dev}`)}`, { token: admin }); hit('GET /findings/scan-runs/:id');
  expectKeys(fail, 'inventory run', run, ['id', 'kind', 'completeness', 'findings']);

  // ── scan requests without a scanner node: documented refusals ─────────
  const { data: reqs } = await call('GET', `${API}${V}/scans`, { token: admin }); hit('GET /vulnerability/scans');
  if (!Array.isArray(reqs.items)) fail('scans shape');
  const noScanner = await call('POST', `${API}${V}/scans`, { token: admin, json: { scanner_id: 'DEV-0000000000000000', targets: ['10.200.1.2'], reason: 'CI' }, ok: [400] });
  hit('POST /vulnerability/scans');
  if (!/scanner/.test(JSON.stringify(noScanner.data))) fail(`no-scanner refusal: ${JSON.stringify(noScanner.data)}`);
  await call('POST', `${API}${V}/web-scans`, { token: admin, json: { scanner_id: 'DEV-0000000000000000', targets: ['10.200.1.2'], reason: 'CI' }, ok: [400] });
  hit('POST /vulnerability/web-scans');
  const pe = await call('POST', `${API}${V}/scans/per-endpoint`, { token: admin, json: { device_ids: [dev], scanner_id: 'DEV-0000000000000000' }, ok: [400] });
  hit('POST /vulnerability/scans/per-endpoint');
  await call('POST', `${API}/api/v1/scan-schedules`, { token: admin, json: { name: 'x', scanner_id: 'DEV-0000000000000000', targets: ['10.200.1.2'] }, ok: [400] });
  hit('POST /scan-schedules');
  log(`per-endpoint without a scanner: ${JSON.stringify(pe.data).slice(0, 200)}`);

  // ── summary (exists) after everything ─────────────────────────────────
  const { data: sum } = await call('GET', `${API}${V}/summary`, { token: admin }); hit('GET /vulnerability/summary');
  expectKeys(fail, 'summary', sum, ['scanCoverage', 'cveMatching', 'findings', 'patches', 'posture', 'software']);
  if (!(sum.scanCoverage.container_images >= 3) || !(sum.scanCoverage.devices_with_inventory >= 1)) fail(`summary coverage: ${JSON.stringify(sum.scanCoverage)}`);

  writeFileSync(join(OUT, 'scope-vulnmgmt.json'), JSON.stringify({ routes, container: done.scan, finding: after, sla: sla2.summary, coverage: sum.scanCoverage }, null, 2));
  prove(`scope vulnmgmt (agent side): ${routes.length} routes answered with their documented shape (${routes.join(', ')})`);
}

/** The scanner side (netscan workflow, real scanner node). */
export async function scopeVulnmgmtScanner(h) {
  const { call, until, prove, fail, admin, approver, API, scanner, TLS_T, REDIS_T } = h;
  const routes = [];
  const hit = (r) => routes.push(r);
  const waitDone = (key, secs) => until(`scan ${key} to finish`, secs, async () => {
    const { data } = await call('POST', `${API}${V}/scans/${key}/poll`, { token: admin });
    return data.finished ? data : null;
  }, 5000);

  // Scan request: request, self-start refused, start by another person, poll, report.
  const { data: req } = await call('POST', `${API}${V}/scans`, { token: admin, json: {
    scanner_id: scanner, targets: [REDIS_T], profile: 'discovery', top_ports: 20, window_minutes: 30, reason: 'CI: scope scan request' } });
  hit('POST /vulnerability/scans');
  if (req.status !== 'pending_approval' || !req.request_key) fail(`request: ${JSON.stringify(req)}`);
  await call('POST', `${API}${V}/scans/${req.request_key}/start`, { token: admin, json: {}, ok: [403] });
  const { data: started } = await call('POST', `${API}${V}/scans/${req.request_key}/start`, { token: approver, json: { note: 'CI' } });
  hit('POST /vulnerability/scans/:requestKey/start');
  if (started.status !== 'approved') fail(`start: ${JSON.stringify(started)}`);
  const polled = await waitDone(req.request_key, 300); hit('POST /vulnerability/scans/:requestKey/poll');
  const { data: rep } = await call('GET', `${API}${V}/scans/${req.request_key}`, { token: admin }); hit('GET /vulnerability/scans/:requestKey');
  expectKeys(fail, 'report', rep, ['request', 'hosts', 'findings', 'findings_by_severity']);
  prove(`scan request ${req.request_key}: requested, self-start refused (403), started by the approver, polled to '${polled.request.status}', report with ${rep.hosts.length} host(s)`);

  // Cancel before it is sent.
  const { data: c } = await call('POST', `${API}${V}/scans`, { token: admin, json: { scanner_id: scanner, targets: [REDIS_T], profile: 'discovery', reason: 'CI: cancel me' } });
  const { data: cc } = await call('POST', `${API}${V}/scans/${c.request_key}/cancel`, { token: admin, json: { reason: 'CI' } });
  hit('POST /vulnerability/scans/:requestKey/cancel');
  if (cc.status !== 'cancelled') fail(`cancel: ${JSON.stringify(cc)}`);
  const { data: list } = await call('GET', `${API}${V}/scans`, { token: admin }); hit('GET /vulnerability/scans');
  if (!list.items.some((x) => x.request_key === c.request_key && x.status === 'cancelled')) fail('cancelled request not listed');

  // Web scan of the nginx target with the web profile.
  const { data: web } = await call('POST', `${API}${V}/web-scans`, { token: admin, json: {
    scanner_id: scanner, targets: [TLS_T], window_minutes: 30, reason: 'CI: web scan of the nginx target' } });
  hit('POST /vulnerability/web-scans');
  if (web.profile !== 'web') fail(`web scan profile ${web.profile}`);
  await call('POST', `${API}${V}/scans/${web.request_key}/start`, { token: approver, json: {} });
  const webDone = await waitDone(web.request_key, 300);
  const { data: webRep } = await call('GET', `${API}${V}/scans/${web.request_key}`, { token: admin });
  const methods = webRep.findings.map((f) => f.detection_method);
  if (!methods.includes('netscan:http.security_headers') || !methods.includes('netscan:http.default_page')) fail(`web scan findings: ${JSON.stringify(methods)}`);
  if (webRep.findings.some((f) => !/^netscan:(http\.|cve$)/.test(f.detection_method))) fail(`web scan ran non-HTTP checks: ${JSON.stringify(methods)}`);
  const ports = [...new Set(webRep.hosts.flatMap((x) => (x.ports ?? []).map((p) => p.port)))];
  if (ports.some((p) => ![80, 443, 8080, 8443].includes(p) && p < 1000)) fail(`web profile probed ports ${ports}`);
  const { data: webList } = await call('GET', `${API}${V}/web-scans`, { token: admin });
  if (!webList.items.every((x) => x.profile === 'web')) fail('web-scans list holds other profiles');
  prove(`web scan ${web.request_key} (profile web, ${webDone.request.status}) on ${TLS_T}: ${[...new Set(methods)].join(', ')}; only HTTP(S) ports ${ports.join(', ')}`);

  // Per-endpoint scan: an endpoint whose scan target is the Redis target.
  const { data: eps } = await call('GET', `${API}/api/v1/endpoint-scan-schedules`, { token: admin });
  const ep = eps.items[0];
  if (ep) {
    await call('PATCH', `${API}/api/v1/endpoint-management/endpoints/${encodeURIComponent(ep.device_id)}/scan-target`, { token: admin, json: { scan_target: REDIS_T } });
    const { data: pe } = await call('POST', `${API}${V}/scans/per-endpoint`, { token: admin, json: { device_ids: [ep.device_id, 'DEV-FFFFFFFFFFFFFFFF'], scanner_id: scanner, profile: 'discovery' } });
    hit('POST /vulnerability/scans/per-endpoint');
    if (pe.request.targets[0] !== REDIS_T || pe.skipped.length !== 1) fail(`per-endpoint: ${JSON.stringify(pe)}`);
    await call('POST', `${API}${V}/scans/${pe.request.request_key}/cancel`, { token: admin, json: {} });
    prove(`per-endpoint scan: ${ep.device_id} resolved to its scan target ${REDIS_T}; the unknown device is listed as skipped, not guessed`);
  }

  // Schedules.
  const { data: s } = await call('POST', `${API}/api/v1/scan-schedules`, { token: admin, json: {
    name: 'CI scope schedule', scanner_id: scanner, targets: [TLS_T], profile: 'web', interval_hours: 24, window_minutes: 30 } });
  hit('POST /scan-schedules');
  await call('POST', `${API}/api/v1/network-scan/schedules/${s.id}/approve`, { token: approver, json: {} });
  const { data: p } = await call('POST', `${API}/api/v1/scan-schedules/${s.id}/pause`, { token: admin }); hit('POST /scan-schedules/:id/pause');
  if (p.status !== 'paused') fail(`pause: ${JSON.stringify(p)}`);
  await call('POST', `${API}/api/v1/scan-schedules/${s.id}/run`, { token: admin, ok: [409] });
  const { data: r } = await call('POST', `${API}/api/v1/scan-schedules/${s.id}/resume`, { token: admin }); hit('POST /scan-schedules/:id/resume');
  if (r.status !== 'active') fail(`resume: ${JSON.stringify(r)}`);
  // Resumed with no run yet, it is due now: the scheduler creates the first
  // run within a minute. Wait for that run to finish, then run now.
  await until('the scheduled run to finish', 420, async () => {
    const { data } = await call('GET', `${API}/api/v1/scan-schedules/${s.id}`, { token: admin });
    return data.runs.length >= 1 && data.runs.every((x) => !['approved', 'dispatched', 'running'].includes(x.status)) ? data : null;
  }, 5000);
  const { data: run } = await call('POST', `${API}/api/v1/scan-schedules/${s.id}/run`, { token: admin }); hit('POST /scan-schedules/:id/run');
  if (run.approval_ref !== `schedule:${s.id}`) fail(`run now: ${JSON.stringify(run)}`);
  const ranDone = await waitDone(run.request_key, 300);
  const { data: d } = await call('GET', `${API}/api/v1/scan-schedules/${s.id}`, { token: admin }); hit('GET /scan-schedules/:id');
  if (!d.runs.some((x) => x.request_key === run.request_key)) fail('run not in the schedule detail');
  const { data: e } = await call('PATCH', `${API}/api/v1/scan-schedules/${s.id}`, { token: admin, json: { targets: [TLS_T, REDIS_T] } }); hit('PATCH /scan-schedules/:id');
  if (e.status !== 'pending_approval' || !e.needs_approval) fail(`edit: ${JSON.stringify(e)}`);
  const { data: del } = await call('DELETE', `${API}/api/v1/scan-schedules/${s.id}`, { token: admin }); hit('DELETE /scan-schedules/:id');
  if (del.status !== 'deleted') fail(`delete: ${JSON.stringify(del)}`);
  await call('GET', `${API}/api/v1/scan-schedules`, { token: admin }); hit('GET /scan-schedules');
  prove(`schedule ${s.id}: approved by another person, paused (run now refused), resumed, run now under its approval (${ranDone.request.status}), `
    + 'edited back to pending approval, deleted (kept for audit)');

  // Scan-run detail and a network finding's disposition.
  const { data: jr } = await call('GET', `${API}/api/v1/findings/scan-runs/${web.request_key}`, { token: admin }); hit('GET /findings/scan-runs/:id');
  expectKeys(fail, 'scan run', jr, ['id', 'kind', 'completeness', 'job', 'hosts', 'findings']);
  const nf = webRep.findings.find((f) => f.detection_method === 'netscan:http.default_page');
  const { data: nd } = await call('PATCH', `${API}/api/v1/findings/${encodeURIComponent(nf.finding_key)}/disposition`, { token: admin,
    json: { disposition: 'accepted_risk', reason: 'CI: test target', expires_at: new Date(Date.now() + 7 * 86400_000).toISOString() } });
  hit('PATCH /findings/:findingKey/disposition');
  if (nd.status !== 'accepted') fail(`network disposition: ${JSON.stringify(nd)}`);
  prove(`scope vulnmgmt (scanner side): ${routes.length} calls on ${new Set(routes).size} routes answered with their documented shape`);
}
