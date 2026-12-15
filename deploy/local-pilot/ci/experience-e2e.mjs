// Digital experience monitoring end to end (decision 14, batch D1;
// docs/agent/EXPERIENCE.md), called from e2e.mjs against the real Linux agent
// in the namespace SIQ_NETNS.
//
// Proves, through the same admin APIs the console uses:
//   1. the experience section is published for the device group only with
//      config:write (the approver is refused), and a non-https target is
//      refused before anything is signed;
//   2. the agent reports experience_sample aggregates and experience_probe
//      results for a test https target (its CA comes from the signed policy,
//      verification on) and the server shows a score with its components;
//   3. only documented keys are stored, and the probe URL's path and query
//      never reach the server;
//   4. a target routed through the access module goes through its loopback
//      proxy (via access_gateway), and its refusal is reported as such;
//   5. a degraded target (HTTP 503) raises a probe_degraded alert for the
//      group, which resolves when the target recovers.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const HOST = '10.200.2.1'; // "outside" host address on the runner, reachable from the namespace
const PORT = 18443;
const TARGET = 'pilot-https';
const VIA = 'pilot-via-access';
const SECRET_PATH = '/health/probe-path-secret?token=never-leaves-the-device';

// What EXPERIENCE.md section 1.2 and 1.4 allow in experience_sample.
const SAMPLE_KEYS = new Set(['window_start', 'window_end', 'samples', 'skipped_budget', 'platform', 'os_build', 'cpu_avg_pct', 'cpu_max_pct',
  'cpu_source', 'mem_avg_pct', 'mem_max_pct', 'mem_total_mb', 'disk_used_pct', 'disk_free_mb', 'disk_queue_avg', 'disk_queue_max',
  'battery_present', 'battery_charge_pct', 'battery_health_pct', 'battery_cycle_count', 'on_ac', 'boot_ms', 'logon_ms', 'post_boot_ms',
  'boot_at', 'crashes', 'hangs', 'network_kind', 'gateway_subnet', 'gateway_rtt_ms', 'gateway_loss_pct', 'dns_ms', 'dns_ok',
  'wifi_signal_pct', 'wifi_rssi_dbm', 'link_mbps', 'unavailable']);

function openssl(args, cwd) {
  const r = spawnSync('openssl', args, { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`);
}

/** A throwaway CA and a server certificate for HOST (IP SAN). */
function testPki() {
  const dir = mkdtempSync(join(tmpdir(), 'siq-exp-pki-'));
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem',
    '-days', '2', '-subj', '/CN=SecurityIQ local pilot experience test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign'], dir);
  openssl(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr',
    '-subj', `/CN=${HOST}`], dir);
  writeFileSync(join(dir, 'ext.cnf'), `subjectAltName=IP:${HOST}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n`);
  openssl(['x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '2',
    '-extfile', 'ext.cnf'], dir);
  return { ca: readFileSync(join(dir, 'ca.pem'), 'utf8'), key: readFileSync(join(dir, 'srv.key')), cert: readFileSync(join(dir, 'srv.pem')) };
}

export async function experienceMonitoring(h) {
  const { call, until, prove, log, fail, ADMIN, admin, approver, dev, OUT } = h;
  const EXP = `${ADMIN}/experience`;
  const pki = testPki();
  let mode = 'healthy';
  const seen = { requests: 0, paths: new Set(), agents: new Set() };
  const server = createServer({ key: pki.key, cert: pki.cert }, (req, res) => {
    seen.requests++;
    seen.paths.add(req.url);
    seen.agents.add(req.headers['user-agent']);
    if (mode === 'degraded') { res.writeHead(503); res.end('degraded'); return; }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('SIQ-EXPERIENCE-TARGET-OK');
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(PORT, HOST, resolve); });
  log(`experience test target https://${HOST}:${PORT} up (certificate from a throwaway CA)`);
  try {
    const policy = {
      enabled: true, sample_interval: '15s', report_interval: '1m', probe_interval: '1m', probe_timeout: '5s',
      ca_certificates_pem: pki.ca,
      targets: [
        { id: TARGET, name: 'Local pilot https target', url: `https://${HOST}:${PORT}${SECRET_PATH}`, slow_ms: 2000 },
        { id: VIA, name: 'Same target through the access module', url: `https://${HOST}:${PORT}/`, via_access: true },
      ],
    };
    // 1. config:write only; https only.
    await call('PUT', `${EXP}/policy`, { token: approver, json: { device_group: 'local-pilot', policy }, ok: [403] });
    const bad = await call('PUT', `${EXP}/policy`, { token: admin, ok: [400], json: { device_group: 'local-pilot',
      policy: { enabled: true, targets: [{ id: 'plain', url: `http://${HOST}:${PORT}/` }] } } });
    if (!/https/.test(JSON.stringify(bad.data))) fail(`non-https target refusal: ${JSON.stringify(bad.data)}`);
    const { data: pub } = await call('PUT', `${EXP}/policy`, { token: admin, json: { device_group: 'local-pilot', policy } });
    if (!pub.sections.includes('experience') || !pub.sections.includes('access')) fail(`publish kept the wrong sections: ${pub.sections}`);
    const { data: got } = await call('GET', `${EXP}/policy?device_group=local-pilot`, { token: admin });
    if (got.policy_version !== pub.version || got.summary.targets.length !== 2) fail(`policy view: ${JSON.stringify(got.summary)}`);
    prove(`experience policy ${pub.version} published for local-pilot with config:write (the approver is refused, 403; an http:// target is refused, 400); `
      + `other sections kept (${pub.sections.join(', ')})`);

    // 2. Samples, probe results and a score.
    const healthy = await until('experience samples and a successful probe of the test target', 300, async () => {
      const { data } = await call('GET', `${EXP}/devices/${encodeURIComponent(dev)}?hours=1`, { token: admin, ok: [200, 404] });
      if (!data?.samples?.length) return null;
      const ok = (data.probes ?? []).find((p) => p.target_id === TARGET && p.ok);
      return ok && data.score !== null ? data : null;
    }, 5000);
    const s = healthy.samples[0];
    const probe = healthy.probes.find((p) => p.target_id === TARGET && p.ok);
    if (!(s.cpu_avg_pct >= 0) || !(s.mem_avg_pct > 0) || !(s.disk_used_pct >= 0)) fail(`sample values: ${JSON.stringify(s)}`);
    if (probe.status !== 200 || probe.via !== 'direct' || !(probe.tls_ms >= 0) || !(probe.ttfb_ms >= 0)) fail(`probe: ${JSON.stringify(probe)}`);
    const comps = healthy.components.map((c) => c.name);
    for (const c of ['cpu', 'memory', 'disk', 'apps']) if (!comps.includes(c)) fail(`score components ${comps}`);
    const { data: ov } = await call('GET', `${EXP}/overview`, { token: admin });
    if (!(ov.fleet.scored >= 1) || !ov.by_site.some((g) => g.key === 'local-pilot')) fail(`overview: ${JSON.stringify(ov.fleet)} ${JSON.stringify(ov.by_site)}`);
    prove(`experience: the agent reported samples (CPU ${s.cpu_avg_pct} %, memory ${s.mem_avg_pct} %, disk ${s.disk_used_pct} %, `
      + `gateway ${s.gateway_rtt_ms ?? '—'} ms, network ${s.network_kind ?? '—'} ${s.gateway_subnet ?? ''}) and probed https://${HOST}:${PORT} `
      + `(HTTP ${probe.status}, TLS ${probe.tls_ms} ms, first byte ${probe.ttfb_ms} ms, CA from the signed policy); score ${healthy.score} `
      + `(${healthy.band}) from ${comps.join(', ')}; fleet score ${ov.fleet.avg_score}`);

    // 3. Privacy: documented keys only; the probe path and query stay on the device.
    const extra = Object.keys(s.metrics ?? {}).filter((k) => !SAMPLE_KEYS.has(k));
    if (extra.length) fail(`undocumented sample keys stored: ${extra}`);
    const stored = JSON.stringify(healthy);
    if (stored.includes('probe-path-secret') || stored.includes('never-leaves-the-device')) fail('the probe URL path or query reached the server');
    if (!seen.paths.has(SECRET_PATH) || !seen.agents.has('SecurityIQ-Experience/1')) fail(`target saw ${[...seen.paths]} ${[...seen.agents]}`);
    prove(`privacy: only documented aggregate keys stored (${Object.keys(s.metrics).length}); the target saw the full path and the fixed `
      + 'User-Agent SecurityIQ-Experience/1, the server only the target id and host');

    // 4. The access-module path.
    const via = await until('a probe result through the access module', 180, async () => {
      const { data } = await call('GET', `${EXP}/devices/${encodeURIComponent(dev)}?hours=1`, { token: admin });
      return (data.probes ?? []).find((p) => p.target_id === VIA) ?? null;
    }, 5000);
    if (via.via !== 'access_gateway' || (!via.ok && via.error !== 'proxy')) fail(`via access: ${JSON.stringify(via)}`);
    prove(`access path: target ${VIA} went through the access module's loopback proxy (via ${via.via}; `
      + `${via.ok ? `HTTP ${via.status} through the gateway` : 'refused by the access module: the host is not a published app (error proxy)'})`);

    // 5. Degrade the target: an alert for the group; recover: resolved.
    mode = 'degraded';
    const degradedAt = Date.now();
    const alert = await until('a probe_degraded alert for the test target', 300, async () => {
      const { data } = await call('GET', `${EXP}/alerts?state=open`, { token: admin });
      return (data.items ?? []).find((a) => a.kind === 'probe_degraded' && a.subject === TARGET && a.group_key === 'local-pilot') ?? null;
    }, 5000);
    const secs = Math.round((Date.now() - degradedAt) / 1000);
    prove(`degraded target: HTTP 503 from the target raised probe_degraded for local-pilot / ${TARGET} after ${secs} s `
      + `(${JSON.stringify(alert.detail)})`);
    mode = 'healthy';
    const resolved = await until('the alert to resolve after recovery', 300, async () => {
      const { data } = await call('GET', `${EXP}/alerts`, { token: admin });
      return (data.items ?? []).find((a) => a.id === alert.id && a.state === 'resolved') ?? null;
    }, 5000);
    prove(`recovery: the alert resolved (${resolved.resolution}) once the target answered 200 again`);

    const { data: dev1 } = await call('GET', `${EXP}/devices/${encodeURIComponent(dev)}?hours=1`, { token: admin });
    writeFileSync(join(OUT, 'experience.json'), JSON.stringify({ policy_version: pub.version, device: dev1, alert, resolved }, null, 2));
  } finally {
    // Leave the module off for the rest of the run (isolation would make every probe fail).
    await call('PUT', `${EXP}/policy`, { token: admin, json: { device_group: 'local-pilot', policy: { enabled: false } } }).catch(() => {});
    await new Promise((resolve) => server.close(resolve));
  }
}
