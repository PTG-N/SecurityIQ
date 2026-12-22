// Lane ti (docs/agent/THREAT-INTEL.md): threat intelligence proven end to
// end with the real Linux agent of the local pilot, through the routes the
// Threat Intelligence console area uses.
//
//   a signed bundle (a CSV test feed plus the Spamhaus DROP fixture through
//   its built-in parser) is imported -> the indicator set is published ->
//   the agent installs that version and reports it -> prevent quarantines a
//   file whose SHA-256 is an indicator -> webfilter blocks an indicator
//   domain -> the firewall reports (audit) a connection to an indicator
//   address -> allow-list entries stop the domain and the hash -> an expired
//   indicator and a bulk-expired one leave the device set.
//
// Every new route of the lane is called with its documented shape; the soc
// lane's threat-intel routes it extended are checked too. Never fetches a
// live feed. Node 22, no dependencies.
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const FIX = 'services/security-api/src/modules/threat-intel/fixtures';
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

export async function scopeTi(h) {
  const { call, until, inNs, prove, log, fail, sleep, admin, dev, API, ADMIN, OUT, waitCommand } = h;
  const TIP = `${API}/api/v1/integrations/threat-intel`;
  const get = async (p, ok = [200]) => (await call('GET', `${TIP}${p}`, { token: admin, ok })).data;
  const post = async (p, json, ok = [200, 201]) => (await call('POST', `${TIP}${p}`, { token: admin, json, ok })).data;
  const put = async (p, json, ok = [200]) => (await call('PUT', `${TIP}${p}`, { token: admin, json, ok })).data;
  const need = (cond, what) => { if (!cond) fail(`threat-intel: ${what}`); };
  const health = async () => Object.fromEntries((((await call('GET', `${ADMIN}/devices/${dev}`, { token: admin })).data.heartbeat?.moduleHealth) ?? []).map((m) => [m.module, m]));
  const stamp = Date.now().toString(36);

  // ── 1. A signed bundle: CSV test feed + the Spamhaus DROP fixture ────────
  const dir = join(process.env.RUNNER_TEMP || '/tmp', `siq-ti-${stamp}`);
  mkdirSync(dir, { recursive: true });
  const blockFile = join(dir, 'ti-dropper.bin');
  const blockContent = `SIQ-TI-E2E-HASH-${stamp}`;
  const allowContent = `SIQ-TI-E2E-ALLOWED-${stamp}`;
  const expiring = sha256(`SIQ-TI-E2E-EXPIRING-${stamp}`);
  const domain = `ti-${stamp}.siq-test.example`;
  const ip = '10.200.2.1';
  const soon = new Date(Date.now() + 240_000).toISOString();
  const csv = Buffer.from([
    'type,value,confidence,tlp,severity,description,valid_until',
    `sha256,${sha256(blockContent)},95,green,high,e2e test file,`,
    `sha256,${sha256(allowContent)},95,green,high,e2e test file allowed later,`,
    `sha256,${expiring},95,green,high,e2e indicator that expires in 4 minutes,${soon}`,
    `domain,${domain},90,green,high,e2e test domain,`,
    `ipv4,${ip},90,green,high,e2e test address (audit only),`,
  ].join('\n'));
  const drop = readFileSync(join(FIX, 'spamhaus-drop_v4.json'));
  const files = [{ path: 'ci-ti.csv', feed: 'ci-ti', format: 'csv', data: csv, confidence: 90, tlp: 'green' },
    { path: 'spamhaus-drop-v4.dat', feed: 'spamhaus-drop-v4', format: 'builtin', data: drop }];
  const manifest = Buffer.from(JSON.stringify({ format: 'securityiq.ti-bundle/v1', created_at: new Date().toISOString(), publisher: 'local pilot CI',
    files: files.map(({ data, ...f }) => ({ ...f, sha256: sha256(data) })) }));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const rawPub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  await post('/bundle-keys', { public_key: rawPub, label: `local pilot CI ${stamp}` });
  const upload = { manifest: manifest.toString('base64'), signature: sign(null, manifest, privateKey).toString('base64'),
    files: files.map((f) => ({ path: f.path, data: f.data.toString('base64') })) };
  const tampered = { ...upload, files: [{ ...upload.files[0], data: Buffer.from('type,value\nsha256,' + 'f'.repeat(64)).toString('base64') }, upload.files[1]] };
  await post('/sync', { upload: tampered }, [400]);
  const imp = await post('/sync', { upload });
  const res = Object.fromEntries(imp.results.map((r) => [r.feed_id, r]));
  need(res['ci-ti']?.status === 'succeeded' && res['ci-ti'].added === 5, `ci-ti import ${JSON.stringify(res['ci-ti'])}`);
  need(res['spamhaus-drop-v4']?.status === 'succeeded' && res['spamhaus-drop-v4'].added === 2 && res['spamhaus-drop-v4'].rejected === 1,
    `builtin DROP import ${JSON.stringify(res['spamhaus-drop-v4'])}`);
  prove(`threat intelligence: a signed bundle (Ed25519 key registered through the API; a tampered copy refused) imported the CI test feed `
    + `(${res['ci-ti'].added} indicators) and the Spamhaus DROP fixture through its built-in parser (${res['spamhaus-drop-v4'].added} CIDR blocks, 1 too-wide block rejected)`);

  // The web filter must be on for the domain layer (earlier steps may have
  // republished the pilot policy without it): the perimeter route turns it on.
  const I = `${API}/api/v1/integrations`;
  const { data: wfPub } = await call('POST', `${I}/dns-security/publish`, { token: admin,
    json: { device_group: 'local-pilot', upstreams: [process.env.SIQ_DNS_UPSTREAM || '10.200.2.1:5300'] } });
  await until(`the web filter to run (policy ${wfPub.version})`, 240, async () => ((await health()).webfilter?.state === 'healthy' ? true : null), 5000);

  // ── 2. Layers and the first indicator set ────────────────────────────────
  await put('/protection', { hash: { mode: 'block', min_confidence: 80 }, domain: { mode: 'block', min_confidence: 70 }, ip: { mode: 'audit', min_confidence: 70 }, auto_publish: false,
    reason: 'local pilot CI: block hashes and domains, audit addresses' });
  const publishAndWait = async (what, check) => {
    const pub = await post('/protection/publish', { reason: `local pilot CI: ${what}`, force: true });
    need(pub.published === true, `publish ${what}: ${JSON.stringify(pub)}`);
    const held = await until(`the agent to hold indicator set ${pub.version} (${what})`, 300, async () => {
      const d = await get('/protection/devices');
      const me = d.items.find((x) => x.device_id === dev);
      return me?.set_version === pub.version && me.current ? me : null;
    }, 5000);
    let last = {};
    const mods = await until(`prevent, webfilter and firewall to read set ${pub.version}`, 240, async () => {
      const hh = await health();
      last = Object.fromEntries(['prevent', 'webfilter', 'firewall'].map((m) => [m, hh[m] ?? null]));
      return ['prevent', 'webfilter', 'firewall'].every((m) => String(hh[m]?.detail ?? '').includes(`indicators:${pub.version}`)) ? hh : null;
    }, 5000).catch((err) => fail(`${err.message}; module health: ${JSON.stringify(last)}`));
    // What the device parsed equals what was published (tiset Summary in the firewall's health).
    const c = pub.counts;
    const want = `indicators:${pub.version} (${(c.sha256 ?? 0) + (c.sha1 ?? 0) + (c.md5 ?? 0)} hashes, ${c.domain ?? 0} domains, ${c.ip ?? 0} ips)`;
    need(String(mods.firewall.detail).includes(want), `device set summary: want "${want}", firewall health "${mods.firewall.detail}"`);
    if (check) check(pub, mods);
    return { pub, held, mods };
  };
  const first = await publishAndWait('first set', (pub) => {
    need(pub.counts.sha256 >= 3 && pub.counts.domain >= 1 && pub.counts.ip >= 3, `first set counts ${JSON.stringify(pub.counts)}`);
  });
  const ours = (await get('/indicators/search?source=ci-ti&limit=50')).items;
  for (const i of ours) {
    const d = await get(`/indicators/${i.id}/detail`);
    need(d.device_protection.in_device_set === true, `${i.type} ${i.value} not in the device set: ${JSON.stringify(d.device_protection)}`);
  }
  need(String(first.mods.webfilter.detail).includes('domain layer block') && first.mods.webfilter.state === 'healthy', `webfilter ${JSON.stringify(first.mods.webfilter)}`);
  prove(`indicator set ${first.pub.version} (${first.pub.size} bytes, ARTIFACT_KIND_INDICATOR_SET) published; the agent installed it and reports it `
    + `(protection/devices: current); prevent, webfilter and firewall read it (${String(first.mods.firewall.detail).match(/indicators:[^;]*/)?.[0]})`);

  // ── 3. Hash: the file is quarantined on the device ───────────────────────
  writeFileSync(blockFile, blockContent);
  const scan = (await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'SCAN_PATH', params: { path: dir } } })).data;
  const q = await until('the indicator-hash quarantine', 180, async () => {
    const { data } = await call('GET', `${ADMIN}/devices/${dev}/quarantines`, { token: admin });
    return (data.items ?? []).find((x) => x.outcome === 'quarantined' && x.detection?.name === 'SIQ.ThreatIntel.Hash' && String(x.path ?? x.original_path ?? '').endsWith('ti-dropper.bin'))
      ?? (data.items ?? []).find((x) => x.outcome === 'quarantined' && x.detection?.name === 'SIQ.ThreatIntel.Hash') ?? null;
  });
  await waitCommand(admin, dev, scan.id, 120);
  need(!existsSync(blockFile), 'the indicator file is still in place after quarantine');
  const hashEv = await until('the hash block in matches', 180, async () => {
    const m = await get(`/matches?days=1&device=${encodeURIComponent(dev)}`);
    return m.device_events.find((e) => e.layer === 'hash' && e.event_type === 'detection' && e.auto_quarantine?.status === 'quarantined') ? m : null;
  });
  prove(`hash layer (block): ${blockFile} matched indicator ${sha256(blockContent).slice(0, 16)}… and was quarantined by prevent through the automatic-quarantine path `
    + `(${q.quarantine_id}, detection SIQ.ThreatIntel.Hash); matches lists it (quarantined ${hashEv.device_counts.quarantined})`);

  // ── 4. Domain: the web filter blocks it ──────────────────────────────────
  const dnsAnswer = (name) => inNs('python3', ['deploy/local-pilot/ci/dnsq.py', name, '127.0.0.1', '53']).out;
  const blocked = await until(`${domain} to be blocked on the device`, 90, async () => (dnsAnswer(`www.${domain}`) === '0.0.0.0' ? true : null));
  const webEv = await until('the domain block in matches', 180, async () => {
    const m = await get(`/matches?days=1&device=${encodeURIComponent(dev)}`);
    return m.device_events.find((e) => e.layer === 'domain' && e.domain === `www.${domain}` && e.response_status === 'blocked') ?? null;
  });
  prove(`domain layer (block): www.${domain} answered 0.0.0.0 by the agent's web filter (${blocked}); web_block reason threat_intel, set ${webEv.threat_intel?.set_version}`);

  // ── 5. Address: audit-only report from the firewall ──────────────────────
  const port = 19399;
  const listener = spawn('python3', ['-c', `import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("${ip}", ${port})); s.listen(4)
c = []
while True:
    a, _ = s.accept(); c.append(a)`], { stdio: 'ignore' });
  try {
    await sleep(1000);
    const r = inNs('python3', ['-c', `import socket, time
c = socket.create_connection(("${ip}", ${port}), timeout=5)
time.sleep(24)
print("ok")`]);
    need(r.out === 'ok', `connection to ${ip}:${port} from the namespace: ${r.err || r.out} (audit mode must not block it)`);
    const fwEv = await until('the audit report of the indicator address', 180, async () => {
      const m = await get(`/matches?days=1&device=${encodeURIComponent(dev)}`);
      return m.device_events.find((e) => e.layer === 'ip' && e.destination_ip === ip && e.response_status === 'detected') ?? null;
    });
    prove(`IP layer (audit): a connection from the namespace to ${ip}:${port} went through and the host firewall reported it `
      + `(firewall_block rule ${fwEv.rule_id}, response_status detected, set ${fwEv.threat_intel?.set_version})`);
  } finally { listener.kill(); }

  // ── 6. Allow list stops the blocks ───────────────────────────────────────
  await post('/allow-list', { value: domain, reason: 'local pilot CI: the test domain is known good now' });
  await post('/allow-list', { value: sha256(allowContent), reason: 'local pilot CI: the second test file is known good' });
  const allowList = await get('/allow-list');
  need(allowList.items.some((a) => a.value === domain) && allowList.active >= 2, `allow-list ${JSON.stringify(allowList).slice(0, 300)}`);
  const second = await publishAndWait('allow-list entries', (pub) => {
    const a = first.pub.counts;
    const n = (c, k) => c[k] ?? 0;
    need(n(pub.counts, 'domain') === n(a, 'domain') - 1 && n(pub.counts, 'sha256') === n(a, 'sha256') - 1
      && n(pub.counts, 'allow-domain') === n(a, 'allow-domain') + 1 && n(pub.counts, 'allow-sha256') === n(a, 'allow-sha256') + 1, `allow set counts ${JSON.stringify(pub.counts)} after ${JSON.stringify(a)}`);
  });
  const ans = await until(`${domain} to resolve again`, 90, async () => { const a = dnsAnswer(`www.${domain}`); return a && a !== '0.0.0.0' && !a.startsWith('RCODE') ? a : null; });
  const allowFile = join(dir, 'ti-allowed.bin');
  writeFileSync(allowFile, allowContent);
  const scan2 = (await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'SCAN_PATH', params: { path: dir } } })).data;
  await waitCommand(admin, dev, scan2.id, 120);
  await sleep(5000);
  need(existsSync(allowFile), 'an allow-listed file was quarantined');
  prove(`allow list: after ${domain} and the second file's hash were allow-listed, set ${second.pub.version} holds them as allow entries; `
    + `the device resolves www.${domain} again (${ans}) and a scan leaves the allow-listed file in place`);

  // ── 7. Expiry removes indicators from the device set ─────────────────────
  await until('the 4-minute indicator to expire on the server', 300, async () => {
    const s = await get(`/indicators/search?q=${expiring}&state=expired`);
    return s.total === 1 ? s : null;
  }, 10_000);
  const bulk = await post('/indicators/bulk', { action: 'expire', reason: 'local pilot CI: retire the test address', filter: { source: 'ci-ti', type: 'ipv4' } });
  need(bulk.changed === 1, `bulk expire ${JSON.stringify(bulk)}`);
  const third = await publishAndWait('expired indicators', (pub) => {
    const b = second.pub.counts;
    need((pub.counts.sha256 ?? 0) === (b.sha256 ?? 0) - 1 && (pub.counts.ip ?? 0) === (b.ip ?? 0) - 1, `expired indicators still in the set: ${JSON.stringify(pub.counts)} after ${JSON.stringify(b)}`);
  });
  const fwDetail = String(third.mods.firewall.detail);
  prove(`expiry: the indicator with valid_until ${soon} expired and the test address was bulk-expired; set ${third.pub.version} drops both and the device `
    + `reports it (${fwDetail.match(/indicators:[^)]*\)/)?.[0]})`);

  // ── 8. Every route of the lane, with its shape ───────────────────────────
  const ov = await get('/overview');
  need(ov.protection?.latest_set?.version === third.pub.version && Array.isArray(ov.feeds) && ov.kev_context && ov.curation, `overview ${JSON.stringify(ov).slice(0, 300)}`);
  const cat = await get('/feeds/catalogue');
  need(cat.items.length >= 10 && cat.online_enabled === false && cat.items.every((f) => f.licence?.url && f.health), 'feeds/catalogue shape');
  const dropFeed = cat.items.find((f) => f.feed_id === 'spamhaus-drop-v4');
  need(dropFeed.indicators_active === 2 && dropFeed.health === 'fresh', `DROP feed ${JSON.stringify(dropFeed)}`);
  await put('/feeds/abusech-urlhaus/settings', { enabled: true, reason: 'local pilot CI: must be refused' }, [400]);
  const set = await put('/feeds/digitalside-ips/settings', { enabled: false, reason: 'local pilot CI: switch a feed off' });
  need(set.enabled === false && set.health === 'disabled', `feed settings ${JSON.stringify(set)}`);
  await put('/feeds/digitalside-ips/settings', { enabled: true, reason: 'local pilot CI: switch it back on' });
  const imports = await get('/feeds/spamhaus-drop-v4/imports');
  need(imports.items[0]?.status === 'succeeded', 'feeds/:id/imports');
  await post('/feeds/abusech-feodo/sync', {}, [400]); // online downloads are off in the pilot
  const search = await get(`/indicators/search?source=ci-ti&state=all`);
  need(search.total === 5 && search.items.every((i) => typeof i.score === 'number'), `indicators/search ${search.total}`);
  const dom = search.items.find((i) => i.type === 'domain');
  const det = await get(`/indicators/${dom.id}/detail`);
  need(det.allow_listed === true && det.device_protection.in_device_set === false && det.score_breakdown && Array.isArray(det.device_events), 'indicators/:id/detail');
  const fpd = await post(`/indicators/${dom.id}/false-positive`, { reason: 'local pilot CI: false-positive mark' });
  need(fpd.false_positive === true, 'false-positive');
  await post(`/indicators/${dom.id}/false-positive/clear`, { reason: 'local pilot CI: clear the mark again' });
  const mts = await get('/matches?days=1');
  need(Array.isArray(mts.server_matches) && mts.device_counts.blocked >= 1 && mts.device_counts.audited >= 1 && mts.device_counts.quarantined >= 1, `matches ${JSON.stringify(mts.device_counts)}`);
  const sm = mts.server_matches.find((x) => x.matched_value === ip);
  if (sm) await post(`/matches/${sm.id}/false-positive`, { reason: 'local pilot CI: match false positive' });
  const entry = allowList.items.find((a) => a.value === domain);
  await post(`/allow-list/${entry.id}/remove`, { reason: 'local pilot CI: remove the allow entry' });
  const prot = await get('/protection');
  need(prot.layers.hash.mode === 'block' && prot.latest_set, 'protection');
  const vers = await get('/protection/versions');
  need(vers.items.length >= 3, 'protection/versions');
  // The soc lane's routes keep working and know about device-side protection.
  const feeds = (await call('GET', `${TIP}/feeds`, { token: admin })).data;
  need(feeds.items.some((f) => f.feed_id === 'abusech-malwarebazaar' && f.builtin && f.enabled === false), 'soc feeds lists built-in feeds');
  const st = (await call('GET', `${TIP}/status`, { token: admin })).data;
  need(st.agent_side_blocking?.available === true, 'soc status reports device-side protection');
  const rep = (await call('GET', `${TIP}/reputation?value=${encodeURIComponent('198.51.100.7')}`, { token: admin })).data;
  log(`reputation of 198.51.100.7 (inside a DROP block, matched by CIDR on events, exact lookup): ${rep.verdict}`);
  writeFileSync(join(OUT, 'threat-intel.json'), JSON.stringify({ first: first.pub, second: second.pub, third: third.pub, device: third.held, overview: ov }, null, 2));
  prove('threat-intel routes: overview, feeds/catalogue, feeds/:id/settings (licence-gated feed refused without acknowledgement), feeds/:id/imports, '
    + 'feeds/:id/sync (refused: offline), indicators/search, indicators/:id/detail, false-positive and clear, indicators/bulk, matches, '
    + 'matches/:id/false-positive, allow-list add/list/remove, protection get/put, protection/publish, protection/versions, protection/devices; '
    + 'the soc feeds and status routes list built-in feeds and device-side protection');
}
