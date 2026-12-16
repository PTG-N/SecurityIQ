// Decision 15, lane netdata: the perimeter and data-protection endpoints
// proven end to end with the real Linux agent of the local pilot (in network
// namespace SIQ_NETNS, built with the devctlfixture tag), through the same
// routes the Perimeter and Data Protection pages use:
//
//   DNS rule -> published into webfilter -> the device answers 0.0.0.0, the
//   block shows in dns-security/events, the RPZ export and perimeter/summary;
//   netdetect section -> connections from the namespace -> port-scan,
//   indicator-IP and unusual-port detections; network-security rules ->
//   apply (audit) -> APPLY_FIREWALL_POLICY succeeds -> removed again;
//   DLP detectors and settings -> published -> a watched-folder file is
//   reported (counts only) -> a simulated USB stick (devicecontrol fixture)
//   -> a copy is reported -> APPLY_DLP_POLICY (armed) -> the next copy is
//   moved into the quarantine -> RESTORE_FILE brings it back ->
//   REMOVE_DLP_POLICY; data-security assets lists the locations.
//
// Called from e2e.mjs with its helpers. Node 22, no dependencies.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const GROUP = 'local-pilot';
const CARDS = 'name,card\nA. Kumar,4111 1111 1111 1111\nB. Rao,5500-0000-0000-0004\n';

export async function netdataE2E(ctx) {
  const { call, until, inNs, prove, log, fail, sleep, device, waitCommand, plugIn, admin, dev, API, ADMIN, OUT } = ctx;
  const I = `${API}/api/v1/integrations`;
  const health = async (mod) => ((await device(admin, dev)).heartbeat?.moduleHealth ?? []).find((m) => m.module === mod) ?? null;
  const applied = async (version, mods) => until(`policy ${version} applied with ${mods.join(', ')} healthy`, 240, async () => {
    const d = await device(admin, dev);
    const h = Object.fromEntries((d.heartbeat?.moduleHealth ?? []).map((m) => [m.module, m]));
    return Number(d.policy.applied) >= Number(version) && mods.every((m) => h[m]?.state === 'healthy') ? d : null;
  });
  const events = async (path, pred) => ((await call('GET', `${I}/${path}?limit=200&device=${encodeURIComponent(dev)}`, { token: admin })).data.items ?? []).find(pred) ?? null;

  // ── DNS security: rule -> webfilter -> device ──────────────────────────
  const name = 'netdata-blocked.siq-test.example';
  // Publishing makes the rule tables the source of the device's lists, so the
  // pilot's earlier hand-written entry (blocked.siq-test.example, which the
  // isolation step checks later) becomes a rule first and stays one.
  await call('POST', `${I}/dns-security/rules`, { token: admin, json: { rule_key: 'pilot-blocked', kind: 'domain', value: 'blocked.siq-test.example', action: 'block' } });
  await call('POST', `${I}/dns-security/rules`, { token: admin, json: { rule_key: 'e2e-dns-block', kind: 'domain', value: name, action: 'block' } });
  const { data: pubDns } = await call('POST', `${I}/dns-security/publish`, { token: admin, json: { device_group: GROUP } });
  await applied(pubDns.version, ['webfilter']);
  const answer = await until(`${name} to be blocked on the device`, 90, async () => {
    const a = inNs('python3', ['deploy/local-pilot/ci/dnsq.py', `www.${name}`, '127.0.0.1', '53']).out;
    return a === '0.0.0.0' ? a : null;
  });
  const dnsEv = await until('the DNS block in dns-security/events', 120, async () => events('dns-security/events', (e) => e.domain === `www.${name}` || e.domain === name));
  const zone = (await call('GET', `${I}/dns-security/rpz-zone`, { token: admin })).buf.toString('utf8');
  if (!zone.includes(`${name} CNAME .`)) fail('the RPZ export does not list the rule');
  const sum = await until('perimeter/summary to count the DNS block', 60, async () => {
    const { data } = await call('GET', `${I}/perimeter/summary`, { token: admin });
    return data.sources.web_filter.blocked_dns >= 1 ? data : null;
  });
  prove(`DNS security: rule e2e-dns-block published into the local-pilot webfilter section (policy ${pubDns.version}); the device answers `
    + `www.${name} with ${answer} (web_block ${dnsEv.raw_event?.reason}); the RPZ export lists it; perimeter/summary counts ${sum.sources.web_filter.blocked_dns} DNS block(s)`);

  // ── Network detection on the endpoint ──────────────────────────────────
  const ports = Array.from({ length: 22 }, (_, i) => 19100 + i);
  const listener = spawn('python3', ['-c', `import socket, threading, time
socks = []
for p in ${JSON.stringify(ports)}:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.200.2.1", p)); s.listen(8); socks.append(s)
def accept(s):
    conns = []
    while True:
        c, _ = s.accept(); conns.append(c)
for s in socks: threading.Thread(target=accept, args=(s,), daemon=True).start()
time.sleep(600)`], { stdio: 'ignore' });
  try {
    await sleep(1500);
    const section = { enabled: true, port_scan: { enabled: true, window: '120s', distinct_ports: 20, distinct_hosts: 50 },
      beaconing: { enabled: false }, indicators: { ips: ['10.200.2.1/32'] }, unusual_ports: { enabled: true, ports: [19107] }, cooldown: '10m' };
    await call('POST', `${I}/network-security/detection`, { token: admin, json: { device_group: GROUP, section: { ...section, rules: 'x' } }, ok: [400] });
    const { data: pubNd } = await call('POST', `${I}/network-security/detection`, { token: admin, json: { device_group: GROUP, section } });
    await applied(pubNd.version, ['netdetect']);
    // Hold every connection past the 10 s socket snapshot so telemetry reports it.
    const r = inNs('python3', ['-c', `import socket, time
c = [socket.create_connection(("10.200.2.1", p), timeout=5) for p in ${JSON.stringify(ports)}]
time.sleep(24)
print(len(c))`]);
    if (r.out !== String(ports.length)) fail(`connections from the namespace: ${r.err || r.out}`);
    const want = ['netdetect.port_scan', 'netdetect.indicator_ip', 'netdetect.unusual_port'];
    const found = await until('the three network detections', 180, async () => {
      const items = (await call('GET', `${I}/network-security/events?limit=200&device=${encodeURIComponent(dev)}`, { token: admin })).data.items ?? [];
      const got = Object.fromEntries(want.map((w) => [w, items.find((e) => e.rule_id === w)]));
      return want.every((w) => got[w]) ? got : null;
    });
    const ps = found['netdetect.port_scan'];
    if (ps.raw_event?.basis !== 'endpoint connection metadata (no packet inspection)' || ps.mitre_technique !== 'T1046') fail(`port-scan event ${JSON.stringify(ps)}`);
    writeFileSync(join(OUT, 'netdetect.json'), JSON.stringify(found, null, 2));
    prove(`endpoint network detection: ${ports.length} held connections from the namespace -> ${want.join(', ')} `
      + `(port scan: ${ps.raw_event?.distinct_ports} distinct ports in ${ps.raw_event?.window_seconds}s, ${ps.mitre_technique}); basis "${ps.raw_event?.basis}"`);
  } finally {
    listener.kill();
  }
  const { data: off } = await call('POST', `${I}/network-security/detection`, { token: admin, json: { device_group: GROUP, section: { enabled: false } } });
  log(`netdetect off again (policy ${off.version})`);

  // ── Network security rules -> host firewall (audit) -> removed ─────────
  await call('POST', `${I}/network-security/rules`, { token: admin, json: { rule_key: 'e2e-block-telnet', position: 10, direction: 'inbound',
    action: 'block', protocol: 'tcp', local_ports: ['23'] } });
  const { data: prev } = await call('GET', `${I}/network-security/ruleset-preview?mode=audit`, { token: admin });
  const { data: ap } = await call('POST', `${I}/network-security/apply`, { token: admin, json: { device_group: GROUP, mode: 'audit', reason: 'netdata e2e' } });
  if (ap.policy.sha256 !== prev.sha256) fail(`apply saved ${ap.policy.sha256}, preview showed ${prev.sha256}`);
  const fwCmd = (ap.rollout.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev);
  if (!fwCmd) fail(`the network-security rollout issued nothing to ${dev}: ${JSON.stringify(ap.rollout)}`);
  const fwDone = await waitCommand(admin, dev, fwCmd.command_id, 240);
  const { data: rm } = await call('POST', `${ADMIN}/firewall/rollouts`, { token: admin, json: { action: 'remove', device_group: GROUP, reason: 'netdata e2e cleanup' } });
  const rmCmd = (rm.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev);
  if (rmCmd) await waitCommand(admin, dev, rmCmd.command_id, 240);
  await call('DELETE', `${I}/network-security/rules/e2e-block-telnet`, { token: admin });
  prove(`network security: rule e2e-block-telnet composed into firewall policy network-security (${prev.sha256.slice(0, 12)}, same hash as the preview); `
    + `the rollout's APPLY_FIREWALL_POLICY ${fwCmd.command_id} succeeded (${String(fwDone.result?.detail ?? '').slice(0, 100)}); removed again`);

  // ── DLP: watched folder ────────────────────────────────────────────────
  const base = process.env.RUNNER_TEMP || '/tmp';
  const watch = join(base, 'siq-dlp-watch');
  const usb = join(base, 'siq-dlp-usb');
  mkdirSync(watch, { recursive: true });
  mkdirSync(usb, { recursive: true });
  for (const d of [
    { id: 'e2e-cards', kind: 'builtin', builtin: 'card_number', severity: 'high' },
    { id: 'e2e-project', kind: 'keywords', keywords: ['Project Falcon'] },
  ]) await call('POST', `${I}/dlp/rules`, { token: admin, json: d });
  const { data: t } = await call('POST', `${I}/dlp/test`, { token: admin, json: { text: CARDS } });
  if (t.results.find((r) => r.id === 'e2e-cards')?.matches !== 2) fail(`dlp/test: ${JSON.stringify(t)}`);
  await call('POST', `${I}/dlp/settings`, { token: admin, json: { enabled: true, watched_folders: [watch], removable_media: { enabled: true, action: 'audit' } } });
  // Arming before publishing is refused: the group does not hold the section yet.
  await call('POST', `${I}/dlp/enforcement`, { token: admin, json: { action: 'apply', device_group: GROUP }, ok: [409] });
  const { data: pubDlp } = await call('POST', `${I}/dlp/publish`, { token: admin, json: { device_group: GROUP } });
  await applied(pubDlp.version, ['dlp']);
  writeFileSync(join(watch, 'payroll.csv'), CARDS);
  const wf = await until('the watched-folder dlp_match', 150, async () => events('dlp/events', (e) => e.file_path === join(watch, 'payroll.csv')));
  const wfText = JSON.stringify(wf);
  if (wfText.includes('4111') || wfText.includes('5500') || wf.raw_event?.detectors?.['e2e-cards'] !== 2 || wf.raw_event?.channel !== 'watched_folder') {
    fail(`watched-folder event: ${wfText}`);
  }
  prove(`DLP watched folder: ${watch}/payroll.csv reported by the agent (dlp_match, ${wf.severity}, detectors ${JSON.stringify(wf.raw_event.detectors)}, `
    + `action ${wf.raw_event.action}); the event carries counts only, no card number`);

  // ── DLP: removable media (simulated stick with a mount point) ──────────
  const STICK = { key: 'siq-dlp-stick', vendor_id: '0951', product_id: '1666', serial: 'SIQDLP01', device_class: 'mass_storage', bus: 'usb',
    name: 'Kingston DataTraveler (simulated)', instance_id: 'fixture:siq-dlp-stick', mount_point: usb };
  plugIn([STICK]);
  await until('dlp to see the stick mounted', 120, async () => (/1 removable mounts/.test((await health('dlp'))?.detail ?? '') ? true : null));
  await sleep(12_000); // the next sweep baselines what is already on the stick
  writeFileSync(join(usb, 'export.csv'), CARDS);
  const rmEv = await until('the removable-media dlp_match (audit)', 120, async () => events('dlp/events', (e) => e.file_path === join(usb, 'export.csv')));
  if (rmEv.raw_event?.channel !== 'removable' || rmEv.raw_event?.action !== 'audit' || !existsSync(join(usb, 'export.csv'))) fail(`audit copy: ${JSON.stringify(rmEv)}`);
  prove(`DLP removable media: a copy to the simulated stick (${usb}, mount point from devicecontrol) reported as ${rmEv.raw_event.channel}, `
    + `action audit, file left in place (no APPLY_DLP_POLICY yet)`);

  // Arm blocking: settings say block, publish, one device -> dispatched at once.
  await call('POST', `${I}/dlp/settings`, { token: admin, json: { removable_media: { enabled: true, action: 'block' } } });
  const { data: pubBlock } = await call('POST', `${I}/dlp/publish`, { token: admin, json: { device_group: GROUP } });
  await applied(pubBlock.version, ['dlp']);
  const { data: arm } = await call('POST', `${I}/dlp/enforcement`, { token: admin, json: { action: 'apply', device_group: GROUP, reason: 'netdata e2e' } });
  const armCmd = (arm.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev);
  if (!armCmd) fail(`enforcement issued nothing to ${dev}: ${JSON.stringify(arm)}`);
  const armed = await waitCommand(admin, dev, armCmd.command_id, 180);
  if (!/armed/.test(armed.result?.detail ?? '')) fail(`APPLY_DLP_POLICY: ${JSON.stringify(armed.result)}`);
  const blockedPath = join(usb, 'export-2.csv');
  writeFileSync(blockedPath, CARDS);
  const bl = await until('the blocked copy', 120, async () => events('dlp/events', (e) => e.file_path === blockedPath && e.raw_event?.action === 'blocked'));
  if (existsSync(blockedPath)) fail('the blocked copy is still on the stick');
  const q = await until('the quarantine record', 90, async () => {
    const { data } = await call('GET', `${ADMIN}/devices/${dev}/quarantines`, { token: admin });
    return (data.items ?? []).find((x) => x.quarantine_id === bl.raw_event.quarantine_id) ?? null;
  });
  const { data: rs } = await call('POST', `${ADMIN}/devices/${dev}/quarantines/${q.quarantine_id}/restore`, { token: admin,
    json: { reason: 'local pilot CI: DLP block test file' } });
  await waitCommand(admin, dev, rs.id, 120);
  if (readFileSync(blockedPath, 'utf8') !== CARDS) fail('the restored file differs');
  // The agent sees the restored copy on its next sweep and leaves it: an operator released it.
  const rel = await until('the restored copy to be reported as released', 90, async () => events('dlp/events',
    (e) => e.file_path === blockedPath && e.raw_event?.released_by_restore === true));
  if (!existsSync(blockedPath)) fail('the restored copy was blocked again');
  prove(`DLP block: APPLY_DLP_POLICY ${armCmd.command_id} for section ${pubBlock.version} (${armed.result.detail}); the next copy to the stick was moved `
    + `into the agent quarantine (${bl.raw_event.quarantine_id}, detection ${q.detection?.name} by ${q.detection?.module}) and RESTORE_FILE ${rs.id} brought it back intact; `
    + `the next sweep left the restored copy in place (released_by_restore, action ${rel.raw_event.action})`);

  // Disarm and clean up.
  const { data: disarm } = await call('POST', `${I}/dlp/enforcement`, { token: admin, json: { action: 'remove', device_group: GROUP, reason: 'netdata e2e cleanup' } });
  const disCmd = (disarm.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev);
  if (disCmd) await waitCommand(admin, dev, disCmd.command_id, 180);
  plugIn([]);
  const { data: assets } = await call('GET', `${API}/api/v1/data-security/assets`, { token: admin });
  const locs = (assets.discovered ?? []).filter((a) => a.deviceId === dev).map((a) => a.location);
  if (!locs.includes(watch) || !locs.includes(usb)) fail(`data-security/assets: ${JSON.stringify(assets.discovered)}`);
  const { data: ds } = await call('GET', `${API}/api/v1/data-security/summary`, { token: admin });
  const { data: st } = await call('GET', `${I}/dlp/status`, { token: admin });
  writeFileSync(join(OUT, 'dlp.json'), JSON.stringify({ watched: wf, removable: rmEv, blocked: bl, assets: assets.discovered, status: st }, null, 2));
  await call('POST', `${I}/dlp/settings`, { token: admin, json: { enabled: false, removable_media: { enabled: true, action: 'audit' } } });
  await call('POST', `${I}/dlp/publish`, { token: admin, json: { device_group: GROUP } });
  await call('DELETE', `${I}/dns-security/rules/e2e-dns-block`, { token: admin });
  prove(`data security: assets lists ${locs.length} DLP-discovered location(s) on ${dev} (${locs.join(', ')}); summary dlp matches ${ds.dlp?.matches}, `
    + `blocked ${ds.dlp?.blocked}; REMOVE_DLP_POLICY disarmed blocking`);
}
