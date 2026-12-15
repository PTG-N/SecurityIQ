// Host firewall end to end (decision 14, batch F2; docs/agent/HOST-FIREWALL.md),
// called from e2e.mjs against the real Linux agent in the namespace SIQ_NETNS.
//
// Proves, through the same admin APIs the console uses:
//   1. a policy whose rule would block the control-plane connection is
//      refused by the agent, which stays connected;
//   2. an applied policy refuses a blocked port and lets an allowed one
//      through (outbound and inbound, default inbound block), reports its
//      hash in the heartbeat and in firewall_status, and blocked
//      connections arrive as firewall_block events;
//   3. when the agent loses the control plane right after a change, it
//      rolls back to the previous rule set by itself, and says so;
//   4. a remove rollout deletes the table.
// Every change happens only inside the agent's network namespace.
import { spawn, spawnSync } from 'node:child_process';

const OUT_HOST = '10.200.2.1';  // "outside" host address on the runner
const NS_ADDR = '10.200.1.2';   // the agent namespace's address
const PROXY_HOST = '10.200.1.1';
const PROXY_PORT = 8443;

export async function hostFirewall(h) {
  const { call, until, inNs, prove, log, fail, sleep, ADMIN, NETNS, admin, dev, commands, device } = h;
  const FW = `${ADMIN}/firewall`;
  const listeners = [];
  const listen = (ns, addr, port) => {
    const args = ['python3', '-m', 'http.server', '--bind', addr, String(port)];
    const p = ns ? spawn('sudo', ['ip', 'netns', 'exec', NETNS, ...args], { detached: true, stdio: 'ignore' })
      : spawn(args[0], args.slice(1), { detached: true, stdio: 'ignore' });
    p.unref();
    listeners.push(`http.server --bind ${addr} ${port}`);
  };
  /** HTTP from the agent namespace (outbound through the firewall). */
  const fromNs = (port) => inNs('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '5', `http://${OUT_HOST}:${port}/`]);
  /** HTTP from the runner into the agent namespace (inbound through the firewall). */
  const intoNs = (port) => {
    const r = spawnSync('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '5', `http://${NS_ADDR}:${port}/`], { encoding: 'utf8' });
    return { ok: r.status === 0 && (r.stdout || '').trim() === '200', out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
  };
  const nftTable = () => inNs('nft', ['list', 'table', 'inet', 'securityiq_firewall']);
  const ok200 = (r) => r.ok && r.out === '200';
  const cutRule = ['-t', 'raw', '-I', 'PREROUTING', '-i', 'siq-host', '-p', 'tcp', '--dport', String(PROXY_PORT), '-j', 'DROP'];
  const iptables = (args) => spawnSync('sudo', ['iptables', ...args], { encoding: 'utf8' });

  async function rollout(policyKey, document, action = 'apply') {
    if (action === 'apply') {
      const { data: saved } = await call('POST', `${FW}/policies`, { token: admin, json: { policy_key: policyKey, name: policyKey, document } });
      log(`firewall policy ${policyKey} saved: version ${saved.version}, sha256 ${saved.section_sha256.slice(0, 12)}`);
    }
    const { data: r } = await call('POST', `${FW}/rollouts`, { token: admin, json: {
      action, policy_key: action === 'apply' ? policyKey : undefined, device_group: 'local-pilot', reason: 'local pilot CI' } });
    if (r.status !== 'dispatched' || r.needs_approval) fail(`rollout not dispatched at once for one device: ${JSON.stringify(r)}`);
    const issued = (r.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev);
    if (!issued) fail(`rollout did not issue a command to ${dev}: ${JSON.stringify(r.dispatch_summary)}`);
    return { rollout: r, commandId: issued.command_id };
  }
  async function commandEnd(id, secs = 240) {
    return until(`firewall command ${id}`, secs, async () => {
      const c = (await commands(admin, dev)).find((x) => x.id === id);
      return c && ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'].includes(c.status) ? c : null;
    });
  }
  async function deviceRow() {
    const { data } = await call('GET', `${FW}/devices?device=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).find((x) => x.device_id === dev) ?? null;
  }

  const { data: cov } = await call('GET', `${h.API}/api/v1/coverage`, { token: admin });
  const fwCov = (cov.mappings ?? []).find((m) => m.module === 'Falcon Firewall Management');
  if (fwCov?.status !== 'partial' || !/no FQDN rules/.test(fwCov.shortfall ?? '')) fail(`coverage map firewall entry is not an honest partial: ${JSON.stringify(fwCov)}`);

  try {
    listen(false, OUT_HOST, 18081);  // outside: blocked by policy
    listen(true, NS_ADDR, 18090);    // agent namespace: refused by the default inbound block
    listen(true, NS_ADDR, 18091);    // agent namespace: allowed from the runner by a rule
    await sleep(1500);
    if (!ok200(fromNs(18080)) || !ok200(fromNs(18081)) || !intoNs(18090).ok || !intoNs(18091).ok) {
      fail('test listeners are not reachable before any firewall policy');
    }

    // 1. The control-plane connection is protected: such a policy is refused.
    const cpBlock = { enabled: true, mode: 'enforce', rollback_window: '1m', unreachable_grace: '30s', rules: [
      { id: 'block-mgmt', name: 'Block the management subnet', direction: 'outbound', action: 'block', protocol: 'tcp', remote_addresses: ['10.200.1.0/24'] }] };
    const refused = await rollout('pilot-cp-block', cpBlock);
    const rc = await commandEnd(refused.commandId);
    const why = `${rc.result?.detail ?? ''}`;
    if (rc.status !== 'failed' || !/would block the control-plane connection to 10\.200\.1\.1:8443/.test(why)) {
      fail(`a policy blocking the control plane was not refused as expected: ${rc.status} ${why}`);
    }
    if (nftTable().ok) fail('a refused policy created the firewall table');
    const stillOnline = await until('a heartbeat after the refusal', 120, async () => {
      const d = await device(admin, dev);
      return Date.parse(d.heartbeat?.receivedAt ?? 0) > Date.parse(rc.finished_at ?? rc.issued_at) ? d : null;
    }, 5000);
    prove(`host firewall: a policy whose rule "block-mgmt" would block the control plane was refused by the agent ("${why.slice(0, 140)}"); `
      + `nothing was applied and the agent kept reporting (heartbeat ${stillOnline.heartbeat.receivedAt})`);

    // 2. Enforce a policy: allowed ports work, blocked ports are refused.
    const policy = { enabled: true, mode: 'enforce', default_inbound: 'block', rollback_window: '1m', unreachable_grace: '30s', log_rate_per_second: 10,
      groups: [{ id: 'pilot-inbound', name: 'Inbound 18091 from the runner only', rules: [
        { id: 'allow-18091', direction: 'inbound', action: 'allow', protocol: 'tcp', local_ports: ['18091'], remote_addresses: [PROXY_HOST] }] }],
      rules: [{ id: 'block-18081', name: 'No outbound 18081', direction: 'outbound', action: 'block', protocol: 'tcp', remote_ports: ['18081'], remote_addresses: [OUT_HOST] }] };
    const applied = await rollout('pilot-fw', policy);
    const ac = await commandEnd(applied.commandId);
    if (ac.status !== 'succeeded') fail(`APPLY_FIREWALL_POLICY ${ac.status}: ${JSON.stringify(ac.result)}`);
    const sha = applied.rollout.section_sha256;
    const table = nftTable();
    if (!table.ok || !table.out.includes('siqfw:e:block-18081') || !table.out.includes('securityiq control plane')) fail(`nft table: ${table.out || table.err}`);
    const out80 = fromNs(18080);
    const out81 = fromNs(18081);
    const in90 = intoNs(18090);
    const in91 = intoNs(18091);
    if (!ok200(out80)) fail(`allowed outbound 18080 failed: ${out80.err || out80.out}`);
    if (ok200(out81)) fail('blocked outbound 18081 still answered');
    if (!in91.ok) fail(`allowed inbound 18091 failed: ${in91.err || in91.out}`);
    if (in90.ok) fail('inbound 18090 answered despite the default inbound block');
    const proxy = inNs('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '6', '--cacert', h.CA, '-X', 'POST', `${h.PROXY}/api/v1/agent-control/session`]);
    if (!proxy.ok || proxy.out === '000') fail(`control plane unreachable with the policy applied: ${proxy.err}`);
    const synced = await until('the device status in sync with the rollout hash, and the guard confirmed', 240, async () => {
      const row = await deviceRow();
      const d = await device(admin, dev);
      const fw = (d.heartbeat?.moduleHealth ?? []).find((m) => m.module === 'firewall');
      return row?.state === 'in_sync' && row.applied_sha256 === sha && fw?.detail?.includes(`sha256:${sha.slice(0, 12)}`)
        && !fw.detail.includes('guard') ? { row, fw } : null;
    }, 5000);
    // Make a few more blocked attempts so the rate-limited NFLOG events are certainly there.
    for (let i = 0; i < 3; i++) { fromNs(18081); intoNs(18090); }
    const blocks = await until('firewall_block events', 120, async () => {
      const { data } = await call('GET', `${FW}/blocks?device=${encodeURIComponent(dev)}&limit=100`, { token: admin });
      const items = data.items ?? [];
      const outb = items.find((e) => e.rule_id === 'block-18081' && e.direction === 'outbound' && e.destination_port === 18081);
      const inb = items.find((e) => e.rule_id === 'default_inbound' && e.direction === 'inbound' && e.destination_port === 18090);
      return outb && inb ? { outb, inb } : null;
    }, 5000);
    prove(`host firewall: policy pilot-fw (sha256 ${sha.slice(0, 12)}) applied by APPLY_FIREWALL_POLICY in the nft table inet securityiq_firewall: `
      + `outbound ${OUT_HOST}:18080 answers (HTTP ${out80.out}) and :18081 is refused; inbound :18091 from the runner answers and :18090 `
      + `is refused by the default inbound block; the control plane stays reachable (HTTP ${proxy.out}); the heartbeat reports `
      + `"${synced.fw.detail.slice(0, 90)}" and the device status is in sync after the rollback window confirmed; firewall_block events `
      + `for rule block-18081 (outbound) and default_inbound (inbound) arrived from the kernel log`);

    // 3. Rollback on lost control plane: apply a change, then cut the agent off.
    const changed = { ...policy, rules: [...policy.rules,
      { id: 'block-18082', direction: 'outbound', action: 'block', protocol: 'tcp', remote_ports: ['18082'], remote_addresses: [OUT_HOST] }] };
    const second = await rollout('pilot-fw-2', changed);
    const sc = await commandEnd(second.commandId);
    if (sc.status !== 'succeeded') fail(`second APPLY ${sc.status}: ${JSON.stringify(sc.result)}`);
    if (!nftTable().out.includes('block-18082')) fail('second policy not in the table');
    const cut = iptables(cutRule);
    if (cut.status !== 0) fail(`could not cut the control plane: ${cut.stderr}`);
    const cutAt = Date.now();
    log('control plane cut for the agent namespace (raw PREROUTING drop of TCP 8443 from siq-host)');
    let restored;
    try {
      restored = await until('the agent to roll back to pilot-fw by itself', 180, async () => {
        const t = nftTable();
        return t.ok && t.out.includes('block-18081') && !t.out.includes('block-18082') ? t : null;
      }, 3000);
    } finally {
      const un = iptables(cutRule.map((a) => (a === '-I' ? '-D' : a)));
      if (un.status !== 0) log(`::warning::could not remove the cut rule: ${un.stderr}`);
    }
    const rolledAfter = Math.round((Date.now() - cutAt) / 1000);
    const rb = await until('the rollback to reach the server after reconnecting', 300, async () => {
      const row = await deviceRow();
      return row?.last_rollback && /unreachable|no control-plane contact/.test(row.last_rollback.reason ?? '')
        && row.last_rollback.reverted_sha256 === second.rollout.section_sha256 ? row : null;
    }, 5000);
    if (!ok200(fromNs(18080)) || ok200(fromNs(18081))) fail('after the rollback the previous policy is not enforced');
    prove(`host firewall: after pilot-fw-2 was applied the agent lost the control plane; ${rolledAfter}s later it had rolled back to pilot-fw `
      + `by itself (block-18082 gone, block-18081 still enforced), and after reconnecting it reported firewall_status rolled_back `
      + `("${rb.last_rollback.reason}"); device state ${rb.state}`);

    // 4. Remove: the table goes, every port answers again.
    const removed = await rollout(null, null, 'remove');
    const rm = await commandEnd(removed.commandId);
    if (rm.status !== 'succeeded') fail(`REMOVE_FIREWALL_POLICY ${rm.status}: ${JSON.stringify(rm.result)}`);
    if (nftTable().ok) fail('the firewall table is still there after REMOVE_FIREWALL_POLICY');
    if (!ok200(fromNs(18081)) || !intoNs(18090).ok) fail('ports still blocked after remove');
    prove('host firewall: a remove rollout (REMOVE_FIREWALL_POLICY) deleted the table; every test port answers again');
  } finally {
    for (const l of listeners) spawnSync('sudo', ['pkill', '-f', l]);
    iptables(cutRule.map((a) => (a === '-I' ? '-D' : a)));
  }
}
