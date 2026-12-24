// Lane zta (decision 17 item 6, docs/agent/ZTA-BROKER.md): zero-trust access
// without VPN against the running local pilot with the real agent, a real
// access broker and a real app connector (SME ZTA-01, ZTA-02).
//
//   broker (pilot network, published to the agent's namespace) <- outbound
//   connector (pilot + zta-internal networks, listens on nothing)
//   zta-app (zta-internal only: reachable from the connector, nothing else)
//
// Proves: every admin route answers with its documented shape; the device
// reaches the app through broker -> connector with an MFA ticket and a
// healthy laptop; it is refused without a ticket, without MFA, for a user
// outside the group and when posture fails (an open stream is withdrawn,
// timed); no inbound path from the device network or from the broker to the
// app network, and no listening port on the connector (port scans); a
// "rogue broker" holding the broker's key cannot redirect the connector;
// the connector relinks after a broker restart; concurrent streams with
// setup latency. Runs after scopeIdp (gateway pilot, test identity provider).
import { spawn, spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

const ISSUER = process.env.SIQ_OIDC_ISSUER;
const PUBLIC_API = process.env.SIQ_PUBLIC_API || 'http://localhost:8000';
const HOST = (process.env.SIQ_PILOT_HOSTS || '10.200.1.1').split(',')[0].trim();
const ZTA_APP_IP = process.env.SIQ_ZTA_APP_IP || '172.30.233.20';
const APP_URL = 'http://zta-app.siq-internal.test:8080/zta';
const COMPOSE = ['compose', '-f', 'deploy/local-pilot/docker-compose.yml', '--profile', 'zta'];
const PROJECT = 'securityiq-local-pilot';

/** A minimal browser for the device sign-in: a cookie jar and manual redirects. */
class Browser {
  constructor(API) { this.API = API; this.jar = new Map(); }
  map(url) { return url.startsWith(PUBLIC_API) ? this.API + url.slice(PUBLIC_API.length) : url; }
  async get(url) {
    const real = this.map(url);
    const own = new URL(this.API).host === new URL(real).host;
    const headers = own && this.jar.size ? { cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ') } : {};
    const res = await fetch(real, { redirect: 'manual', headers });
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const v = pair.slice(i + 1).trim();
      if (v) this.jar.set(pair.slice(0, i).trim(), v); else this.jar.delete(pair.slice(0, i).trim());
    }
    return res;
  }
}

function docker(...args) {
  return spawnSync('docker', args, { encoding: 'utf8', timeout: 180000 });
}

function dockerEnv(env, ...args) {
  return spawnSync('docker', args, { encoding: 'utf8', timeout: 300000, env: { ...process.env, ...env } });
}

function pct(xs, p) {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.min(s.length - 1, Math.floor(s.length * p))] : null;
}

export async function scopeZta({ call, until, prove, log, fail, inNs, sleep, admin, dev, API, ADMIN, WEB, OUT }) {
  if (!ISSUER) fail('SIQ_OIDC_ISSUER is not set: the zero-trust proof needs the CI test identity provider');
  const ACCESS = `${ADMIN}/access`;
  const out = { endpoints: {} };
  const shape = (name, data, keys) => {
    for (const k of keys) if (!(k in (data ?? {}))) fail(`${name}: response has no "${k}": ${JSON.stringify(data).slice(0, 300)}`);
    out.endpoints[name] = 'ok';
  };
  const viaSocks = (url = APP_URL) => inNs('curl', ['-sS', '--max-time', '15', '--socks5-hostname', '127.0.0.1:1080', url]);
  const brokerEvent = async (pred) => {
    const { data } = await call('GET', `${ACCESS}/access-log?limit=300`, { token: admin });
    return (data.items ?? []).find((e) => e.decided_by === 'broker' && e.laptop === dev && pred(e)) ?? null;
  };
  const since = new Date().toISOString();
  const fresh = (e) => e.occurred_at >= since;

  // ── 1. Catalogue: an app routed through the broker, a rule, a broker, a connector ──
  const { data: app } = await call('POST', `${ACCESS}/apps`, { token: admin, json: {
    app_key: 'zta-app', name: 'Zero-trust test app', hosts: ['zta-app.siq-internal.test'], ports: ['8080', '7000'], route: 'broker' } });
  if (app.route !== 'broker') fail(`app route: ${JSON.stringify(app)}`);
  const ztaRule = (require) => call('POST', `${ACCESS}/rules`, { token: admin, json: {
    rule_key: 'zta-allow', app_key: 'zta-app', priority: 100, action: 'allow', device_groups: ['local-pilot'],
    idp_groups: ['grp-private-apps'], require } });
  await ztaRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300 });
  const { data: brk } = await call('POST', `${ACCESS}/brokers`, { token: admin, json: {
    broker_key: 'brk-pilot', name: 'Local pilot broker', address: `${HOST}:8447`, server_name: HOST,
    connector_address: 'access-broker:8448', connector_server_name: 'access-broker', withdraw_within_seconds: 15 } });
  shape('POST brokers', brk, ['broker_key', 'registration_code', 'enrolment_token', 'connector_address', 'withdraw_within_seconds']);
  const { data: con } = await call('POST', `${ACCESS}/connectors`, { token: admin, json: { connector_key: 'conn-pilot', name: 'Local pilot connector', apps: ['zta-app'] } });
  shape('POST connectors', con, ['connector_key', 'apps', 'registration_code', 'enrolment_token']);
  if (JSON.stringify(con.apps) !== '["zta-app"]') fail(`connector apps: ${JSON.stringify(con.apps)}`);
  // A gateway code is no broker code, and a wrong one is refused: covered by the API specs; here, the right ones.
  log('broker brk-pilot and connector conn-pilot created (one-time codes and single-use tokens shown once)');

  const up = dockerEnv({ SIQ_BROKER_TOKEN: brk.enrolment_token, SIQ_BROKER_CODE: brk.registration_code, SIQ_BROKER_ID: 'brk-pilot',
    SIQ_BROKER_NAMES: `${HOST},access-broker`, SIQ_CONNECTOR_TOKEN: con.enrolment_token, SIQ_CONNECTOR_CODE: con.registration_code,
    SIQ_CONNECTOR_ID: 'conn-pilot' }, ...COMPOSE, 'up', '-d', '--pull', 'never', 'zta-app', 'access-broker', 'access-connector');
  if (up.status !== 0) fail(`docker compose --profile zta up: ${up.stderr}`);
  const t0 = Date.now();
  const online = await until('the broker and the connector to register, poll and link', 240, async () => {
    const { data } = await call('GET', `${ACCESS}/zta`, { token: admin });
    const b = data.brokers.find((x) => x.broker_key === 'brk-pilot');
    const c = data.connectors.find((x) => x.connector_key === 'conn-pilot');
    return b?.state === 'online' && c?.state === 'online' && (b.last_stats?.connector_links ?? 0) >= 1 ? { b, c, data } : null;
  }, 3000);
  shape('GET zta', online.data, ['brokers', 'connectors', 'apps']);
  const appRow = online.data.apps.find((a) => a.app_key === 'zta-app');
  if (!appRow?.available || appRow.connectors[0]?.connector_key !== 'conn-pilot') fail(`zta overview app: ${JSON.stringify(appRow)}`);
  const { data: bl } = await call('GET', `${ACCESS}/brokers`, { token: admin });
  shape('GET brokers', bl, ['items']);
  if (bl.items.some((b) => b.certificate_pem)) fail('GET brokers leaks certificate PEM');
  const { data: cl } = await call('GET', `${ACCESS}/connectors`, { token: admin });
  shape('GET connectors', cl, ['items']);
  const link = cl.items.find((c) => c.connector_key === 'conn-pilot').last_health.brokers[0];
  prove(`broker brk-pilot (device ${online.b.device_id}) and connector conn-pilot (device ${online.c.device_id}) enrolled with single-use tokens, `
    + `registered with one-time codes, poll their signed documents over outbound mTLS, and the connector holds an outbound link to the broker `
    + `(${link.state}, ${link.links} link) ${Math.round((Date.now() - t0) / 1000)} s after start; the console lists zta-app as served by conn-pilot`);

  // ── 2. Device routing: the broker as a gateway entry of kind broker ─────
  const { data: pub } = await call('POST', `${ACCESS}/publish`, { token: admin, json: {
    device_group: 'local-pilot',
    options: { forwards: [
      { listen: '127.0.0.1:17000', app: 'pilot-app', target: 'app.siq-internal.test:7000' },
      { listen: '127.0.0.1:17001', app: 'zta-app', target: 'zta-app.siq-internal.test:7000' }] } } });
  const brokerEntry = (pub.access.gateways ?? []).find((g) => g.id === 'brk-pilot');
  const ztaRoute = (pub.access.apps ?? []).find((a) => a.id === 'zta-app');
  if (brokerEntry?.kind !== 'broker' || !brokerEntry.certificate_pem || JSON.stringify(ztaRoute?.gateways) !== '["brk-pilot"]') {
    fail(`published access section: ${JSON.stringify(pub.access, (k, v) => (k === 'certificate_pem' ? '…' : v))}`);
  }
  await until('the agent to apply the policy with the broker', 240, async () => {
    const { data: d } = await call('GET', `${ADMIN}/devices/${dev}`, { token: admin });
    const h = Object.fromEntries((d.heartbeat?.moduleHealth ?? []).map((m) => [m.module, m]));
    return String(d.policy.applied) === String(pub.version) && h.access?.state === 'healthy' ? d : null;
  });
  log(`policy ${pub.version} applied: zta-app routed to broker brk-pilot (pinned certificate from signed policy)`);

  // ── 3. Denied without a ticket ──────────────────────────────────────────
  await until('refusal without a sign-in', 60, async () => (viaSocks().ok ? null : true));
  const noTicket = await until('the broker user_signin_required event', 90, async () => brokerEvent((e) => fresh(e) && e.reason === 'user_signin_required'));
  prove(`through the broker without a user sign-in: refused (${noTicket.reason}, decided by broker ${noTicket.broker}, laptop ${noTicket.laptop}, app ${noTicket.app})`);

  // Device sign-in through the test identity provider (the agent's loopback flow).
  async function deviceSignIn(user) {
    const start = inNs('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code} %{redirect_url}', 'http://127.0.0.1:3128/signin']);
    const [code, signinUrl] = start.out.split(' ');
    if (code !== '302' || !signinUrl?.includes('/auth/device-login?request=')) fail(`agent /signin: ${start.out} ${start.err}`);
    const b = new Browser(API);
    const r1 = await b.get(signinUrl);
    const u = new URL(r1.headers.get('location'));
    u.searchParams.set('test_user', user);
    const r2 = await b.get(u.toString());
    const r3 = await b.get(r2.headers.get('location'));
    const loop = r3.headers.get('location') ?? '';
    const page = inNs('curl', ['-sS', '-w', '\n%{http_code}', loop]);
    return { loop, page: page.out };
  }

  // ── 4. Denied without MFA (no ticket is issued) and for a user outside the group ──
  const nm = await deviceSignIn('apps-nomfa');
  if (!nm.loop.includes('error=mfa_required')) fail(`sign-in without MFA: ${nm.loop}`);
  if (viaSocks().ok) fail('zta-app reachable after a sign-in without MFA');
  prove('through the broker without MFA: the sign-in is refused (error=mfa_required, no ticket) and the broker keeps refusing the laptop '
    + '(the broker also requires the ticket\'s MFA flag; unit test TestDeniedByIdentityMFAGroupAndPosture covers a ticket without it)');
  const ot = await deviceSignIn('other-mfa');
  if (!ot.page.endsWith('200')) fail(`other user sign-in: ${ot.page.slice(-200)}`);
  await sleep(8000);
  if (viaSocks().ok) fail('zta-app reachable for a user outside grp-private-apps');
  const notPermitted = await until('the broker user_not_permitted event', 90, async () => brokerEvent((e) => fresh(e) && e.reason === 'user_not_permitted'));
  prove(`through the broker for a user outside the group: refused (${notPermitted.reason}, user ${notPermitted.user}, MFA ${notPermitted.mfa})`);

  // ── 5. Allowed: the right user with MFA and a healthy laptop ────────────
  const ok = await deviceSignIn('apps-mfa');
  if (!ok.page.endsWith('200')) fail(`apps user sign-in: ${ok.page.slice(-200)}`);
  const allowed = await until('zta-app through broker and connector', 90, async () => {
    const r = viaSocks();
    return r.ok && r.out.includes('SIQ-INTERNAL-APP-OK /zta') ? r : null;
  });
  const allowEv = await until('the broker allow event', 90, async () => brokerEvent((e) => fresh(e) && e.decision === 'allow' && e.user === 'apps@idp.test'));
  const httpProxy = inNs('curl', ['-sS', '--max-time', '15', '-x', 'http://127.0.0.1:3128', APP_URL]);
  if (!httpProxy.out.includes('SIQ-INTERNAL-APP-OK')) fail(`HTTP proxy through the broker: ${httpProxy.err || httpProxy.out}`);
  prove(`ZTA-01: laptop ${dev} reaches zta-app ("${allowed.out}") through broker ${allowEv.broker} -> connector ${allowEv.connector} `
    + `with apps@idp.test signed in with MFA and a healthy laptop (rule ${allowEv.rule}); stream setup ${allowEv.setup_ms} ms at the broker; `
    + 'SOCKS5 and the HTTP proxy both work; the access log names user, laptop, application and decision');
  out.allowed = allowEv;

  // ── 6. No inbound path: port scans ──────────────────────────────────────
  const scan = (host, ports, timeout = 1.0) => inNs('python3', ['-c', `
import socket, concurrent.futures as cf, json
host, ports = ${JSON.stringify(host)}, ${JSON.stringify(ports)}
def probe(p):
    s = socket.socket(); s.settimeout(${timeout})
    try:
        s.connect((host, p)); return p
    except Exception:
        return None
    finally:
        s.close()
with cf.ThreadPoolExecutor(256) as ex:
    print(json.dumps(sorted(p for p in ex.map(probe, ports) if p)))`]);
  const appPorts = [22, 80, 443, 7000, 8080, 8443, 3000, 5432];
  const direct = scan(ZTA_APP_IP, appPorts);
  if (!direct.ok || direct.out !== '[]') fail(`device namespace -> internal app network scan found ${direct.out} ${direct.err}`);
  const connIp = docker('inspect', '-f', `{{(index .NetworkSettings.Networks "${PROJECT}_pilot").IPAddress}}`, `${PROJECT}-access-connector-1`).stdout.trim();
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(connIp)) fail(`connector address: ${connIp}`);
  // Full TCP scan of the connector from a container on the same network (no host firewall in between).
  const connScan = docker('run', '--rm', '--network', `${PROJECT}_pilot`, '--entrypoint', 'node', 'securityiq-local-pilot/api-migrate:latest', '-e',
    `const net=require('net');const host='${connIp}';let next=1,done=0,open=[];const N=65535;`
    + `function go(){if(next>N)return;const p=next++;const s=net.connect({host,port:p,timeout:1000});`
    + `const fin=()=>{if(s._siq)return;s._siq=1;s.destroy();if(++done===N){console.log(JSON.stringify(open));}else go()};`
    + `s.on('connect',()=>{open.push(p);fin()});s.on('timeout',fin);s.on('error',fin)}for(let i=0;i<400;i++)go()`);
  const connOpen = (connScan.stdout || '').trim();
  if (connScan.status !== 0 || connOpen !== '[]') fail(`connector ${connIp} has open ports: ${connOpen} ${connScan.stderr}`);
  const listen = docker('exec', `${PROJECT}-access-connector-1`, 'netstat', '-ltn');
  const listening = (listen.stdout || '').split('\n').filter((l) => /LISTEN/.test(l));
  if (listening.length) fail(`connector listens: ${listening.join(' | ')}`);
  const fromBroker = docker('run', '--rm', '--network', `container:${PROJECT}-access-broker-1`, '--entrypoint', 'node', 'securityiq-local-pilot/api-migrate:latest',
    '-e', `const net=require('net');let n=0,open=[];for(const p of ${JSON.stringify(appPorts)}){const s=net.connect({host:'${ZTA_APP_IP}',port:p,timeout:1500});`
      + `s.on('connect',()=>{open.push(p);s.destroy()});s.on('timeout',()=>s.destroy());s.on('error',()=>{});s.on('close',()=>{if(++n===${appPorts.length})console.log(JSON.stringify(open))})}`);
  if (fromBroker.status !== 0 || fromBroker.stdout.trim() !== '[]') fail(`broker -> internal app scan: ${fromBroker.stdout} ${fromBroker.stderr}`);
  prove(`ZTA-01.2 no inbound path: from the device network the internal app ${ZTA_APP_IP} answers on none of ports ${appPorts.join(',')}; `
    + `from the internet-facing broker's own network namespace neither; a full 65,535-port scan of the connector (${connIp}) finds no open port `
    + 'and netstat in the connector shows no listening socket: the app is reached only over the connector\'s outbound link');
  out.scan = { device_to_app: direct.out, broker_to_app: fromBroker.stdout.trim(), connector_open_ports: connOpen };

  // ── 7. Load: concurrent streams through broker and connector ────────────
  const N = Number(process.env.SIQ_ZTA_LOAD || 100);
  const load = inNs('python3', ['-c', `
import socket, struct, threading, time, json
N = ${N}
host = b"zta-app.siq-internal.test"
res, lock = [], threading.Lock()
gate = threading.Event()
def one(i):
    gate.wait()
    t0 = time.monotonic()
    try:
        s = socket.create_connection(("127.0.0.1", 1080), timeout=30)
        s.sendall(b"\\x05\\x01\\x00"); s.recv(2)
        s.sendall(b"\\x05\\x01\\x00\\x03" + bytes([len(host)]) + host + struct.pack(">H", 7000))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0: raise Exception("socks reply %r" % rep)
        setup = time.monotonic() - t0
        msg = ("stream-%d" % i).encode()
        s.sendall(msg); got = b""
        while len(got) < len(msg):
            d = s.recv(64)
            if not d: break
            got += d
        if got != msg: raise Exception("echo %r" % got)
        with lock: res.append(("ok", setup))
        time.sleep(1.0)
        s.close()
    except Exception as e:
        with lock: res.append(("err", str(e)))
ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
[t.start() for t in ts]; t0 = time.monotonic(); gate.set(); [t.join() for t in ts]
ok = sorted(x[1] for x in res if x[0] == "ok")
errs = [x[1] for x in res if x[0] == "err"]
pct = lambda p: round(ok[min(len(ok)-1, int(len(ok)*p))]*1000, 1) if ok else None
print(json.dumps({"n": N, "ok": len(ok), "errors": errs[:5], "wall_ms": round((time.monotonic()-t0)*1000), "p50_ms": pct(0.5), "p95_ms": pct(0.95), "max_ms": pct(0.999)}))`]);
  let loadRes;
  try { loadRes = JSON.parse(load.out); } catch { fail(`load test output: ${load.out} ${load.err}`); }
  if (loadRes.ok !== N) fail(`load: ${loadRes.ok}/${N} streams succeeded: ${JSON.stringify(loadRes.errors)}`);
  const { data: bl2 } = await call('GET', `${ACCESS}/brokers`, { token: admin });
  const bs = bl2.items.find((b) => b.broker_key === 'brk-pilot').last_stats ?? {};
  prove(`load: ${N} concurrent streams (one laptop, SOCKS5 -> agent -> broker -> connector -> app echo) all succeeded in ${loadRes.wall_ms} ms; `
    + `setup latency at the device p50 ${loadRes.p50_ms} ms, p95 ${loadRes.p95_ms} ms, max ${loadRes.max_ms} ms; broker-side setup p50 ${bs.setup_ms_p50} ms p95 ${bs.setup_ms_p95} ms`);
  out.load = { device: loadRes, broker: { p50: bs.setup_ms_p50, p95: bs.setup_ms_p95 } };

  // ── 8. ZTA-02.2: posture fails -> an open stream is withdrawn, timed ────
  const psql = (sql) => docker(...COMPOSE, 'exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', 'securityiq', '-v', 'ON_ERROR_STOP=1', '-tAc', sql);
  const probe = spawn('sudo', ['ip', 'netns', 'exec', process.env.SIQ_NETNS || 'siqagent', 'python3', '-u', '-c', `
import socket, time
s = socket.create_connection(("127.0.0.1", 17001), timeout=10)
s.settimeout(5)
s.sendall(b"hello"); assert s.recv(5) == b"hello"
print("OPEN", flush=True)
while True:
    try:
        s.sendall(b"x")
        d = s.recv(1)
        if not d: raise Exception("eof")
    except Exception as e:
        print("CLOSED %d %s" % (int(time.time()*1000), e), flush=True); break
    time.sleep(0.25)`]);
  let probeOut = '';
  probe.stdout.on('data', (d) => { probeOut += d; });
  probe.stderr.on('data', (d) => { probeOut += d; });
  await until('the long-lived stream through the broker to open', 60, async () => (probeOut.includes('OPEN') ? true : null), 500);
  const tFail = Date.now();
  const ins = psql(`INSERT INTO rule_result (tenant_id, device_id, rule_id, rule_version, rule_status, name, severity, domain, state, reason, actionable, evaluated_at)
    SELECT tenant_id, device_id, 'siq-zta-ci-posture', '1', 'active', 'CI: protection not running (zta e2e)', 'critical', 'ci', 'fail', 'CI fixture', true, now()
      FROM device_agent WHERE device_id = '${dev.replace(/'/g, '')}' RETURNING id`);
  if (ins.status !== 0) fail(`posture failure fixture: ${ins.stderr}`);
  await ztaRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300, posture_pass: true });
  await until('the open stream to be withdrawn', 120, async () => (probeOut.includes('CLOSED') ? true : null), 500);
  const closedAt = Number(/CLOSED (\d+)/.exec(probeOut)[1]);
  const withdrawnS = Math.round((closedAt - tFail) / 100) / 10;
  const revoke = await until('the broker revoke event', 90, async () => brokerEvent((e) => e.decision === 'revoke' && e.occurred_at >= new Date(tFail).toISOString()));
  if (viaSocks().ok) fail('zta-app reachable with failing posture');
  const denied = await until('the posture_failed refusal', 90, async () => brokerEvent((e) => e.reason === 'posture_failed' && e.occurred_at >= new Date(tFail).toISOString()));
  if (withdrawnS > 15 + 5) fail(`withdrawal took ${withdrawnS} s, more than withdraw_within_seconds 15 (+5 s margin)`);
  prove(`ZTA-02.2: with posture failing (a critical control recorded as failing) the open stream was withdrawn ${withdrawnS} s later `
    + `(broker setting withdraw_within_seconds 15; revoke reason ${revoke.revoked_reason}), and a new attempt is refused (${denied.reason})`);
  out.withdrawal = { seconds: withdrawnS, configured: 15, revoked_reason: revoke.revoked_reason };
  psql(`DELETE FROM rule_result WHERE rule_id = 'siq-zta-ci-posture'`);
  await ztaRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300 });
  await until('access again after posture recovers', 90, async () => (viaSocks().ok ? true : null));

  // ── 9. A rogue broker cannot redirect the connector; then broker restart and relink ──
  const stop = docker(...COMPOSE, 'stop', 'access-broker');
  if (stop.status !== 0) fail(`stop broker: ${stop.stderr}`);
  const rogue = docker('run', '--rm', '--name', 'zta-rogue', '--user', '10001', '--network', `${PROJECT}_pilot`, '--network-alias', 'access-broker',
    '-v', `${PROJECT}_broker-data:/b:ro`, '-v', `${process.cwd()}/deploy/local-pilot/ci/zta-rogue-broker.mjs:/ci/rogue.mjs:ro`,
    '--entrypoint', 'node', 'securityiq-local-pilot/api-migrate:latest', '/ci/rogue.mjs');
  let rr;
  try { rr = JSON.parse((rogue.stdout || '').trim().split('\n').pop()); } catch { fail(`rogue broker: ${rogue.stdout} ${rogue.stderr}`); }
  if (rr.error) fail(`rogue broker: ${rr.error} ${rogue.stderr}`);
  const leaked = rr.refused.filter((x) => x.status !== 403 || x.reason !== 'not_an_app');
  if (leaked.length) fail(`connector dialled unlisted targets: ${JSON.stringify(leaked)}`);
  if (rr.listed.status !== 200 || !String(rr.listed.body).includes('SIQ-INTERNAL-APP-OK')) fail(`rogue broker listed target: ${JSON.stringify(rr.listed)}`);
  prove(`no open proxy: a rogue broker holding the broker's private key got the connector's outbound link and asked for ${rr.refused.length} targets `
    + `outside its signed configuration (${rr.refused.map((x) => x.target).join(', ')}); the connector refused every one (403 not_an_app) `
    + 'and served only its listed app target');
  out.rogue = rr;
  const restart = Date.now();
  const st = docker(...COMPOSE, 'start', 'access-broker');
  if (st.status !== 0) fail(`start broker: ${st.stderr}`);
  await until('the connector to relink to the restarted broker', 180, async () => {
    const { data } = await call('GET', `${ACCESS}/brokers`, { token: admin });
    const b = data.items.find((x) => x.broker_key === 'brk-pilot');
    return b?.last_stats?.connector_links >= 1 && new Date(b.last_seen_at).getTime() > restart ? b : null;
  }, 2000);
  const relinkS = Math.round((Date.now() - restart) / 1000);
  const again = await until('zta-app after the broker restart', 120, async () => {
    const r = viaSocks();
    return r.ok && r.out.includes('SIQ-INTERNAL-APP-OK') ? r : null;
  });
  prove(`broker restart: the connector relinked (backoff with jitter) and the laptop reached zta-app again ${relinkS} s after the broker started ("${again.out}")`);
  out.restart = { relink_seconds: relinkS };

  // ── 10. Connector refusals are logged; access log shape; withdrawal setting ──
  const { data: logRows } = await call('GET', `${ACCESS}/access-log?limit=300`, { token: admin });
  shape('GET access-log', logRows, ['items']);
  const conRefusal = logRows.items.find((e) => e.decided_by === 'connector' && e.reason === 'not_an_app');
  for (const k of ['occurred_at', 'decision', 'reason', 'user', 'laptop', 'app', 'decided_by']) if (!(k in logRows.items[0])) fail(`access-log row has no ${k}`);
  if (!conRefusal) log('note: the connector refusal events were not uploaded yet (the connector was relinking)');
  const { data: wd } = await call('POST', `${ACCESS}/brokers/brk-pilot/withdraw`, { token: admin, json: { withdraw_within_seconds: 60 } });
  shape('POST brokers/:key/withdraw', wd, ['broker_key', 'withdraw_within_seconds']);
  await call('POST', `${ACCESS}/brokers/brk-pilot/withdraw`, { token: admin, json: { withdraw_within_seconds: 5 }, ok: [400] });
  const { data: ca } = await call('POST', `${ACCESS}/connectors/conn-pilot/apps`, { token: admin, json: { apps: ['zta-app'] } });
  shape('POST connectors/:key/apps', ca, ['connector_key', 'apps']);
  await call('POST', `${ACCESS}/connectors/conn-pilot/enabled`, { token: admin, json: { enabled: true } });
  out.endpoints['POST connectors/:key/enabled'] = 'ok';
  await call('POST', `${ACCESS}/brokers/brk-pilot/enabled`, { token: admin, json: { enabled: true } });
  out.endpoints['POST brokers/:key/enabled'] = 'ok';
  prove(`zta admin routes answer with their documented shapes (${Object.keys(out.endpoints).join('; ')}); the access log has `
    + `${logRows.items.length} broker/connector rows${conRefusal ? ', including the connector\'s own refusal of the rogue requests' : ''}`);

  // Console page and sign-out.
  const page = await fetch(`${WEB}/access`);
  if (page.status !== 200) fail(`console /access: HTTP ${page.status}`);
  inNs('curl', ['-sS', '-X', 'POST', '-H', 'X-Siq-Signout: 1', 'http://127.0.0.1:3128/signin/logout']);
  writeFileSync(join(OUT, 'zta.json'), JSON.stringify(out, null, 2));
  return out;
}
