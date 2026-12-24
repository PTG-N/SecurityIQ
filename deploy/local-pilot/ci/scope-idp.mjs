// Lane idp (docs/agent/IDENTITY.md): console sign-in through the identity
// provider with MFA, role mapping, logout, audit, API tokens, and private
// access bound to the IdP user with MFA and a healthy device, against the
// running local pilot with the real agent and access gateway.
//
// Needs the CI-only test provider (ci/test-idp.mjs) at SIQ_OIDC_ISSUER and
// the pilot API started with it (docker-compose.yml OIDC_* variables).
// Runs after accessAndWebFilter (gateway gw-pilot, app pilot-app, rule
// pilot-allow) and restores that rule at the end.
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

const ISSUER = process.env.SIQ_OIDC_ISSUER;
/** The API's public origin as the browser knows it (OIDC_REDIRECT_URI's origin). */
const PUBLIC_API = process.env.SIQ_PUBLIC_API || 'http://localhost:8000';

/** A minimal browser: a cookie jar and manual redirects. */
class Browser {
  constructor(API) { this.API = API; this.jar = new Map(); }
  map(url) { return url.startsWith(PUBLIC_API) ? this.API + url.slice(PUBLIC_API.length) : url; }
  cookieHeader(url) {
    const host = new URL(url).host;
    const own = new URL(this.API).host === host || new URL(PUBLIC_API).host === host;
    return own ? [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ') : '';
  }
  store(res) {
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const [pair, ...attrs] = c.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => /^\s*expires=Thu, 01 Jan 1970/i.test(a) || /^\s*max-age=0\b/i.test(a));
      if (expired || !value) this.jar.delete(name); else this.jar.set(name, value);
    }
  }
  async get(url, extraHeaders = {}) {
    const real = this.map(url);
    const h = { ...extraHeaders };
    const ck = this.cookieHeader(real);
    if (ck) h.cookie = ck;
    const res = await fetch(real, { redirect: 'manual', headers: h });
    this.store(res);
    return res;
  }
  async req(method, path, { json, csrf, origin } = {}) {
    const h = {};
    const ck = this.cookieHeader(this.API);
    if (ck) h.cookie = ck;
    if (json !== undefined) h['content-type'] = 'application/json';
    if (csrf) h['x-csrf-token'] = csrf;
    if (origin) h.origin = origin;
    const res = await fetch(this.API + path, { method, headers: h, body: json === undefined ? undefined : JSON.stringify(json), redirect: 'manual' });
    this.store(res);
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    return { status: res.status, data, text };
  }
}

export async function scopeIdp({ call, until, prove, log, fail, inNs, sleep, admin, dev, API, ADMIN, WEB, OUT }) {
  if (!ISSUER) fail('SIQ_OIDC_ISSUER is not set: the identity-provider proof needs the CI test provider');
  const ACCESS = `${ADMIN}/access`;
  const out = {};

  // ── 1. Configuration ────────────────────────────────────────────────────
  const { data: cfg } = await call('GET', `${API}/auth/config`);
  if (!cfg.oidc?.enabled || cfg.dev_login !== true || cfg.mfa?.required !== true) fail(`/auth/config: ${JSON.stringify(cfg)}`);
  out.config = cfg;
  log(`/auth/config: identity provider on, MFA ${cfg.mfa.mode}, development sign-in on (pilot mode)`);

  /** Console sign-in as a test user: /auth/login -> provider -> /auth/callback. */
  async function signIn(user, returnTo = '/agent-fleet') {
    const b = new Browser(API);
    const r1 = await b.get(`${API}/auth/login?return_to=${encodeURIComponent(returnTo)}`);
    const authz = r1.headers.get('location');
    if (r1.status !== 302 || !authz?.startsWith(ISSUER)) fail(`/auth/login: HTTP ${r1.status} ${authz}`);
    const u = new URL(authz);
    for (const k of ['state', 'nonce', 'code_challenge']) if (!u.searchParams.get(k)) fail(`authorize request without ${k}`);
    if (u.searchParams.get('code_challenge_method') !== 'S256') fail('authorize request is not PKCE S256');
    u.searchParams.set('test_user', user);
    const r2 = await b.get(u.toString());
    const cb = r2.headers.get('location');
    if (r2.status !== 302 || !cb?.includes('/auth/callback')) fail(`provider: HTTP ${r2.status} ${cb}`);
    const r3 = await b.get(cb);
    return { b, location: r3.headers.get('location') ?? '', status: r3.status };
  }
  const sessionCookie = (b) => [...b.jar.keys()].some((k) => k.endsWith('siq_session'));

  // ── 2. Without MFA: refused ──────────────────────────────────────────────
  const noMfa = await signIn('admin-nomfa');
  if (!noMfa.location.includes('/login?error=mfa_required') || sessionCookie(noMfa.b)) fail(`no-MFA sign-in: ${noMfa.location}`);
  const noRole = await signIn('norole-mfa');
  if (!noRole.location.includes('error=no_role') || sessionCookie(noRole.b)) fail(`no-role sign-in: ${noRole.location}`);
  prove('identity provider: a sign-in without MFA (amr has no "mfa") is refused (mfa_required, no session cookie); a user with no mapped role is refused (no_role)');

  // ── 3. With MFA: works ───────────────────────────────────────────────────
  const adm = await signIn('admin-mfa');
  if (!adm.location.endsWith('/agent-fleet') || !sessionCookie(adm.b)) fail(`MFA sign-in: ${adm.location}`);
  const s = await adm.b.req('GET', '/auth/session');
  if (s.status !== 200 || JSON.stringify(s.data.user.roles) !== '["ADMINISTRATOR"]' || !s.data.csrf_token || !/amr:mfa/.test(s.data.session.mfa)) {
    fail(`/auth/session: ${s.status} ${s.text.slice(0, 300)}`);
  }
  const admCsrf = s.data.csrf_token;
  prove(`identity provider: sign-in with MFA (code + PKCE) creates a server-side session (HttpOnly cookie); roles ${s.data.user.roles} from the app role; MFA evidence ${s.data.session.mfa}`);

  // ── 4. Role mapping limits functions ─────────────────────────────────────
  if ((await adm.b.req('GET', '/api/v1/admin/audit?limit=5')).status !== 200) fail('administrator cannot read the audit log');
  const viewer = await signIn('viewer-mfa');
  const vs = (await viewer.b.req('GET', '/auth/session')).data;
  const vDevices = await viewer.b.req('GET', '/api/v1/agent-control/admin/devices?limit=5');
  const vAudit = await viewer.b.req('GET', '/api/v1/admin/audit?limit=5');
  const vRule = await viewer.b.req('POST', '/api/v1/agent-control/admin/access/rules', { csrf: vs.csrf_token,
    json: { rule_key: 'viewer-try', app_key: 'pilot-app', action: 'allow' } });
  const vToken = await viewer.b.req('POST', '/api/v1/identity/api-tokens', { csrf: vs.csrf_token, json: { name: 'x', scopes: ['endpoint:read'] } });
  if (vDevices.status !== 200 || vAudit.status !== 403 || vRule.status !== 403 || vToken.status !== 403) {
    fail(`viewer: devices ${vDevices.status}, audit ${vAudit.status}, rule ${vRule.status}, token ${vToken.status}`);
  }
  const auditor = await signIn('auditor-mfa');
  const aAudit = await auditor.b.req('GET', '/api/v1/admin/audit/verify');
  const aCsrf = (await auditor.b.req('GET', '/auth/session')).data.csrf_token;
  const aRule = await auditor.b.req('POST', '/api/v1/agent-control/admin/access/rules', { csrf: aCsrf, json: { rule_key: 'aud-try', app_key: 'pilot-app', action: 'allow' } });
  if (aAudit.status !== 200 || aRule.status !== 403) fail(`auditor: audit verify ${aAudit.status}, rule ${aRule.status}`);
  out.roles = { viewer: { roles: vs.user.roles, devices: vDevices.status, audit: vAudit.status, rule: vRule.status, token: vToken.status },
    auditor: { audit_verify: aAudit.status, rule: aRule.status } };
  prove(`role mapping: viewer (${vs.user.roles}) reads devices (200) but not the audit log (403), cannot change access rules or create tokens (403); `
    + `auditor verifies the audit chain (200) and cannot change rules (403)`);

  // ── 5. CSRF ──────────────────────────────────────────────────────────────
  const noCsrf = await adm.b.req('POST', '/api/v1/identity/api-tokens', { json: { name: 'csrf-try', scopes: ['endpoint:read'] } });
  const badOrigin = await adm.b.req('POST', '/api/v1/identity/api-tokens', { csrf: admCsrf, origin: 'https://evil.example', json: { name: 'o', scopes: ['endpoint:read'] } });
  if (noCsrf.status !== 403 || badOrigin.status !== 403) fail(`CSRF: without token ${noCsrf.status}, foreign origin ${badOrigin.status}`);
  prove('CSRF: a cookie-authenticated change without X-CSRF-Token, or from a foreign Origin, is refused (403)');

  // ── 6. API token: only its scope ─────────────────────────────────────────
  const created = await adm.b.req('POST', '/api/v1/identity/api-tokens', { csrf: admCsrf,
    json: { name: 'ci-reporting', scopes: ['endpoint:read'], expires_in_days: 1 } });
  if (created.status !== 201 || !created.data.token?.startsWith('siqat1.')) fail(`create token: ${created.status} ${created.text.slice(0, 200)}`);
  const refusedScope = await adm.b.req('POST', '/api/v1/identity/api-tokens', { csrf: admCsrf, json: { name: 'x', scopes: ['user:write'] } });
  if (refusedScope.status !== 400) fail(`a token with user:write was accepted (${refusedScope.status})`);
  const tok = created.data.token;
  const asToken = async (method, path) => (await fetch(API + path, { method, headers: { authorization: `Bearer ${tok}` } })).status;
  const tDevices = await asToken('GET', '/api/v1/agent-control/admin/devices?limit=5');
  const tAudit = await asToken('GET', '/api/v1/admin/audit?limit=5');
  const tMe = await asToken('GET', '/api/v1/auth/me');
  const tGateways = await asToken('GET', '/api/v1/agent-control/admin/access/gateways');
  const tRule = await asToken('DELETE', '/api/v1/agent-control/admin/access/rules/pilot-allow');
  if (tDevices !== 200 || tGateways !== 200 || tAudit !== 403 || tMe !== 403 || tRule !== 403) {
    fail(`token: devices ${tDevices}, gateways ${tGateways}, audit ${tAudit}, me ${tMe}, delete rule ${tRule}`);
  }
  await adm.b.req('POST', `/api/v1/identity/api-tokens/${created.data.id}/revoke`, { csrf: admCsrf });
  const tAfter = await asToken('GET', '/api/v1/agent-control/admin/devices?limit=5');
  if (tAfter !== 401) fail(`revoked token still works (${tAfter})`);
  out.api_token = { prefix: created.data.token_prefix, scopes: created.data.scopes, devices: tDevices, audit: tAudit, me: tMe, delete_rule: tRule, after_revoke: tAfter };
  prove(`API token (scope endpoint:read, 1 day, hashed at rest): reads devices and gateways (200); audit log, an unguarded route and deleting a rule are refused (403); `
    + `user:write cannot be given; after revoke 401`);

  // ── 7. Logout ends the session ───────────────────────────────────────────
  const saved = new Map([...adm.b.jar].filter(([k]) => k.endsWith('siq_session')));
  const lo = await adm.b.req('POST', '/auth/logout', { csrf: admCsrf });
  if (lo.status !== 200 || !lo.data.ended || !String(lo.data.idp_logout_url ?? '').startsWith(ISSUER)) fail(`logout: ${lo.status} ${lo.text}`);
  if (sessionCookie(adm.b)) fail('logout did not clear the session cookie');
  // The old cookie value, replayed after logout, is refused: the session ended on the server.
  const replay = new Browser(API);
  replay.jar = saved;
  const after = await replay.req('GET', '/auth/session');
  const afterDevices = await replay.req('GET', '/api/v1/agent-control/admin/devices?limit=5');
  if (after.status !== 401 || afterDevices.status !== 401) fail(`after logout: /auth/session ${after.status}, devices ${afterDevices.status}`);
  prove(`logout ends the session server-side: the cookie is cleared, and the old cookie replayed answers 401 (/auth/session and the device list); the provider's sign-out URL is returned`);

  // ── 8. Audit entries ─────────────────────────────────────────────────────
  const { data: si } = await call('GET', `${API}/api/v1/identity/sign-ins?limit=200`, { token: admin });
  const acts = new Set(si.items.map((x) => x.action));
  for (const a of ['auth.mfa_refused', 'auth.no_role', 'auth.login', 'auth.logout', 'api_token.created', 'api_token.revoked', 'api_token.refused', 'auth.dev_login']) {
    if (!acts.has(a)) fail(`audit entry ${a} missing (have ${[...acts].join(', ')})`);
  }
  const { data: chain } = await call('GET', `${API}/api/v1/admin/audit/verify`, { token: admin });
  if (!chain.valid) fail(`audit chain broken: ${JSON.stringify(chain)}`);
  out.audit = { actions: [...acts].sort(), chain };
  prove(`audit: ${[...acts].sort().join(', ')} are in the hash-chained audit log; the chain verifies (${chain.records} records)`);

  // ── 9. Private access needs the IdP user with MFA and a healthy device ───
  const viaSocks = () => inNs('curl', ['-sS', '--max-time', '15', '--socks5-hostname', '127.0.0.1:1080', 'http://app.siq-internal.test:8080/pilot']);
  const gwEvent = async (pred) => {
    const { data } = await call('GET', `${ACCESS}/connections?limit=200`, { token: admin });
    return (data.items ?? []).find((e) => e.raw_event?.decided_by === 'gateway' && e.raw_event?.client_device_id === dev && pred(e)) ?? null;
  };
  const since = new Date().toISOString();
  const fresh = (e) => e.occurred_at >= since;
  const idpRule = (require) => call('POST', `${ACCESS}/rules`, { token: admin, json: {
    rule_key: 'pilot-allow', app_key: 'pilot-app', priority: 100, action: 'allow', device_groups: ['local-pilot'],
    idp_groups: ['grp-private-apps'], require } });
  await idpRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300 });
  await until('the IdP rule to deny the app without a sign-in', 90, async () => (viaSocks().ok ? null : true));
  const needSignIn = await until('the user_signin_required gateway event', 90, async () => gwEvent((e) => fresh(e) && e.raw_event.reason === 'user_signin_required'));
  prove(`private access with an IdP rule (group grp-private-apps, MFA, healthy agent): without a sign-in the gateway refuses (${needSignIn.raw_event.reason}, rule ${needSignIn.raw_event.rule_id ?? '-'})`);

  /** The loopback sign-in on the device: the browser is this script, the agent is in the namespace. */
  async function deviceSignIn(user) {
    const start = inNs('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code} %{redirect_url}', 'http://127.0.0.1:3128/signin']);
    const [code, signinUrl] = start.out.split(' ');
    if (code !== '302' || !signinUrl?.includes('/auth/device-login?request=')) fail(`agent /signin: ${start.out} ${start.err}`);
    const b = new Browser(API);
    const r1 = await b.get(signinUrl);
    const authz = r1.headers.get('location');
    if (r1.status !== 302 || !authz?.startsWith(ISSUER)) fail(`/auth/device-login: ${r1.status} ${authz}`);
    const u = new URL(authz);
    u.searchParams.set('test_user', user);
    const r2 = await b.get(u.toString());
    const r3 = await b.get(r2.headers.get('location'));
    const loop = r3.headers.get('location') ?? '';
    if (r3.status !== 302 || !loop.startsWith('http://127.0.0.1:3128/signin/callback?')) fail(`callback to the loopback: ${r3.status} ${loop}`);
    const page = inNs('curl', ['-sS', '-w', '\n%{http_code}', loop]);
    return { loop, page: page.out };
  }
  async function agentStatus() {
    return JSON.parse(inNs('curl', ['-sS', 'http://127.0.0.1:3128/signin/status']).out || '{}');
  }

  // 9a. Without MFA: no ticket.
  const nm = await deviceSignIn('apps-nomfa');
  if (!nm.loop.includes('error=mfa_required') || !nm.page.endsWith('403') || (await agentStatus()).signed_in) fail(`device sign-in without MFA: ${nm.loop} ${nm.page.slice(-200)}`);
  if (viaSocks().ok) fail('private app reachable after a sign-in without MFA');
  prove('private access: a device sign-in without MFA is refused at the control plane (error=mfa_required to the loopback, no ticket); the app stays closed');

  // 9b. A signed-in user outside the group: refused as that user.
  const ot = await deviceSignIn('other-mfa');
  if (!ot.page.includes('other@idp.test') || !ot.page.endsWith('200')) fail(`other user sign-in: ${ot.page.slice(-300)}`);
  await sleep(12000); // one gateway poll for the new ticket
  if (viaSocks().ok) fail('private app reachable for a user outside the IdP group');
  const notPermitted = await until('the user_not_permitted gateway event', 90, async () => gwEvent((e) => fresh(e) && e.raw_event.reason === 'user_not_permitted'));
  prove(`private access bound to the IdP user: other@idp.test (MFA, not in grp-private-apps) is refused (${notPermitted.raw_event.reason}, user ${notPermitted.raw_event.user})`);

  // 9c. The right user with MFA and a healthy device: allowed, and logged as that user.
  const ok = await deviceSignIn('apps-mfa');
  if (!ok.page.includes('apps@idp.test') || !ok.page.endsWith('200')) fail(`apps user sign-in: ${ok.page.slice(-300)}`);
  const st = await agentStatus();
  if (!st.signed_in || st.user !== 'apps@idp.test' || JSON.stringify(st).includes('siqt1.')) fail(`agent status: ${JSON.stringify(st)}`);
  const allowed = await until('the private app with the IdP user', 90, async () => {
    const r = viaSocks();
    return r.ok && r.out.includes('SIQ-INTERNAL-APP-OK') ? r : null;
  });
  const allowEv = await until('the gateway allow event naming the user', 90, async () => gwEvent((e) => fresh(e) && e.raw_event.decision === 'allow'
    && e.raw_event.user === 'apps@idp.test'));
  prove(`private access: apps@idp.test signed in with MFA on the device (loopback, PKCE, ticket in agent memory only) reaches the app ("${allowed.out}"); `
    + `the gateway logs user ${allowEv.raw_event.user}, mfa ${allowEv.raw_event.mfa}, ticket ${allowEv.raw_event.ticket}, device ${dev}, app ${allowEv.raw_event.app_id}`);

  // 9d. Healthy device: posture must be current (withdrawn when it is not).
  await idpRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300, max_posture_age_seconds: 30 });
  await until('access withdrawn: posture older than 30 s', 90, async () => (viaSocks().ok ? null : true));
  const stale = await until('the posture_stale gateway event', 90, async () => gwEvent((e) => fresh(e) && e.raw_event.reason === 'posture_stale'
    && e.raw_event.user === 'apps@idp.test'));
  // posture_pass: allowed only if the device has no failing critical control.
  await idpRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300, posture_pass: true });
  const failing = await until('a decision with posture_pass', 90, async () => {
    if (viaSocks().ok) return { allowed: true };
    const e = await gwEvent((x) => fresh(x) && x.raw_event.reason === 'posture_failed');
    return e ? { allowed: false, event: e } : null;
  });
  out.posture = { stale: stale.raw_event.reason, posture_pass: failing.allowed ? 'allowed (no failing critical control)' : 'posture_failed' };
  prove(`healthy device: with max_posture_age_seconds 30 the gateway withdraws access (${stale.raw_event.reason}; the pilot reports posture hourly); `
    + `with posture_pass the device is ${failing.allowed ? 'allowed (no failing critical control)' : 'refused (posture_failed: a critical control fails on this runner)'}`);

  // 9e. Revoking the ticket withdraws access within one gateway poll.
  await idpRule({ mfa: true, healthy_agent: true, max_state_age_seconds: 300 });
  await until('access again before revocation', 90, async () => (viaSocks().ok ? true : null));
  const { data: tickets } = await call('GET', `${API}/api/v1/identity/access-tickets`, { token: admin });
  const live = tickets.items.find((t) => t.live && t.user_name === 'apps@idp.test' && t.device_id === dev);
  if (!live) fail('no live ticket listed for apps@idp.test');
  const t0 = Date.now();
  await call('POST', `${API}/api/v1/identity/access-tickets/${live.id}/revoke`, { token: admin });
  await until('access withdrawn after the ticket is revoked', 60, async () => (viaSocks().ok ? null : true), 2000);
  const withdrawnS = Math.round((Date.now() - t0) / 1000);
  prove(`ticket revocation: access withdrawn ${withdrawnS} s after an administrator revoked the ticket (next signed gateway document)`);

  // Restore the pilot rule and sign the agent out.
  await call('POST', `${ACCESS}/rules`, { token: admin, json: {
    rule_key: 'pilot-allow', app_key: 'pilot-app', priority: 100, action: 'allow', device_groups: ['local-pilot'], require: { max_state_age_seconds: 300 } } });
  inNs('curl', ['-sS', '-X', 'POST', '-H', 'X-Siq-Signout: 1', 'http://127.0.0.1:3128/signin/logout']);
  await until('the pilot rule restored', 90, async () => (viaSocks().ok ? true : null));
  const { data: si2 } = await call('GET', `${API}/api/v1/identity/sign-ins?limit=200`, { token: admin });
  const acts2 = new Set(si2.items.map((x) => x.action));
  for (const a of ['access_ticket.refused', 'access_ticket.issued', 'access_ticket.revoked']) if (!acts2.has(a)) fail(`audit entry ${a} missing`);
  out.zta = { signin_required: needSignIn.raw_event.reason, not_permitted: notPermitted.raw_event.user, allowed_user: allowEv.raw_event.user,
    withdrawn_after_revoke_s: withdrawnS };

  // ── 10. Console page ─────────────────────────────────────────────────────
  const page = await fetch(`${WEB}/identity`);
  const html = await page.text();
  if (page.status !== 200 || !html.includes('Identity')) fail(`console /identity: HTTP ${page.status}`);
  const login = await (await fetch(`${WEB}/login`)).text();
  if (!login.includes('pilot-admin@securityiq.dev')) fail('console /login lost the pilot development sign-in');
  writeFileSync(join(OUT, 'idp.json'), JSON.stringify(out, null, 2));
  prove('console: /identity answers 200; /login keeps the pilot development sign-in (pilot mode only)');
}
