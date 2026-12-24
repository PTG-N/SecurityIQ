// CI ONLY: a small OpenID Connect provider for the local-pilot end-to-end
// test (lane idp, docs/agent/IDENTITY.md section 11). It is never copied
// into an image and never used outside CI or a developer's own pilot.
//
// Discovery, JWKS, authorize (code + PKCE S256), token (client_secret_post)
// and end_session. The user is chosen with ?test_user=<name> on /authorize
// (a test cannot type into a sign-in form); each user has fixed claims,
// some with "mfa" in amr and some without.
//
//   node test-idp.mjs
//   env: TEST_IDP_ISSUER (http://10.200.1.1:9400), TEST_IDP_LISTEN (host:port,
//        default from the issuer), TEST_IDP_CLIENT_ID, TEST_IDP_CLIENT_SECRET,
//        TEST_IDP_REDIRECT_URIS (comma-separated, exact match)
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:http';

const ISSUER = (process.env.TEST_IDP_ISSUER || 'http://127.0.0.1:9400').replace(/\/+$/, '');
const issuerUrl = new URL(ISSUER);
const [LISTEN_HOST, LISTEN_PORT] = (process.env.TEST_IDP_LISTEN || `${issuerUrl.hostname}:${issuerUrl.port || 80}`).split(':');
const CLIENT_ID = process.env.TEST_IDP_CLIENT_ID || 'securityiq-ci';
const CLIENT_SECRET = process.env.TEST_IDP_CLIENT_SECRET;
const REDIRECTS = (process.env.TEST_IDP_REDIRECT_URIS || '').split(',').map((s) => s.trim()).filter(Boolean);
if (!CLIENT_SECRET || !REDIRECTS.length) {
  console.error('TEST_IDP_CLIENT_SECRET and TEST_IDP_REDIRECT_URIS are required');
  process.exit(2);
}

// Test users. Values only; nothing here is a real account.
const USERS = {
  'admin-mfa': { sub: 'u-admin', oid: 'oid-admin', email: 'admin@idp.test', name: 'Test Admin', roles: ['SecurityIQ.Administrator'], amr: ['pwd', 'mfa'] },
  'admin-nomfa': { sub: 'u-admin-nomfa', oid: 'oid-admin-nomfa', email: 'admin-nomfa@idp.test', name: 'Test Admin (no MFA)', roles: ['SecurityIQ.Administrator'], amr: ['pwd'] },
  'viewer-mfa': { sub: 'u-viewer', oid: 'oid-viewer', email: 'viewer@idp.test', name: 'Test Viewer', roles: ['SecurityIQ.Viewer'], amr: ['pwd', 'mfa'] },
  'auditor-mfa': { sub: 'u-auditor', oid: 'oid-auditor', email: 'auditor@idp.test', name: 'Test Auditor', roles: ['SecurityIQ.Auditor'], amr: ['pwd', 'mfa'] },
  'norole-mfa': { sub: 'u-norole', oid: 'oid-norole', email: 'norole@idp.test', name: 'Test No Role', roles: [], amr: ['pwd', 'mfa'] },
  'apps-mfa': { sub: 'u-apps', oid: 'oid-apps', email: 'apps@idp.test', name: 'Test Private Apps', roles: ['SecurityIQ.Viewer'], groups: ['grp-private-apps'], amr: ['pwd', 'mfa'] },
  'apps-nomfa': { sub: 'u-apps-nomfa', oid: 'oid-apps-nomfa', email: 'apps-nomfa@idp.test', name: 'Test Private Apps (no MFA)', roles: ['SecurityIQ.Viewer'], groups: ['grp-private-apps'], amr: ['pwd'] },
  'other-mfa': { sub: 'u-other', oid: 'oid-other', email: 'other@idp.test', name: 'Test Other', roles: ['SecurityIQ.Viewer'], groups: ['grp-other'], amr: ['pwd', 'mfa'] },
};

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const KID = `ci-${randomBytes(4).toString('hex')}`;
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: KID, use: 'sig', alg: 'RS256' };
const codes = new Map(); // code -> {user, nonce, challenge, redirect, exp}

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(user, nonce) {
  const now = Math.floor(Date.now() / 1000);
  const { sub, oid, email, name, roles, groups, amr } = USERS[user];
  const claims = { iss: ISSUER, aud: CLIENT_ID, sub, oid, email, preferred_username: email, name, roles, amr, nonce, iat: now, exp: now + 600 };
  if (groups) claims.groups = groups;
  const head = b64({ alg: 'RS256', kid: KID, typ: 'JWT' });
  const body = b64(claims);
  return `${head}.${body}.${sign('sha256', Buffer.from(`${head}.${body}`), privateKey).toString('base64url')}`;
}

function send(res, status, body, headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, { 'content-type': typeof body === 'string' ? 'text/plain' : 'application/json', 'cache-control': 'no-store', ...headers });
  res.end(text);
}

const server = createServer(async (req, res) => {
  const u = new URL(req.url, ISSUER);
  if (req.method === 'GET' && u.pathname === '/.well-known/openid-configuration') {
    return send(res, 200, {
      issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks`,
      end_session_endpoint: `${ISSUER}/logout`, response_types_supported: ['code'], subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_post'],
    });
  }
  if (req.method === 'GET' && u.pathname === '/jwks') return send(res, 200, { keys: [jwk] });
  if (req.method === 'GET' && u.pathname === '/logout') return send(res, 200, 'signed out of the test provider\n');
  if (req.method === 'GET' && u.pathname === '/authorize') {
    const q = Object.fromEntries(u.searchParams);
    if (q.client_id !== CLIENT_ID || q.response_type !== 'code' || !REDIRECTS.includes(q.redirect_uri)) return send(res, 400, 'bad client, response type or redirect uri\n');
    if (q.code_challenge_method !== 'S256' || !q.code_challenge || !q.state || !q.nonce) return send(res, 400, 'PKCE S256, state and nonce are required\n');
    if (!(q.scope || '').split(' ').includes('openid')) return send(res, 400, 'scope must include openid\n');
    if (!USERS[q.test_user]) return send(res, 400, `pick a test user with test_user=: ${Object.keys(USERS).join(', ')}\n`);
    const code = randomBytes(24).toString('base64url');
    codes.set(code, { user: q.test_user, nonce: q.nonce, challenge: q.code_challenge, redirect: q.redirect_uri, exp: Date.now() + 60_000 });
    const to = new URL(q.redirect_uri);
    to.searchParams.set('code', code);
    to.searchParams.set('state', q.state);
    return send(res, 302, '', { location: to.toString() });
  }
  if (req.method === 'POST' && u.pathname === '/token') {
    let raw = '';
    for await (const chunk of req) { raw += chunk; if (raw.length > 16384) return send(res, 413, { error: 'too_large' }); }
    const p = new URLSearchParams(raw);
    if (p.get('client_id') !== CLIENT_ID || p.get('client_secret') !== CLIENT_SECRET) return send(res, 401, { error: 'invalid_client' });
    const c = codes.get(p.get('code') || '');
    codes.delete(p.get('code') || '');
    if (!c || c.exp < Date.now() || p.get('grant_type') !== 'authorization_code' || p.get('redirect_uri') !== c.redirect) {
      return send(res, 400, { error: 'invalid_grant' });
    }
    const challenge = createHash('sha256').update(p.get('code_verifier') || '').digest('base64url');
    if (challenge !== c.challenge) return send(res, 400, { error: 'invalid_grant', error_description: 'PKCE' });
    return send(res, 200, { token_type: 'Bearer', expires_in: 600, id_token: idToken(c.user, c.nonce), access_token: randomBytes(16).toString('hex') });
  }
  return send(res, 404, 'not found\n');
});

server.listen(Number(LISTEN_PORT), LISTEN_HOST, () => console.log(`test OIDC provider ${ISSUER} on ${LISTEN_HOST}:${LISTEN_PORT}`));
