import { generateKeyPairSync, sign as cryptoSign, KeyObject } from 'node:crypto';
import { ExecutionContext, ForbiddenException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { CapabilitiesGuard } from '../../common/auth/capabilities.guard';
import { capabilitiesFor } from '../../common/auth/capabilities';
import { authModeFrom } from '../../common/auth/principal.middleware';
import { checkMfa, mapIdentity, mfaClaimsRequest, safeReturnTo } from './claims';
import { DEFAULT_ROLE_MAP, IdentityConfigError, cookieNames, loadIdentityConfig, parseRoleMap } from './identity.config';
import { isLoopbackRedirect } from './loopback';
import { OidcClient, OidcError, pkceChallenge } from './oidc';
import { API_TOKEN_PREFIX, SESSION_PREFIX, TokenScopeError, checkScopes, mintTenantToken, tenantOfToken } from './tokens';

const TENANT = '0b6f2f0e-4c1e-4f7a-9a65-3f2b8c1d0e11';
const OIDC_ENV = {
  OIDC_ISSUER: 'https://login.example.test/tenant/v2.0', OIDC_CLIENT_ID: 'client-1', OIDC_CLIENT_SECRET: 's3cret',
  OIDC_REDIRECT_URI: 'https://siq.example.test/auth/callback',
};

describe('identity configuration (IDENTITY.md 2, 10)', () => {
  it('AUTH_MODE is dev only when set explicitly', () => {
    expect(authModeFrom(undefined)).toBe('oidc');
    expect(authModeFrom('')).toBe('oidc');
    expect(authModeFrom('entra')).toBe('oidc');
    expect(authModeFrom('devx')).toBe('oidc');
    expect(authModeFrom(' Dev ')).toBe('dev');
  });

  it('refuses dev mode and insecure cookies in production', () => {
    expect(() => loadIdentityConfig({ NODE_ENV: 'production', AUTH_MODE: 'dev' })).toThrow(IdentityConfigError);
    expect(() => loadIdentityConfig({ NODE_ENV: 'production', AUTH_COOKIE_SECURE: 'false' })).toThrow(/AUTH_COOKIE_SECURE/);
    expect(() => loadIdentityConfig({ AUTH_MFA_MODE: 'off' })).toThrow(/no "off"/);
  });

  it('disables sign-in, with the reason, when OIDC is incomplete or unsafe; never falls back to dev users', () => {
    const none = loadIdentityConfig({ NODE_ENV: 'production' });
    expect(none.oidc).toBeNull();
    expect(none.devLogin).toBe(false);
    expect(none.oidcReason).toMatch(/not configured/);
    expect(loadIdentityConfig({ ...OIDC_ENV, OIDC_CLIENT_SECRET: '' }).oidcReason).toMatch(/client secret/);
    expect(loadIdentityConfig({ ...OIDC_ENV, NODE_ENV: 'production', OIDC_ISSUER: 'http://idp.test' }).oidcReason).toMatch(/https/);
    expect(loadIdentityConfig({ ...OIDC_ENV, OIDC_REDIRECT_URI: 'https://siq.example.test/elsewhere' }).oidcReason).toMatch(/auth\/callback/);
    expect(loadIdentityConfig({ ...OIDC_ENV, OIDC_ALLOWED_ALGS: 'HS256' }).oidcReason).toMatch(/RS256/);
    expect(loadIdentityConfig({ ...OIDC_ENV, OIDC_CLIENT_SECRET: undefined, OIDC_CLIENT_SECRET_FILE: '/nope' }, () => { throw new Error('x'); }).oidc).toBeNull();
    const ok = loadIdentityConfig({ ...OIDC_ENV, OIDC_CLIENT_SECRET: undefined, OIDC_CLIENT_SECRET_FILE: '/run/s' }, () => 'from-file\n');
    expect(ok.oidc?.clientSecret).toBe('from-file');
    expect(ok.oidc?.scopes).toEqual(['openid', 'profile', 'email']);
    expect(ok.publicUrl).toBe('https://siq.example.test');
    expect(loadIdentityConfig({ AUTH_MODE: 'dev' }).devLogin).toBe(true);
  });

  it('parses the role map and refuses unknown roles and the device service principal', () => {
    expect(parseRoleMap('{"g1":"VIEWER"}')).toEqual({ g1: 'VIEWER' });
    expect(parseRoleMap('SecurityIQ.X=ANALYST; 3f0c=ADMINISTRATOR')).toEqual({ 'SecurityIQ.X': 'ANALYST', '3f0c': 'ADMINISTRATOR' });
    expect(() => parseRoleMap('{"g":"ROOT"}')).toThrow(/unknown role/);
    expect(() => parseRoleMap('{"g":"DEVICE_AGENT"}')).toThrow(/unknown role/);
    expect(() => parseRoleMap('nonsense')).toThrow();
    const merged = loadIdentityConfig({ AUTH_ROLE_MAP: '{"g1":"VIEWER"}', AUTH_ROLE_MAP_MERGE: 'true' });
    expect(merged.roleMap).toEqual({ ...DEFAULT_ROLE_MAP, g1: 'VIEWER' });
    expect(loadIdentityConfig({ AUTH_ROLE_MAP: '{"g1":"VIEWER"}' }).roleMap).toEqual({ g1: 'VIEWER' });
  });

  it('uses __Host- cookies when secure', () => {
    expect(cookieNames({ cookie: { secure: true, sameSite: 'strict' } }).session).toBe('__Host-siq_session');
    expect(cookieNames({ cookie: { secure: false, sameSite: 'strict' } }).session).toBe('siq_session');
  });
});

describe('MFA evidence and role mapping (IDENTITY.md 4, 5)', () => {
  it('amr, acr and acrs modes; a missing claim is a refusal', () => {
    expect(checkMfa({ amr: ['pwd', 'mfa'] }, { mode: 'amr', values: ['mfa'] })).toMatchObject({ ok: true, evidence: 'amr:mfa' });
    expect(checkMfa({ amr: ['pwd'] }, { mode: 'amr', values: ['mfa'] }).ok).toBe(false);
    expect(checkMfa({}, { mode: 'amr', values: ['mfa'] })).toMatchObject({ ok: false, claimNames: [] });
    expect(checkMfa({ acr: 'urn:okta:loa:2fa:any' }, { mode: 'acr', values: ['urn:okta:loa:2fa:any'] }).ok).toBe(true);
    expect(checkMfa({ acrs: ['c1'] }, { mode: 'acrs', values: ['c1'] }).ok).toBe(true);
    expect(checkMfa({ acrs: ['c2'], amr: ['mfa'] }, { mode: 'acrs', values: ['c1'] }).ok).toBe(false);
    expect(mfaClaimsRequest({ mode: 'acrs', values: ['c1'] })).toEqual({ id_token: { acrs: { essential: true, values: ['c1'] } } });
    expect(mfaClaimsRequest({ mode: 'amr', values: ['mfa'] })).toBeUndefined();
  });

  it('maps app roles and groups; unmapped users get no role', () => {
    const cfg = { roleClaims: ['roles', 'groups'], roleMap: { ...DEFAULT_ROLE_MAP, 'grp-viewers': 'VIEWER' } };
    const id = mapIdentity({ sub: 's', oid: 'o', preferred_username: 'Alice@Corp.Test', name: 'Alice',
      roles: ['SecurityIQ.Analyst'], groups: ['grp-viewers', 'other'] }, cfg);
    expect(id).toEqual({ subject: 'o', email: 'alice@corp.test', displayName: 'Alice', roles: ['ANALYST', 'VIEWER'],
      idpValues: ['SecurityIQ.Analyst', 'grp-viewers', 'other'] });
    expect(mapIdentity({ sub: 's', groups: ['other'] }, cfg).roles).toEqual([]);
  });

  it('SME roles limit functions; separation of duties holds per role', () => {
    const viewer = capabilitiesFor(['VIEWER']);
    expect(viewer.has('audit:read')).toBe(false);
    expect(viewer.has('response:execute')).toBe(false);
    expect(capabilitiesFor(['COMPLIANCE_AUDIT']).has('audit:read')).toBe(true);
    expect(capabilitiesFor(['ADMINISTRATOR']).has('audit:read')).toBe(true);
    expect(capabilitiesFor(['ADMINISTRATOR']).has('response:approve')).toBe(false);
    expect(capabilitiesFor(['ADMINISTRATOR']).has('rule:approve')).toBe(false);
    expect(capabilitiesFor(['ANALYST']).has('response:execute')).toBe(true);
    expect(capabilitiesFor(['ANALYST']).has('response:approve')).toBe(false);
    expect(capabilitiesFor(['RESPONSE_APPROVER']).has('response:approve')).toBe(true);
    expect(capabilitiesFor(['DETECTION_ENGINEER']).has('rule:approve')).toBe(true);
  });

  it('return_to is a relative console path only', () => {
    expect(safeReturnTo('/agent-fleet?x=1')).toBe('/agent-fleet?x=1');
    for (const bad of ['https://evil.test/', '//evil.test', '/\\evil', 'agent-fleet', '/a\nb', undefined]) expect(safeReturnTo(bad)).toBe('/');
  });

  it('device redirect URIs are loopback only (mirrors Go module.ValidLoopbackRedirect)', () => {
    expect(isLoopbackRedirect('http://127.0.0.1:3128/signin/callback')).toBe(true);
    expect(isLoopbackRedirect('http://[::1]:3128/signin/callback')).toBe(true);
    for (const bad of ['https://127.0.0.1:3128/cb', 'http://localhost:3128/cb', 'http://10.0.0.1:3128/cb', 'http://127.0.0.1/cb',
      'http://127.0.0.1:3128/cb?x=1', 'http://u@127.0.0.1:3128/cb', 'http://127.0.0.1:3128', 'http://127.0.0.1.evil.test:80/cb']) {
      expect(isLoopbackRedirect(bad)).toBe(false);
    }
  });
});

describe('tokens (IDENTITY.md 3.2, 6)', () => {
  it('carry the tenant and are stored as SHA-256', () => {
    const s = mintTenantToken(SESSION_PREFIX, TENANT);
    expect(tenantOfToken(SESSION_PREFIX, s.token)).toBe(TENANT);
    expect(s.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(tenantOfToken(API_TOKEN_PREFIX, s.token)).toBeNull();
    expect(tenantOfToken(SESSION_PREFIX, `${SESSION_PREFIX}not-a-uuid.${'a'.repeat(43)}`)).toBeNull();
    expect(tenantOfToken(SESSION_PREFIX, `${s.token}.extra`)).toBeNull();
  });

  it('API token scopes: known, held by the creator, never approvals or administration', () => {
    const admin = capabilitiesFor(['ADMINISTRATOR']);
    expect(checkScopes(['endpoint:read', 'report:read', 'endpoint:read'], admin)).toEqual(['endpoint:read', 'report:read']);
    expect(() => checkScopes(['response:execute'], admin)).toThrow(/do not hold/);
    expect(() => checkScopes(['user:write'], admin)).toThrow(/cannot be given/);
    expect(() => checkScopes(['api_token:manage'], admin)).toThrow(/cannot be given/);
    expect(() => checkScopes(['policy:approve'], capabilitiesFor(['CISO']))).toThrow(/cannot be given/);
    expect(() => checkScopes(['nope:x'], admin)).toThrow(TokenScopeError);
    expect(() => checkScopes([], admin)).toThrow(TokenScopeError);
  });

  it('an API token reaches only routes guarded by a capability in its scope', () => {
    const reflector = new Reflector();
    const guard = new CapabilitiesGuard(reflector);
    const ctx = (required: string | undefined, principal: any) => {
      const handler = () => undefined;
      if (required) Reflect.defineMetadata('securityiq:capability', required, handler);
      return { getHandler: () => handler, getClass: () => class {}, switchToHttp: () => ({ getRequest: () => ({ principal }) }) } as unknown as ExecutionContext;
    };
    const token = { userId: 'api-token:1', tenantId: TENANT, roles: [], capabilities: new Set(['endpoint:read']), authMethod: 'api_token' };
    expect(guard.canActivate(ctx('endpoint:read', token))).toBe(true);
    expect(() => guard.canActivate(ctx('audit:read', token))).toThrow(ForbiddenException);
    expect(() => guard.canActivate(ctx(undefined, token))).toThrow(ForbiddenException);
    expect(guard.canActivate(ctx(undefined, { ...token, authMethod: 'session' }))).toBe(true);
  });
});

// ── A fake identity provider for the OIDC client ───────────────────────────

function fakeProvider(issuer: string) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: 'jwk' }) as any), kid: 'k1', use: 'sig', alg: 'RS256' };
  const meta = { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` };
  let nextToken = '';
  const fetcher = async (url: string, init?: any) => {
    const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) });
    if (url === `${issuer}/.well-known/openid-configuration`) return json(200, meta);
    if (url === meta.jwks_uri) return json(200, { keys: [jwk] });
    if (url === meta.token_endpoint) {
      const p = new URLSearchParams(init.body);
      if (p.get('code') !== 'good-code' || p.get('client_secret') !== 's3cret' || !p.get('code_verifier')) return json(400, { error: 'invalid_grant' });
      return json(200, { id_token: nextToken });
    }
    return json(404, {});
  };
  const mint = (claims: Record<string, unknown>, opts: { key?: KeyObject; alg?: string; kid?: string } = {}) => {
    const h = Buffer.from(JSON.stringify({ alg: opts.alg ?? 'RS256', kid: opts.kid ?? 'k1', typ: 'JWT' })).toString('base64url');
    const b = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = cryptoSign('sha256', Buffer.from(`${h}.${b}`), opts.key ?? privateKey).toString('base64url');
    return `${h}.${b}.${sig}`;
  };
  return { fetcher, mint, setToken: (t: string) => { nextToken = t; } };
}

describe('OIDC relying party (IDENTITY.md 3.1)', () => {
  const issuer = OIDC_ENV.OIDC_ISSUER;
  const cfg = loadIdentityConfig({ ...OIDC_ENV, OIDC_EXPECTED_TID: 'tid-1' }).oidc!;
  const now = Math.floor(Date.now() / 1000);
  const base = { iss: issuer, aud: 'client-1', sub: 'sub-1', oid: 'oid-1', tid: 'tid-1', nonce: 'n1', iat: now, exp: now + 600, amr: ['mfa'] };

  it('builds an authorization URL with PKCE S256, state, nonce and the claims request', async () => {
    const p = fakeProvider(issuer);
    const c = new OidcClient(cfg, p.fetcher as any);
    const u = new URL(await c.authorizeUrl({ state: 's', nonce: 'n', verifier: 'v'.repeat(43), claims: { id_token: { acrs: {} } } }));
    expect(u.origin + u.pathname).toBe(`${issuer}/authorize`);
    expect(Object.fromEntries(u.searchParams)).toMatchObject({ response_type: 'code', client_id: 'client-1', state: 's', nonce: 'n',
      code_challenge: pkceChallenge('v'.repeat(43)), code_challenge_method: 'S256', redirect_uri: cfg.redirectUri, scope: 'openid profile email' });
    expect(JSON.parse(u.searchParams.get('claims')!)).toEqual({ id_token: { acrs: {} } });
  });

  it('exchanges the code and validates a good ID token', async () => {
    const p = fakeProvider(issuer);
    const c = new OidcClient(cfg, p.fetcher as any);
    p.setToken(p.mint(base));
    const idt = await c.exchange('good-code', 'v'.repeat(43));
    await expect(c.verifyIdToken(idt, 'n1')).resolves.toMatchObject({ oid: 'oid-1' });
    await expect(c.exchange('bad-code', 'v')).rejects.toMatchObject({ code: 'token_exchange_failed' });
  });

  it.each([
    ['wrong issuer', { iss: 'https://evil.test' }, {}],
    ['wrong audience', { aud: 'other' }, {}],
    ['expired', { exp: now - 3600 }, {}],
    ['nonce mismatch', { nonce: 'other' }, {}],
    ['other directory', { tid: 'tid-2' }, {}],
    ['alg none refused', {}, { alg: 'none' }],
    ['HMAC refused', {}, { alg: 'HS256' }],
    ['unknown key', {}, { kid: 'k9' }],
    ['signed by another key', {}, { key: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey }],
  ])('refuses: %s', async (_name, claims, opts) => {
    const p = fakeProvider(issuer);
    const c = new OidcClient(cfg, p.fetcher as any);
    await expect(c.verifyIdToken(p.mint({ ...base, ...claims }, opts as any), 'n1')).rejects.toBeInstanceOf(OidcError);
  });

  it('refuses a discovery document for another issuer', async () => {
    const c = new OidcClient(cfg, (async () => ({ ok: true, status: 200, json: async () => ({ issuer: 'https://evil.test' }), text: async () => '' })) as any);
    await expect(c.metadata()).rejects.toMatchObject({ code: 'provider_misconfigured' });
  });
});
