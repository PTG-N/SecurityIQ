/**
 * Lane idp against a REAL Postgres (forced RLS, non-owner role): sign-in
 * with and without MFA, roles, sessions (idle expiry, logout), API tokens,
 * the device private-access sign-in and the audit entries.
 * Runs only when DATABASE_URL is set (api.yml postgres job).
 */
import { generateKeyPairSync, randomUUID, sign as cryptoSign } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { verifyChain } from '../../common/audit/hash-chain';
import { capabilitiesFor } from '../../common/auth/capabilities';
import * as entities from '../../entities';
import { loadIdentityConfig } from './identity.config';
import { IdentityService } from './identity.service';
import { OidcClient, pkceChallenge } from './oidc';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

const ISSUER = 'https://idp.example.test';

/** A provider that answers the token endpoint with whatever ID token the test sets. */
function provider() {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: 'jwk' }) as any), kid: 'k1', use: 'sig' };
  let claims: Record<string, unknown> = {};
  let lastAuthorize: URL | null = null;
  const fetcher = async (url: string) => {
    const json = (body: unknown) => ({ ok: true, status: 200, json: async () => body, text: async () => '' });
    if (url.endsWith('/.well-known/openid-configuration')) {
      return json({ issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks`,
        end_session_endpoint: `${ISSUER}/logout` });
    }
    if (url.endsWith('/jwks')) return json({ keys: [jwk] });
    const now = Math.floor(Date.now() / 1000);
    const nonce = lastAuthorize?.searchParams.get('nonce');
    const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1' })).toString('base64url');
    const b = Buffer.from(JSON.stringify({ iss: ISSUER, aud: 'siq', iat: now, exp: now + 300, nonce, ...claims })).toString('base64url');
    const s = cryptoSign('sha256', Buffer.from(`${h}.${b}`), privateKey).toString('base64url');
    return json({ id_token: `${h}.${b}.${s}` });
  };
  return {
    fetcher,
    as: (c: Record<string, unknown>) => { claims = c; },
    authorized: (u: string) => { lastAuthorize = new URL(u); return lastAuthorize; },
  };
}

describeDb('identity (Postgres)', () => {
  let owner: DataSource;
  let ds: DataSource;
  let ids: IdentityService;
  let idp: ReturnType<typeof provider>;
  const tenantId = randomUUID();
  const slug = `idp-${tenantId.slice(0, 8)}`;

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [tenantId, slug, 'idp spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'],
      entities: Object.values(entities).filter((e: any) => typeof e === 'function') as any });
    await ds.initialize();
    const cfg = loadIdentityConfig({
      AUTH_TENANT: slug, OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: 'siq', OIDC_CLIENT_SECRET: 'x',
      OIDC_REDIRECT_URI: 'http://localhost:8000/auth/callback', WEB_ORIGIN: 'http://localhost:3100',
      AUTH_ROLE_MAP: '{"grp-viewers":"VIEWER"}', AUTH_ROLE_MAP_MERGE: 'true', AUTH_SESSION_IDLE_MINUTES: '5',
    });
    idp = provider();
    const audit = new AuditService({ manager: ds.manager } as any);
    ids = IdentityService.withClient(ds, audit, cfg, new OidcClient(cfg.oidc!, idp.fetcher as any));
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  async function signIn(claims: Record<string, unknown>, returnTo = '/agent-fleet') {
    const { url, binding } = await ids.startLogin(returnTo);
    const state = idp.authorized(url).searchParams.get('state')!;
    idp.as(claims);
    return ids.callback({ code: 'c', state }, binding, { ip: '127.0.0.1', ua: 'jest' });
  }

  const actions = async () => (await owner.query(
    `SELECT action, actor, payload FROM audit_log WHERE tenant_id = $1 ORDER BY sequence`, [tenantId])) as any[];

  it('refuses a sign-in without MFA, and one without a role', async () => {
    const r = await signIn({ sub: 'u1', oid: 'oid-1', email: 'nomfa@corp.test', roles: ['SecurityIQ.Analyst'], amr: ['pwd'] });
    expect(r.sessionToken).toBeUndefined();
    expect(r.redirect).toBe('http://localhost:3100/login?error=mfa_required');
    const nr = await signIn({ sub: 'u2', email: 'norole@corp.test', roles: ['Something.Else'], amr: ['mfa'] });
    expect(nr.redirect).toContain('error=no_role');
    const a = await actions();
    expect(a.find((x) => x.action === 'auth.mfa_refused')).toMatchObject({ actor: 'nomfa@corp.test' });
    expect(a.find((x) => x.action === 'auth.mfa_refused').payload.claim_names).toEqual(['amr']);
    expect(a.some((x) => x.action === 'auth.no_role')).toBe(true);
  });

  it('refuses a replayed state and a callback from another browser', async () => {
    const { url, binding } = await ids.startLogin('/');
    const state = idp.authorized(url).searchParams.get('state')!;
    idp.as({ sub: 'u3', email: 'a@corp.test', roles: ['SecurityIQ.Viewer'], amr: ['mfa'] });
    expect((await ids.callback({ code: 'c', state }, 'another-browser', {})).redirect).toContain('error=browser_mismatch');
    expect((await ids.callback({ code: 'c', state }, binding, {})).redirect).toContain('error=expired_or_used_state');
  });

  it('signs in with MFA, maps roles, keeps a server-side session, and logout ends it', async () => {
    const r = await signIn({ sub: 'u4', oid: 'oid-4', preferred_username: 'Viewer@Corp.Test', name: 'Vi Ewer',
      groups: ['grp-viewers'], amr: ['pwd', 'mfa'] });
    expect(r.redirect).toBe('http://localhost:3100/agent-fleet');
    expect(r.sessionToken).toMatch(/^siqs1\./);
    const p = await ids.resolveSession(r.sessionToken!);
    expect(p).toMatchObject({ email: 'viewer@corp.test', roles: ['VIEWER'], authMethod: 'session', tenantId });
    expect(p!.capabilities.has('audit:read')).toBe(false);
    const [row] = await owner.query('SELECT token_hash FROM auth_session WHERE id = $1', [p!.sessionId]);
    expect(row.token_hash).not.toContain(r.sessionToken); // only the hash is stored
    const info = await ids.sessionInfo(p!, r.sessionToken!);
    expect(info.csrf_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const out = await ids.logout(p!);
    expect(out.idp_logout_url).toContain(`${ISSUER}/logout`);
    expect(await ids.resolveSession(r.sessionToken!)).toBeNull();
    const a = await actions();
    expect(a.find((x) => x.action === 'auth.login')).toMatchObject({ payload: expect.objectContaining({ mfa: 'amr:mfa', roles: ['VIEWER'] }) });
    expect(a.some((x) => x.action === 'auth.logout')).toBe(true);
  });

  it('ends an idle session and audits it', async () => {
    const r = await signIn({ sub: 'u5', email: 'idle@corp.test', roles: ['SecurityIQ.Auditor'], amr: ['mfa'] });
    const p = await ids.resolveSession(r.sessionToken!);
    expect(p?.roles).toEqual(['COMPLIANCE_AUDIT']);
    await owner.query(`UPDATE auth_session SET idle_expires_at = now() - interval '1 minute' WHERE id = $1`, [p!.sessionId]);
    expect(await ids.resolveSession(r.sessionToken!)).toBeNull();
    const [s] = await owner.query('SELECT end_reason FROM auth_session WHERE id = $1', [p!.sessionId]);
    expect(s.end_reason).toBe('idle');
    expect((await actions()).some((x) => x.action === 'auth.session_expired' && x.payload.reason === 'idle')).toBe(true);
  });

  it('refuses a disabled user and a reused email from another subject', async () => {
    await signIn({ sub: 'u6', oid: 'oid-6', email: 'dis@corp.test', roles: ['SecurityIQ.Viewer'], amr: ['mfa'] });
    await owner.query(`UPDATE app_user SET active = false WHERE tenant_id = $1 AND email = 'dis@corp.test'`, [tenantId]);
    expect((await signIn({ sub: 'u6', oid: 'oid-6', email: 'dis@corp.test', roles: ['SecurityIQ.Viewer'], amr: ['mfa'] })).redirect)
      .toContain('error=user_disabled');
    expect((await signIn({ sub: 'x', oid: 'oid-other', email: 'viewer@corp.test', roles: ['SecurityIQ.Viewer'], amr: ['mfa'] })).redirect)
      .toContain('error=subject_mismatch');
  });

  it('API tokens: scoped, expiring, hashed, revocable, audited', async () => {
    const admin = { userId: randomUUID(), tenantId, roles: ['ADMINISTRATOR'], capabilities: capabilitiesFor(['ADMINISTRATOR']) };
    const inT = <T>(fn: (m: any) => Promise<T>) => ds.transaction(async (m) => {
      await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      return fn(m);
    });
    await expect(inT((m) => ids.createApiToken(m, admin, { name: 't', scopes: ['response:approve'] }))).rejects.toThrow();
    await expect(inT((m) => ids.createApiToken(m, admin, { name: 't', scopes: ['endpoint:read'], expires_in_days: 365 }))).rejects.toThrow();
    const t = await inT((m) => ids.createApiToken(m, admin, { name: 'reporting', scopes: ['report:read', 'endpoint:read'], expires_in_days: 7 }));
    expect(t.token).toMatch(/^siqat1\./);
    const p = await ids.resolveApiToken(t.token);
    expect(p).toMatchObject({ authMethod: 'api_token', apiTokenId: t.id });
    expect([...p!.capabilities].sort()).toEqual(['endpoint:read', 'report:read']);
    await inT((m) => ids.revokeApiToken(m, admin, t.id));
    expect(await ids.resolveApiToken(t.token)).toBeNull();
    const a = await actions();
    expect(a.filter((x) => x.action.startsWith('api_token.')).map((x) => x.action)).toEqual(['api_token.created', 'api_token.revoked', 'api_token.refused']);
  });

  it('device sign-in: loopback redirect, MFA, one-time code with PKCE, ticket bound to the device certificate', async () => {
    const device = { tenantId, deviceId: 'DEV-IDP0000000000001', platform: 'windows', certificateFingerprint: 'ab'.repeat(32) };
    const verifier = 'v'.repeat(64);
    const start = await ids.deviceStart(device, { code_challenge: pkceChallenge(verifier), state: 's'.repeat(24),
      redirect_uri: 'http://127.0.0.1:3128/signin/callback' });
    expect(start.signin_url).toBe(`http://localhost:8000/auth/device-login?request=${start.request_id}`);
    await expect(ids.deviceStart(device, { code_challenge: pkceChallenge(verifier), state: 's'.repeat(24),
      redirect_uri: 'http://evil.test:80/cb' })).rejects.toThrow(/redirect_uri/);

    // Without MFA: no code, error to the loopback.
    const noMfa = await ids.deviceLogin(start.request_id);
    idp.as({ sub: 'u7', email: 'dev@corp.test', groups: ['grp-apps'], amr: ['pwd'] });
    const bad = await ids.callback({ code: 'c', state: idp.authorized(noMfa.url).searchParams.get('state')! }, noMfa.binding, {});
    expect(bad.redirect).toBe(`http://127.0.0.1:3128/signin/callback?error=mfa_required&state=${'s'.repeat(24)}`);

    // With MFA: a code to the loopback; redeem from another device or with a wrong verifier is refused.
    const ok = await ids.deviceLogin(start.request_id);
    idp.as({ sub: 'u7', oid: 'oid-7', email: 'dev@corp.test', groups: ['grp-apps'], amr: ['mfa'] });
    const good = await ids.callback({ code: 'c', state: idp.authorized(ok.url).searchParams.get('state')! }, ok.binding, {});
    const code = new URL(good.redirect).searchParams.get('code')!;
    expect(code).toBeTruthy();
    await expect(ids.deviceRedeem({ ...device, deviceId: 'DEV-OTHER' }, { request_id: start.request_id, code, code_verifier: verifier }))
      .rejects.toThrow(/refused/);
    // The failed attempt burned the request (one attempt only).
    await expect(ids.deviceRedeem(device, { request_id: start.request_id, code, code_verifier: verifier })).rejects.toThrow(/refused/);

    // Again, correctly.
    const s2 = await ids.deviceStart(device, { code_challenge: pkceChallenge(verifier), state: 't'.repeat(24),
      redirect_uri: 'http://127.0.0.1:3128/signin/callback' });
    const l2 = await ids.deviceLogin(s2.request_id);
    const g2 = await ids.callback({ code: 'c', state: idp.authorized(l2.url).searchParams.get('state')! }, l2.binding, {});
    const code2 = new URL(g2.redirect).searchParams.get('code')!;
    await expect(ids.deviceRedeem(device, { request_id: s2.request_id, code: code2, code_verifier: 'w'.repeat(64) })).rejects.toThrow();
    const s3 = await ids.deviceStart(device, { code_challenge: pkceChallenge(verifier), state: 'u'.repeat(24),
      redirect_uri: 'http://127.0.0.1:3128/signin/callback' });
    const l3 = await ids.deviceLogin(s3.request_id);
    const g3 = await ids.callback({ code: 'c', state: idp.authorized(l3.url).searchParams.get('state')! }, l3.binding, {});
    const t = await ids.deviceRedeem(device, { request_id: s3.request_id, code: new URL(g3.redirect).searchParams.get('code')!, code_verifier: verifier });
    expect(t).toMatchObject({ user: 'dev@corp.test', mfa: true });
    expect(t.ticket).toMatch(/^siqt1\./);
    const [row] = await owner.query('SELECT device_id, cert_sha256, idp_groups, mfa, ticket_sha256 FROM access_user_ticket WHERE id = $1', [t.ticket_id]);
    expect(row).toMatchObject({ device_id: device.deviceId, cert_sha256: device.certificateFingerprint, idp_groups: ['grp-apps'], mfa: true });
    expect(row.ticket_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(await ids.deviceLogout(device, { ticket_id: t.ticket_id })).toEqual({ revoked: true });
    const a = await actions();
    expect(a.some((x) => x.action === 'access_ticket.refused' && x.payload.reason === 'mfa_required')).toBe(true);
    expect(a.some((x) => x.action === 'access_ticket.issued')).toBe(true);
    expect(a.some((x) => x.action === 'access_ticket.revoked')).toBe(true);
  });

  it('keeps the audit chain intact', async () => {
    const rows = await owner.query(`SELECT * FROM audit_log WHERE tenant_id = $1 ORDER BY sequence`, [tenantId]);
    const res = verifyChain(rows.map((r: any) => ({ id: r.id, tenantId: r.tenant_id, occurredAt: r.occurred_at, actor: r.actor, action: r.action,
      targetType: r.target_type, targetId: r.target_id, payload: r.payload, previousHash: r.previous_hash, hash: r.hash })));
    expect(res.valid).toBe(true);
  });
});
