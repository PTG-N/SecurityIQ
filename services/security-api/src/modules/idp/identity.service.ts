import {
  BadRequestException, ForbiddenException, Injectable, Logger, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { ROLE_CAPABILITIES, ROLE_LABELS, capabilitiesFor } from '../../common/auth/capabilities';
import { Principal } from '../../common/auth/principal';
import { AgentDeviceContext, returningRows } from '../agent-control/agent-tenancy';
import { checkMfa, mapIdentity, mfaClaimsRequest, safeReturnTo } from './claims';
import { IdentityConfig, loadIdentityConfig } from './identity.config';
import { OidcClient, OidcError, pkceChallenge, randomToken, sha256Hex } from './oidc';
import {
  API_TOKEN_PREFIX, SESSION_PREFIX, TokenScopeError, checkScopes, hashEquals, mintTenantToken, tenantOfToken,
} from './tokens';
import { isLoopbackRedirect } from './loopback';

const LOGIN_TTL_MIN = 10;
const DEVICE_REQUEST_TTL_MIN = 10;
const DEVICE_CODE_TTL_S = 120;
const TOUCH_EVERY_MS = 60_000;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export interface CallbackResult { redirect: string; sessionToken?: string; clearLogin: boolean }

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/** CSRF token of a session: derived from the cookie, so nothing extra is stored. */
export function csrfFor(sessionToken: string): string {
  return Buffer.from(sha256Hex(`securityiq-csrf-v1\n${sessionToken}`), 'hex').toString('base64url');
}

/**
 * Console sign-in through the identity provider, sessions, API tokens and
 * private-access tickets (lane idp, docs/agent/IDENTITY.md).
 */
@Injectable()
export class IdentityService {
  private readonly logger = new Logger('identity');
  readonly cfg: IdentityConfig;
  private readonly oidc: OidcClient | null;
  private tenantCache: { slug: string; id: string } | null = null;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly audit: AuditService,
  ) {
    this.cfg = loadIdentityConfig(process.env);
    this.oidc = this.cfg.oidc ? new OidcClient(this.cfg.oidc) : null;
    if (this.cfg.oidc) this.logger.log(`identity provider sign-in enabled (issuer ${this.cfg.oidc.issuer}, MFA ${this.cfg.mfa.mode})`);
    else this.logger.warn(`identity provider sign-in disabled: ${this.cfg.oidcReason}`);
  }

  /** For tests: replace the OIDC client (a fake provider). */
  static withClient(ds: DataSource, audit: AuditService, cfg: IdentityConfig, client: OidcClient | null): IdentityService {
    const s = Object.create(IdentityService.prototype) as IdentityService;
    Object.assign(s, { ds, audit, cfg, oidc: client, logger: new Logger('identity'), tenantCache: null });
    return s;
  }

  // ── helpers ────────────────────────────────────────────────────────────

  private tx<T>(tenantId: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return this.ds.transaction(async (m) => {
      await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      return fn(m);
    });
  }

  async tenantId(): Promise<string> {
    if (this.tenantCache?.slug === this.cfg.tenantSlug) return this.tenantCache.id;
    const rows = await this.ds.query('SELECT id FROM tenant WHERE slug = $1', [this.cfg.tenantSlug]);
    if (!rows?.[0]?.id) throw new ServiceUnavailableException(`Sign-in tenant '${this.cfg.tenantSlug}' does not exist (AUTH_TENANT).`);
    this.tenantCache = { slug: this.cfg.tenantSlug, id: rows[0].id };
    return rows[0].id;
  }

  private async auditIn(tenantId: string, actor: string, action: string, targetType: string, targetId: string, payload: unknown = {}) {
    try {
      await this.tx(tenantId, (m) => this.audit.append(m, { tenantId, actor, action, targetType, targetId, payload }));
    } catch (err) {
      // The chain's unique (tenant, sequence) turns a concurrent append into a conflict: retry once.
      try {
        await this.tx(tenantId, (m) => this.audit.append(m, { tenantId, actor, action, targetType, targetId, payload }));
      } catch (err2) {
        this.logger.error(`audit ${action} failed: ${(err2 as Error).message}`);
      }
    }
  }

  private consoleRedirect(path: string, error?: string): string {
    const u = new URL(this.cfg.consoleUrl + (error ? '/login' : safeReturnTo(path)));
    if (error) u.searchParams.set('error', error);
    return u.toString();
  }

  // ── /auth/config ───────────────────────────────────────────────────────

  authConfig() {
    return {
      mode: this.cfg.mode,
      oidc: this.cfg.oidc
        ? { enabled: true, provider_name: this.cfg.oidc.providerName, login_url: '/auth/login' }
        : { enabled: false, reason: this.cfg.oidcReason },
      dev_login: this.cfg.devLogin,
      mfa: { required: true, mode: this.cfg.mfa.mode },
      session: { idle_minutes: this.cfg.session.idleMinutes, absolute_hours: this.cfg.session.absoluteHours },
    };
  }

  // ── /auth/login ────────────────────────────────────────────────────────

  /** Start a sign-in; returns the provider URL and the browser-binding cookie value. */
  async startLogin(returnTo: unknown, purpose: 'console' | 'device' = 'console', deviceRequestId: string | null = null) {
    if (!this.oidc) throw new ServiceUnavailableException(`Sign-in is not configured: ${this.cfg.oidcReason}`);
    const tenantId = await this.tenantId();
    const state = randomToken(32);
    const nonce = randomToken(24);
    const verifier = randomToken(48);
    const binding = randomToken(32);
    let url: string;
    try {
      url = await this.oidc.authorizeUrl({ state, nonce, verifier, claims: mfaClaimsRequest(this.cfg.mfa) });
    } catch (err) {
      throw new ServiceUnavailableException(`The identity provider is unreachable: ${(err as Error).message}`);
    }
    await this.tx(tenantId, (m) => m.query(
      `INSERT INTO auth_login_request (tenant_id, state_hash, nonce, code_verifier, browser_binding_hash, return_to, purpose,
                                       device_request_id, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(mins => $9::int))`,
      [tenantId, sha256Hex(state), nonce, verifier, sha256Hex(binding), safeReturnTo(returnTo), purpose, deviceRequestId, LOGIN_TTL_MIN],
    ));
    return { url, binding };
  }

  // ── /auth/callback ─────────────────────────────────────────────────────

  async callback(query: Record<string, unknown>, binding: string | undefined, client: { ip?: string; ua?: string }): Promise<CallbackResult> {
    const fail = async (reason: string, actor = 'anonymous', payload: Record<string, unknown> = {}, action = 'auth.login_failed',
      device?: { redirect: string; state: string }): Promise<CallbackResult> => {
      if (tenantId) await this.auditIn(tenantId, actor, action, 'auth', 'console', { reason, ...payload });
      if (device) {
        const u = new URL(device.redirect);
        u.searchParams.set('error', reason);
        u.searchParams.set('state', device.state);
        return { redirect: u.toString(), clearLogin: true };
      }
      return { redirect: this.consoleRedirect('/', reason), clearLogin: true };
    };
    let tenantId: string | null = null;
    if (!this.oidc) return { redirect: this.consoleRedirect('/', 'signin_not_configured'), clearLogin: true };
    tenantId = await this.tenantId();
    const state = typeof query.state === 'string' ? query.state : '';
    if (!state || state.length > 200) return fail('bad_state');

    // The login request: single use, unexpired, bound to this browser.
    const row = await this.tx(tenantId, async (m) => {
      const [r] = returningRows(await m.query(
        `UPDATE auth_login_request SET used_at = now()
          WHERE tenant_id = $1 AND state_hash = $2 AND used_at IS NULL AND expires_at > now()
          RETURNING nonce, code_verifier, browser_binding_hash, return_to, purpose, device_request_id`,
        [tenantId, sha256Hex(state)],
      ));
      return r ?? null;
    });
    if (!row) return fail('expired_or_used_state');
    if (!binding || !hashEquals(sha256Hex(binding), row.browser_binding_hash)) return fail('browser_mismatch');

    let device: { redirect: string; state: string } | undefined;
    if (row.purpose === 'device') {
      const [dr] = await this.tx(tenantId, (m) => m.query(
        `SELECT redirect_uri, agent_state FROM access_signin_request
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now()`, [tenantId, row.device_request_id]));
      if (!dr) return fail('device_request_expired');
      device = { redirect: dr.redirect_uri, state: dr.agent_state };
    }
    if (typeof query.error === 'string') {
      return fail('provider_error', 'anonymous', { error: String(query.error).slice(0, 64) }, 'auth.login_failed', device);
    }
    const code = typeof query.code === 'string' ? query.code : '';
    if (!code || code.length > 4096) return fail('no_code', 'anonymous', {}, 'auth.login_failed', device);

    let claims: Record<string, any>;
    try {
      const idToken = await this.oidc.exchange(code, row.code_verifier);
      claims = await this.oidc.verifyIdToken(idToken, row.nonce);
    } catch (err) {
      const c = err instanceof OidcError ? err.code : 'token_error';
      this.logger.warn(`sign-in failed: ${(err as Error).message}`);
      return fail(c, 'anonymous', { detail: (err as Error).message.slice(0, 160) }, 'auth.login_failed', device);
    }

    const id = mapIdentity(claims, this.cfg);
    const mfa = checkMfa(claims, this.cfg.mfa);
    if (!mfa.ok) {
      return fail('mfa_required', id.email, { mode: this.cfg.mfa.mode, claim_names: mfa.claimNames },
        device ? 'access_ticket.refused' : 'auth.mfa_refused', device);
    }
    if (!id.roles.length && !device) return fail('no_role', id.email, { claim_values: id.idpValues.length }, 'auth.no_role');

    // The app_user row: roles from the provider at every sign-in.
    let user: { id: string; active: boolean; external_id: string | null };
    try {
      user = await this.tx(tenantId, async (m) => {
        const [u] = await m.query(
          `INSERT INTO app_user (tenant_id, email, display_name, external_id, roles, active)
           VALUES ($1, $2, $3, $4, $5, true)
           ON CONFLICT (tenant_id, email) DO UPDATE
              SET display_name = EXCLUDED.display_name,
                  external_id = COALESCE(app_user.external_id, EXCLUDED.external_id),
                  roles = CASE WHEN $6 THEN EXCLUDED.roles ELSE app_user.roles END,
                  updated_at = now()
           RETURNING id, active, external_id`,
          [tenantId, id.email, id.displayName, id.subject, id.roles, !device || id.roles.length > 0],
        );
        return u;
      });
    } catch (err) {
      this.logger.error(`user upsert failed: ${(err as Error).message}`);
      return fail('user_store_error', id.email, {}, 'auth.login_failed', device);
    }
    if (user.external_id && user.external_id !== id.subject) {
      return fail('subject_mismatch', id.email, {}, 'auth.login_failed', device);
    }
    if (!user.active) return fail('user_disabled', id.email, {}, 'auth.login_failed', device);

    if (device) return this.completeDeviceSignIn(tenantId, row.device_request_id, user.id, id, mfa.evidence, device);

    const { token, hash } = mintTenantToken(SESSION_PREFIX, tenantId);
    const sessionId = await this.tx(tenantId, async (m) => {
      const [s] = await m.query(
        `INSERT INTO auth_session (tenant_id, token_hash, csrf_hash, user_id, subject, email, display_name, roles, mfa_evidence,
                                   idle_expires_at, absolute_expires_at, client_ip, user_agent)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(mins => $10::int), now() + make_interval(hours => $11::int), $12, $13)
         RETURNING id`,
        [tenantId, hash, sha256Hex(csrfFor(token)), user.id, id.subject, id.email, id.displayName, id.roles, mfa.evidence,
          this.cfg.session.idleMinutes, this.cfg.session.absoluteHours, (client.ip ?? '').slice(0, 64), (client.ua ?? '').slice(0, 256)],
      );
      return s.id as string;
    });
    await this.auditIn(tenantId, user.id, 'auth.login', 'auth_session', sessionId,
      { email: id.email, roles: id.roles, mfa: mfa.evidence, method: 'oidc' });
    return { redirect: this.consoleRedirect(row.return_to), sessionToken: token, clearLogin: true };
  }

  // ── sessions ───────────────────────────────────────────────────────────

  /** Resolve a session cookie into a principal; null when absent, ended or expired. */
  async resolveSession(token: string): Promise<Principal | null> {
    const tenantId = tenantOfToken(SESSION_PREFIX, token);
    if (!tenantId) return null;
    const hash = sha256Hex(token);
    const r = await this.tx(tenantId, async (m) => {
      const [s] = await m.query(
        `SELECT s.id, s.user_id, s.email, s.display_name, s.roles, s.last_seen_at, s.ended_at,
                s.idle_expires_at < now() AS idle, s.absolute_expires_at < now() AS absolute,
                COALESCE(u.active, false) AS active
           FROM auth_session s LEFT JOIN app_user u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
          WHERE s.tenant_id = $1 AND s.token_hash = $2`, [tenantId, hash]);
      if (!s || s.ended_at) return null;
      const reason = s.absolute ? 'absolute' : s.idle ? 'idle' : !s.active ? 'user_disabled' : null;
      if (reason) {
        await m.query(`UPDATE auth_session SET ended_at = now(), end_reason = $3 WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL`,
          [tenantId, s.id, reason]);
        return { expired: reason, s };
      }
      if (Date.now() - new Date(s.last_seen_at).getTime() > TOUCH_EVERY_MS) {
        await m.query(
          `UPDATE auth_session SET last_seen_at = now(),
                  idle_expires_at = LEAST(absolute_expires_at, now() + make_interval(mins => $3::int))
            WHERE tenant_id = $1 AND id = $2`, [tenantId, s.id, this.cfg.session.idleMinutes]);
      }
      return { s };
    });
    if (!r) return null;
    if (r.expired) {
      await this.auditIn(tenantId, r.s.user_id, 'auth.session_expired', 'auth_session', r.s.id, { reason: r.expired });
      return null;
    }
    return {
      userId: r.s.user_id, tenantId, email: r.s.email, displayName: r.s.display_name, roles: r.s.roles,
      capabilities: capabilitiesFor(r.s.roles), authMethod: 'session', sessionId: r.s.id,
    };
  }

  async sessionInfo(p: Principal, token: string) {
    const [s] = await this.tx(p.tenantId, (m) => m.query(
      `SELECT created_at, idle_expires_at, absolute_expires_at, mfa_evidence FROM auth_session WHERE tenant_id = $1 AND id = $2`,
      [p.tenantId, p.sessionId]));
    return {
      user: {
        id: p.userId, email: p.email, displayName: p.displayName, roles: p.roles,
        roleLabels: p.roles.map((r) => ROLE_LABELS[r] ?? r), capabilities: [...p.capabilities].sort(),
      },
      csrf_token: csrfFor(token),
      session: { id: p.sessionId, created_at: s?.created_at, idle_expires_at: s?.idle_expires_at, absolute_expires_at: s?.absolute_expires_at,
        mfa: s?.mfa_evidence },
    };
  }

  async logout(p: Principal) {
    const ended = await this.tx(p.tenantId, (m) => m.query(
      `UPDATE auth_session SET ended_at = now(), end_reason = 'logout', ended_by = $3
        WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL RETURNING id`, [p.tenantId, p.sessionId, p.userId]));
    await this.auditIn(p.tenantId, p.userId, 'auth.logout', 'auth_session', p.sessionId ?? '', { email: p.email });
    return { ended: true, already: returningRows(ended).length === 0, idp_logout_url: this.oidc ? await this.oidc.endSessionUrl() : null };
  }

  async listSessions(m: EntityManager, tenantId: string) {
    return m.query(
      `SELECT id, email, display_name, roles, mfa_evidence, created_at, last_seen_at, idle_expires_at, absolute_expires_at, client_ip
         FROM auth_session WHERE tenant_id = $1 AND ended_at IS NULL AND idle_expires_at > now() AND absolute_expires_at > now()
        ORDER BY created_at DESC LIMIT 500`, [tenantId]);
  }

  async endSession(m: EntityManager, p: Principal, id: string) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new BadRequestException('bad session id');
    const rows = await m.query(
      `UPDATE auth_session SET ended_at = now(), end_reason = 'admin', ended_by = $3
        WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL RETURNING id, user_id, email`, [p.tenantId, id, p.userId]);
    const [r] = returningRows(rows);
    if (!r) throw new NotFoundException(`No live session ${id}.`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'auth.session_ended', targetType: 'auth_session', targetId: id,
      payload: { email: r.email } });
    return { ended: id };
  }

  // ── dev sign-in audit (pilot mode) ─────────────────────────────────────

  async auditDevLogin(tenantId: string, userId: string, email: string) {
    await this.auditIn(tenantId, userId, 'auth.dev_login', 'app_user', userId, { email, method: 'dev' });
  }

  // ── API tokens ─────────────────────────────────────────────────────────

  async createApiToken(m: EntityManager, p: Principal, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 100) throw new BadRequestException('name: 1-100 characters');
    const days = body.expires_in_days === undefined ? Math.min(30, this.cfg.apiTokenMaxDays) : Number(body.expires_in_days);
    if (!Number.isInteger(days) || days < 1 || days > this.cfg.apiTokenMaxDays) {
      throw new BadRequestException(`expires_in_days: 1-${this.cfg.apiTokenMaxDays}`);
    }
    let scopes: string[];
    try {
      scopes = checkScopes(body.scopes, p.capabilities);
    } catch (err) {
      if (err instanceof TokenScopeError) throw new BadRequestException(err.message);
      throw err;
    }
    const { token, hash } = mintTenantToken(API_TOKEN_PREFIX, p.tenantId);
    const [row] = await m.query(
      `INSERT INTO api_token (tenant_id, name, token_hash, token_prefix, scopes, created_by, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(days => $7::int))
       RETURNING id, name, token_prefix, scopes, created_by, created_at, expires_at`,
      [p.tenantId, name, hash, token.slice(0, API_TOKEN_PREFIX.length + 12), scopes, p.userId, days]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'api_token.created', targetType: 'api_token', targetId: row.id,
      payload: { name, scopes, expires_at: row.expires_at } });
    return { ...row, token, note: 'Shown once. Store it in a secret store; SecurityIQ keeps only its SHA-256.' };
  }

  async listApiTokens(m: EntityManager, tenantId: string) {
    return m.query(
      `SELECT id, name, token_prefix, scopes, created_by, created_at, expires_at, last_used_at, revoked_at, revoked_by,
              (revoked_at IS NULL AND expires_at > now()) AS active
         FROM api_token WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 500`, [tenantId]);
  }

  async revokeApiToken(m: EntityManager, p: Principal, id: string) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new BadRequestException('bad token id');
    const rows = await m.query(
      `UPDATE api_token SET revoked_at = now(), revoked_by = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING id, name`,
      [p.tenantId, id, p.userId]);
    const [r] = returningRows(rows);
    if (!r) throw new NotFoundException(`No active token ${id}.`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'api_token.revoked', targetType: 'api_token', targetId: id,
      payload: { name: r.name } });
    return { revoked: id };
  }

  /** Resolve an API token; null when malformed or unknown; refusals are audited. */
  async resolveApiToken(token: string): Promise<Principal | null> {
    const tenantId = tenantOfToken(API_TOKEN_PREFIX, token);
    if (!tenantId) return null;
    const r = await this.tx(tenantId, async (m) => {
      const [t] = await m.query(
        `SELECT id, name, scopes, revoked_at IS NOT NULL AS revoked, expires_at <= now() AS expired, last_used_at
           FROM api_token WHERE tenant_id = $1 AND token_hash = $2`, [tenantId, sha256Hex(token)]);
      if (t && !t.revoked && !t.expired && (!t.last_used_at || Date.now() - new Date(t.last_used_at).getTime() > TOUCH_EVERY_MS)) {
        await m.query('UPDATE api_token SET last_used_at = now() WHERE tenant_id = $1 AND id = $2', [tenantId, t.id]);
      }
      return t ?? null;
    });
    if (!r) return null;
    if (r.revoked || r.expired) {
      await this.auditIn(tenantId, `api-token:${r.id}`, 'api_token.refused', 'api_token', r.id, { reason: r.revoked ? 'revoked' : 'expired' });
      return null;
    }
    return {
      userId: `api-token:${r.id}`, tenantId, displayName: `API token ${r.name}`, roles: [], capabilities: new Set<string>(r.scopes),
      authMethod: 'api_token', apiTokenId: r.id,
    };
  }

  // ── Private-access sign-in for devices (IDENTITY.md 8.3) ───────────────

  async deviceStart(device: AgentDeviceContext, body: unknown) {
    if (!this.oidc || !this.cfg.publicUrl) throw new ServiceUnavailableException('User sign-in is not configured on this server.');
    if (!device.certificateFingerprint || !/^[0-9a-f]{64}$/.test(device.certificateFingerprint)) {
      throw new ForbiddenException('User sign-in needs the device certificate (mTLS).');
    }
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const challenge = body.code_challenge;
    const state = body.state;
    const redirect = body.redirect_uri;
    if (typeof challenge !== 'string' || challenge.length !== 43 || !B64URL_RE.test(challenge)) throw new BadRequestException('code_challenge: S256, 43 characters');
    if (typeof state !== 'string' || state.length < 16 || state.length > 128 || !B64URL_RE.test(state)) throw new BadRequestException('state: 16-128 base64url characters');
    if (typeof redirect !== 'string' || !isLoopbackRedirect(redirect)) throw new BadRequestException('redirect_uri must be http://127.0.0.1:<port>/... or http://[::1]:<port>/...');
    const [row] = await this.tx(device.tenantId, (m) => m.query(
      `INSERT INTO access_signin_request (tenant_id, device_id, cert_sha256, code_challenge, agent_state, redirect_uri, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(mins => $7::int)) RETURNING id, expires_at`,
      [device.tenantId, device.deviceId, device.certificateFingerprint, challenge, state, redirect, DEVICE_REQUEST_TTL_MIN]));
    return {
      request_id: row.id,
      signin_url: `${this.cfg.publicUrl}/auth/device-login?request=${row.id}`,
      expires_at: new Date(row.expires_at).toISOString(),
    };
  }

  /** Browser leg: GET /auth/device-login?request=<id>. */
  async deviceLogin(requestId: unknown) {
    if (typeof requestId !== 'string' || !/^[0-9a-f-]{36}$/.test(requestId)) throw new BadRequestException('bad request id');
    const tenantId = await this.tenantId();
    const [r] = await this.tx(tenantId, (m) => m.query(
      `SELECT id FROM access_signin_request WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now()`,
      [tenantId, requestId]));
    if (!r) throw new NotFoundException('This sign-in has expired or was already used. Start again from the device.');
    return this.startLogin('/', 'device', requestId);
  }

  private async completeDeviceSignIn(tenantId: string, requestId: string, userId: string,
    id: ReturnType<typeof mapIdentity>, mfaEvidence: string, device: { redirect: string; state: string }): Promise<CallbackResult> {
    const code = randomToken(32);
    const ok = await this.tx(tenantId, async (m) => {
      const rows = await m.query(
        `UPDATE access_signin_request SET status = 'authenticated', user_id = $3, code_hash = $4,
                code_expires_at = now() + make_interval(secs => $5::int),
                claims = $6::jsonb
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now() RETURNING id`,
        [tenantId, requestId, userId, sha256Hex(code), DEVICE_CODE_TTL_S,
          JSON.stringify({ email: id.email, subject: id.subject, groups: id.idpValues, mfa: mfaEvidence })]);
      return returningRows(rows).length > 0;
    });
    const u = new URL(device.redirect);
    if (!ok) {
      u.searchParams.set('error', 'device_request_expired');
    } else {
      u.searchParams.set('code', code);
    }
    u.searchParams.set('state', device.state);
    return { redirect: u.toString(), clearLogin: true };
  }

  async deviceRedeem(device: AgentDeviceContext, body: unknown) {
    const refuse = () => new ForbiddenException('Sign-in refused.');
    if (!isObj(body) || typeof body.request_id !== 'string' || !/^[0-9a-f-]{36}$/.test(body.request_id)
      || typeof body.code !== 'string' || body.code.length > 128 || typeof body.code_verifier !== 'string'
      || body.code_verifier.length < 43 || body.code_verifier.length > 128) {
      throw refuse();
    }
    const ticket = `siqt1.${randomToken(32)}`;
    const res = await this.tx(device.tenantId, async (m) => {
      const [r] = await m.query(
        `SELECT id, device_id, cert_sha256, code_challenge, code_hash, code_expires_at > now() AS code_live, status, user_id, claims
           FROM access_signin_request WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [device.tenantId, body.request_id]);
      if (!r || r.status !== 'authenticated' || !r.code_live || r.device_id !== device.deviceId
        || r.cert_sha256 !== device.certificateFingerprint || !hashEquals(sha256Hex(body.code as string), r.code_hash ?? '')
        || pkceChallenge(body.code_verifier as string) !== r.code_challenge) {
        if (r && r.status === 'authenticated') {
          // A wrong redeem burns the request: one attempt only.
          await m.query(`UPDATE access_signin_request SET status = 'refused' WHERE tenant_id = $1 AND id = $2`, [device.tenantId, r.id]);
        }
        return { refused: true as const, r };
      }
      const c = r.claims ?? {};
      const [t] = await m.query(
        `INSERT INTO access_user_ticket (tenant_id, device_id, cert_sha256, ticket_sha256, user_id, user_name, subject, idp_groups, mfa,
                                         mfa_evidence, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, now() + make_interval(mins => $10::int)) RETURNING id, expires_at`,
        [device.tenantId, device.deviceId, device.certificateFingerprint, sha256Hex(ticket), r.user_id, String(c.email ?? ''),
          c.subject ?? null, Array.isArray(c.groups) ? c.groups.slice(0, 256) : [], String(c.mfa ?? ''), this.cfg.ticketMinutes]);
      await m.query(`UPDATE access_signin_request SET status = 'redeemed', redeemed_at = now(), ticket_id = $3, code_hash = NULL
                      WHERE tenant_id = $1 AND id = $2`, [device.tenantId, r.id, t.id]);
      await this.audit.append(m, { tenantId: device.tenantId, actor: r.user_id, action: 'access_ticket.issued', targetType: 'access_user_ticket',
        targetId: t.id, payload: { device_id: device.deviceId, user: c.email, mfa: c.mfa, ticket: sha256Hex(ticket).slice(0, 12),
          expires_at: t.expires_at } });
      return { refused: false as const, t, c };
    });
    if (res.refused) {
      await this.auditIn(device.tenantId, `device:${device.deviceId}`, 'access_ticket.refused', 'access_signin_request',
        String(body.request_id), { reason: 'redeem_mismatch' });
      throw refuse();
    }
    return {
      ticket, ticket_id: res.t.id, user: String(res.c.email ?? ''), mfa: true,
      expires_at: new Date(res.t.expires_at).toISOString(),
    };
  }

  async deviceLogout(device: AgentDeviceContext, body: unknown) {
    const id = isObj(body) ? body.ticket_id : null;
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/.test(id)) throw new BadRequestException('ticket_id is required');
    const revoked = await this.tx(device.tenantId, async (m) => {
      const rows = await m.query(
        `UPDATE access_user_ticket SET revoked_at = now(), revoked_by = $4, revoke_reason = 'user_signout'
          WHERE tenant_id = $1 AND id = $2 AND device_id = $3 AND revoked_at IS NULL RETURNING id, user_id`,
        [device.tenantId, id, device.deviceId, `device:${device.deviceId}`]);
      const [r] = returningRows(rows);
      if (r) {
        await this.audit.append(m, { tenantId: device.tenantId, actor: r.user_id, action: 'access_ticket.revoked', targetType: 'access_user_ticket',
          targetId: id, payload: { reason: 'user_signout', device_id: device.deviceId } });
      }
      return !!r;
    });
    return { revoked };
  }

  async listTickets(m: EntityManager, tenantId: string) {
    return m.query(
      `SELECT id, device_id, user_name, idp_groups, mfa, mfa_evidence, issued_at, expires_at, revoked_at, revoke_reason,
              left(ticket_sha256, 12) AS ticket_ref, (revoked_at IS NULL AND expires_at > now()) AS live
         FROM access_user_ticket WHERE tenant_id = $1 ORDER BY issued_at DESC LIMIT 500`, [tenantId]);
  }

  async revokeTicket(m: EntityManager, p: Principal, id: string) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new BadRequestException('bad ticket id');
    const rows = await m.query(
      `UPDATE access_user_ticket SET revoked_at = now(), revoked_by = $3, revoke_reason = 'admin'
        WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING id, device_id, user_name`, [p.tenantId, id, p.userId]);
    const [r] = returningRows(rows);
    if (!r) throw new NotFoundException(`No live ticket ${id}.`);
    await this.audit.append(m, { tenantId: p.tenantId, actor: p.userId, action: 'access_ticket.revoked', targetType: 'access_user_ticket',
      targetId: id, payload: { reason: 'admin', device_id: r.device_id, user: r.user_name } });
    return { revoked: id };
  }

  // ── admin views ────────────────────────────────────────────────────────

  adminConfig() {
    const o = this.cfg.oidc;
    return {
      mode: this.cfg.mode,
      dev_login: this.cfg.devLogin,
      oidc: o ? {
        enabled: true, issuer: o.issuer, client_id: o.clientId, redirect_uri: o.redirectUri, scopes: o.scopes,
        provider_name: o.providerName, expected_tid: o.expectedTid, allowed_algs: o.allowedAlgs,
      } : { enabled: false, reason: this.cfg.oidcReason },
      tenant: this.cfg.tenantSlug,
      mfa: this.cfg.mfa,
      role_claims: this.cfg.roleClaims,
      role_map: this.cfg.roleMap,
      session: this.cfg.session,
      cookie: this.cfg.cookie,
      access_ticket_minutes: this.cfg.ticketMinutes,
      api_token_max_days: this.cfg.apiTokenMaxDays,
      sme_roles: [
        { sme: 'Administrator', role: 'ADMINISTRATOR' }, { sme: 'Analyst', role: 'ANALYST' },
        { sme: 'IT operator', role: 'IT_OPERATIONS' }, { sme: 'Auditor', role: 'COMPLIANCE_AUDIT' }, { sme: 'Viewer', role: 'VIEWER' },
        { sme: '(second analyst: approves high-impact actions)', role: 'RESPONSE_APPROVER' },
        { sme: '(detection content)', role: 'DETECTION_ENGINEER' },
      ].map((r) => ({ ...r, label: ROLE_LABELS[r.role] ?? r.role, capabilities: ROLE_CAPABILITIES[r.role] ?? [] })),
    };
  }

  async signIns(m: EntityManager, tenantId: string, limit: number) {
    const n = Math.min(Math.max(Number.isFinite(limit) ? limit : 100, 1), 500);
    return m.query(
      `SELECT sequence, occurred_at, actor, action, target_type, target_id, payload
         FROM audit_log
        WHERE tenant_id = $1 AND (action LIKE 'auth.%' OR action LIKE 'api_token.%' OR action LIKE 'access_ticket.%')
        ORDER BY sequence DESC LIMIT $2`, [tenantId, n]);
  }
}
