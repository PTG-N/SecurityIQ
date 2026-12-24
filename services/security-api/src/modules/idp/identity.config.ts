/**
 * Identity configuration (lane idp, docs/agent/IDENTITY.md sections 2, 4,
 * 5, 10). Pure: read from an env object so every rule is unit-tested.
 *
 * Fail closed: an incomplete or invalid OIDC configuration disables
 * sign-in (oidc = null, with the reason), it never falls back to
 * development users. Settings that would weaken security in production
 * (dev mode, insecure cookies, http issuer) stop the API instead.
 */
import { readFileSync } from 'node:fs';
import { ROLE_CAPABILITIES } from '../../common/auth/capabilities';
import { authModeFrom } from '../../common/auth/principal.middleware';

export type MfaMode = 'amr' | 'acr' | 'acrs';

export interface OidcSettings {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scopes: string[];
  providerName: string;
  expectedTid: string | null;
  allowedAlgs: string[];
  postLogoutRedirectUri: string | null;
}

export interface IdentityConfig {
  production: boolean;
  mode: 'dev' | 'oidc';
  /** The development sign-in is available (pilot mode). */
  devLogin: boolean;
  oidc: OidcSettings | null;
  /** Why oidc is null (shown by /auth/config; no secrets). */
  oidcReason: string | null;
  tenantSlug: string;
  mfa: { mode: MfaMode; values: string[] };
  roleClaims: string[];
  roleMap: Record<string, string>;
  session: { idleMinutes: number; absoluteHours: number };
  cookie: { secure: boolean; sameSite: 'strict' | 'lax' };
  webOrigins: string[];
  consoleUrl: string;
  publicUrl: string | null;
  ticketMinutes: number;
  apiTokenMaxDays: number;
}

export class IdentityConfigError extends Error {}

/** Default role map: Entra app role values (IDENTITY.md 5.3). */
export const DEFAULT_ROLE_MAP: Record<string, string> = {
  'SecurityIQ.Administrator': 'ADMINISTRATOR',
  'SecurityIQ.Analyst': 'ANALYST',
  'SecurityIQ.ITOperator': 'IT_OPERATIONS',
  'SecurityIQ.Auditor': 'COMPLIANCE_AUDIT',
  'SecurityIQ.Viewer': 'VIEWER',
  'SecurityIQ.DetectionEngineer': 'DETECTION_ENGINEER',
  'SecurityIQ.ResponseApprover': 'RESPONSE_APPROVER',
};

/** Roles an IdP claim may map to: every human role (never the device's service principal). */
export function mappableRoles(): string[] {
  return Object.keys(ROLE_CAPABILITIES).filter((r) => r !== 'DEVICE_AGENT');
}

const ALGS = new Set(['RS256', 'PS256', 'ES256']);

function intIn(env: Record<string, string | undefined>, key: string, def: number, min: number, max: number): number {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) throw new IdentityConfigError(`${key} must be an integer ${min}-${max}`);
  return n;
}

function list(v: string | undefined, def: string[]): string[] {
  if (v === undefined || v.trim() === '') return def;
  return v.split(',').map((x) => x.trim()).filter(Boolean);
}

/** Parse AUTH_ROLE_MAP: JSON object, or `value=ROLE;value=ROLE`. */
export function parseRoleMap(raw: string): Record<string, string> {
  const t = raw.trim();
  let entries: [string, unknown][];
  if (t.startsWith('{')) {
    let obj: unknown;
    try {
      obj = JSON.parse(t);
    } catch {
      throw new IdentityConfigError('AUTH_ROLE_MAP is not valid JSON');
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new IdentityConfigError('AUTH_ROLE_MAP must be an object');
    entries = Object.entries(obj as Record<string, unknown>);
  } else {
    entries = t.split(';').map((p) => p.trim()).filter(Boolean).map((p) => {
      const i = p.lastIndexOf('=');
      if (i <= 0) throw new IdentityConfigError(`AUTH_ROLE_MAP entry "${p}" must be value=ROLE`);
      return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
    });
  }
  const roles = new Set(mappableRoles());
  const out: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (!k || k.length > 256) throw new IdentityConfigError('AUTH_ROLE_MAP: empty or overlong claim value');
    if (typeof v !== 'string' || !roles.has(v)) {
      throw new IdentityConfigError(`AUTH_ROLE_MAP: "${k}" maps to unknown role "${String(v)}" (known: ${[...roles].join(', ')})`);
    }
    out[k] = v;
  }
  if (!Object.keys(out).length) throw new IdentityConfigError('AUTH_ROLE_MAP is empty');
  return out;
}

function secret(env: Record<string, string | undefined>, read: (p: string) => string): string {
  const file = env.OIDC_CLIENT_SECRET_FILE?.trim();
  if (file) {
    try {
      return read(file).trim();
    } catch {
      return '';
    }
  }
  return (env.OIDC_CLIENT_SECRET ?? '').trim();
}

function httpUrl(v: string): URL | null {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u : null;
  } catch {
    return null;
  }
}

export function loadIdentityConfig(
  env: Record<string, string | undefined> = process.env,
  read: (p: string) => string = (p) => readFileSync(p, 'utf8'),
): IdentityConfig {
  const production = env.NODE_ENV === 'production';
  const mode = authModeFrom(env.AUTH_MODE);
  if (mode === 'dev' && production) throw new IdentityConfigError('AUTH_MODE=dev is refused when NODE_ENV=production');

  const cookieSecure = (env.AUTH_COOKIE_SECURE ?? 'true').trim().toLowerCase() !== 'false';
  if (!cookieSecure && production) throw new IdentityConfigError('AUTH_COOKIE_SECURE=false is refused when NODE_ENV=production');
  const sameSiteRaw = (env.AUTH_COOKIE_SAMESITE ?? 'strict').trim().toLowerCase();
  if (sameSiteRaw !== 'strict' && sameSiteRaw !== 'lax') throw new IdentityConfigError('AUTH_COOKIE_SAMESITE must be strict or lax');

  const mfaMode = (env.AUTH_MFA_MODE ?? 'amr').trim().toLowerCase();
  if (mfaMode !== 'amr' && mfaMode !== 'acr' && mfaMode !== 'acrs') {
    throw new IdentityConfigError('AUTH_MFA_MODE must be amr, acr or acrs (there is no "off")');
  }
  const mfaValues = list(env.AUTH_MFA_VALUES, mfaMode === 'amr' ? ['mfa'] : []);
  if (!mfaValues.length) throw new IdentityConfigError(`AUTH_MFA_VALUES is required for AUTH_MFA_MODE=${mfaMode}`);

  let roleMap = DEFAULT_ROLE_MAP;
  if (env.AUTH_ROLE_MAP?.trim()) {
    const parsed = parseRoleMap(env.AUTH_ROLE_MAP);
    roleMap = (env.AUTH_ROLE_MAP_MERGE ?? '').trim().toLowerCase() === 'true' ? { ...DEFAULT_ROLE_MAP, ...parsed } : parsed;
  }

  const webOrigins = list(env.WEB_ORIGIN, ['http://localhost:3100']);
  const consoleUrl = (env.AUTH_CONSOLE_URL ?? '').trim() || webOrigins[0];
  if (!httpUrl(consoleUrl)) throw new IdentityConfigError('AUTH_CONSOLE_URL must be an http(s) URL');

  // ── OIDC: incomplete or invalid means "no sign-in", with the reason. ──
  let oidc: OidcSettings | null = null;
  let oidcReason: string | null = null;
  const issuer = (env.OIDC_ISSUER ?? '').trim().replace(/\/+$/, '');
  const clientId = (env.OIDC_CLIENT_ID ?? '').trim();
  const redirectUri = (env.OIDC_REDIRECT_URI ?? '').trim();
  const clientSecret = secret(env, read);
  const algs = list(env.OIDC_ALLOWED_ALGS, ['RS256']).map((a) => a.toUpperCase());
  const iu = issuer ? httpUrl(issuer) : null;
  const ru = redirectUri ? httpUrl(redirectUri) : null;
  if (!issuer && !clientId) oidcReason = 'not configured (OIDC_ISSUER, OIDC_CLIENT_ID)';
  else if (!iu) oidcReason = 'OIDC_ISSUER is not an http(s) URL';
  else if (production && iu.protocol !== 'https:') oidcReason = 'OIDC_ISSUER must be https in production';
  else if (!clientId) oidcReason = 'OIDC_CLIENT_ID is not set';
  else if (!clientSecret) oidcReason = 'no client secret (OIDC_CLIENT_SECRET_FILE unreadable or OIDC_CLIENT_SECRET empty)';
  else if (!ru) oidcReason = 'OIDC_REDIRECT_URI is not an http(s) URL';
  else if (production && ru.protocol !== 'https:') oidcReason = 'OIDC_REDIRECT_URI must be https in production';
  else if (!ru.pathname.endsWith('/auth/callback')) oidcReason = 'OIDC_REDIRECT_URI must end with /auth/callback';
  else if (!algs.length || algs.some((a) => !ALGS.has(a))) oidcReason = 'OIDC_ALLOWED_ALGS may list only RS256, PS256, ES256';
  else {
    const scopes = list((env.OIDC_SCOPES ?? '').replace(/\s+/g, ','), ['openid', 'profile', 'email']);
    if (!scopes.includes('openid')) scopes.unshift('openid');
    oidc = {
      issuer, clientId, clientSecret, redirectUri, scopes,
      providerName: (env.OIDC_PROVIDER_NAME ?? '').trim().slice(0, 60) || 'your organisation',
      expectedTid: (env.OIDC_EXPECTED_TID ?? '').trim() || null,
      allowedAlgs: algs,
      postLogoutRedirectUri: (env.OIDC_POST_LOGOUT_REDIRECT_URI ?? '').trim() || null,
    };
  }
  const publicUrl = (env.AUTH_PUBLIC_URL ?? '').trim().replace(/\/+$/, '') || (ru ? ru.origin : null);

  return {
    production, mode, devLogin: mode === 'dev' && !production, oidc, oidcReason,
    tenantSlug: (env.AUTH_TENANT ?? '').trim() || 'default',
    mfa: { mode: mfaMode, values: mfaValues },
    roleClaims: list(env.AUTH_ROLE_CLAIMS, ['roles', 'groups']),
    roleMap,
    session: {
      idleMinutes: intIn(env, 'AUTH_SESSION_IDLE_MINUTES', 30, 5, 240),
      absoluteHours: intIn(env, 'AUTH_SESSION_ABSOLUTE_HOURS', 12, 1, 24),
    },
    cookie: { secure: cookieSecure, sameSite: sameSiteRaw },
    webOrigins, consoleUrl: consoleUrl.replace(/\/+$/, ''), publicUrl,
    ticketMinutes: intIn(env, 'ACCESS_TICKET_MINUTES', 240, 15, 720),
    apiTokenMaxDays: intIn(env, 'API_TOKEN_MAX_DAYS', 30, 1, 90),
  };
}

/** Cookie names: `__Host-` needs Secure, Path=/ and no Domain. */
export function cookieNames(cfg: Pick<IdentityConfig, 'cookie'>) {
  return cfg.cookie.secure
    ? { session: '__Host-siq_session', login: '__Host-siq_login' }
    : { session: 'siq_session', login: 'siq_login' };
}
