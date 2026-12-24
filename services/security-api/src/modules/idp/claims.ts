/**
 * From validated ID-token claims to a SecurityIQ identity (lane idp,
 * IDENTITY.md 4 and 5.3): MFA evidence and role mapping. Pure.
 */
import { IdentityConfig } from './identity.config';

export interface MfaResult { ok: boolean; evidence: string; claimNames: string[] }

const asList = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x) => typeof x === 'string') : typeof v === 'string' && v ? [v] : [];

/** MFA evidence per AUTH_MFA_MODE. A missing claim is a refusal, never a pass. */
export function checkMfa(claims: Record<string, unknown>, mfa: IdentityConfig['mfa']): MfaResult {
  const claimNames = Object.keys(claims).filter((k) => ['amr', 'acr', 'acrs'].includes(k));
  const want = new Set(mfa.values.map((v) => v.toLowerCase()));
  const have = mfa.mode === 'acr' ? asList(claims.acr) : asList(claims[mfa.mode]);
  const hit = have.find((v) => want.has(v.toLowerCase()));
  return hit ? { ok: true, evidence: `${mfa.mode}:${hit}`, claimNames } : { ok: false, evidence: '', claimNames };
}

/** The claims request for Entra authentication context (acrs mode). */
export function mfaClaimsRequest(mfa: IdentityConfig['mfa']): unknown | undefined {
  if (mfa.mode !== 'acrs') return undefined;
  return { id_token: { acrs: { essential: true, values: mfa.values } } };
}

export interface MappedIdentity {
  subject: string;
  email: string;
  displayName: string;
  roles: string[];
  /** Every value of the role claims (app roles and groups), for access rules. */
  idpValues: string[];
}

/** Map claims to roles; roles may be empty (the caller refuses: no_role). */
export function mapIdentity(claims: Record<string, unknown>, cfg: Pick<IdentityConfig, 'roleClaims' | 'roleMap'>): MappedIdentity {
  const subject = String(claims.oid ?? claims.sub ?? '');
  const emailRaw = [claims.email, claims.preferred_username, claims.upn].find((v) => typeof v === 'string' && v.includes('@'));
  const email = (typeof emailRaw === 'string' ? emailRaw : `${subject}@idp.invalid`).trim().toLowerCase().slice(0, 254);
  const displayName = (typeof claims.name === 'string' && claims.name.trim() ? claims.name.trim() : email).slice(0, 200);
  const values: string[] = [];
  for (const c of cfg.roleClaims) for (const v of asList(claims[c])) if (v.length <= 256) values.push(v);
  const roles = new Set<string>();
  for (const v of values) {
    const r = cfg.roleMap[v];
    if (r) roles.add(r);
  }
  return { subject, email, displayName, roles: [...roles].sort(), idpValues: [...new Set(values)].slice(0, 256) };
}

/** A safe relative console path for return_to; anything else is "/". */
export function safeReturnTo(v: unknown): string {
  if (typeof v !== 'string' || v.length > 512) return '/';
  if (!v.startsWith('/') || v.startsWith('//') || v.includes('\\') || /[\x00-\x1f]/.test(v)) return '/';
  return v;
}
