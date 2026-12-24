/**
 * Session cookies, API tokens and access tickets (lane idp, IDENTITY.md
 * 3.2, 6, 8.2). Each is `<prefix><tenant uuid>.<32 random bytes>`; only the
 * SHA-256 is stored. The tenant part lets the API bind the tenant before
 * the lookup, so forced row-level security stays in force; a forged tenant
 * part finds nothing.
 */
import { timingSafeEqual } from 'node:crypto';
import { API_TOKEN_PREFIX } from '../../common/auth/principal.middleware';
import { Capability, allCapabilities } from '../../common/auth/capabilities';
import { randomToken, sha256Hex } from './oidc';

export const SESSION_PREFIX = 'siqs1.';
export { API_TOKEN_PREFIX };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SECRET_RE = /^[A-Za-z0-9_-]{43}$/;

export function mintTenantToken(prefix: string, tenantId: string): { token: string; hash: string } {
  const token = `${prefix}${tenantId}.${randomToken(32)}`;
  return { token, hash: sha256Hex(token) };
}

/** The tenant of a well-formed token, or null. */
export function tenantOfToken(prefix: string, token: unknown): string | null {
  if (typeof token !== 'string' || !token.startsWith(prefix) || token.length > 200) return null;
  const [tenant, secret, ...rest] = token.slice(prefix.length).split('.');
  if (rest.length || !UUID_RE.test(tenant ?? '') || !SECRET_RE.test(secret ?? '')) return null;
  return tenant;
}

export function hashEquals(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

/**
 * Capabilities an API token may never carry (IDENTITY.md 6): approvals and
 * break glass stay human, and a token cannot manage users, roles or tokens.
 */
export function forbiddenTokenScope(c: string): boolean {
  return c.endsWith(':approve') || ['response:breakglass', 'user:write', 'role:write', 'api_token:manage', 'agent_ingest:write'].includes(c);
}

export class TokenScopeError extends Error {}

/** Validate requested scopes against the creator's own capabilities. */
export function checkScopes(requested: unknown, creatorCaps: Set<string>): Capability[] {
  if (!Array.isArray(requested) || requested.length < 1 || requested.length > 64) {
    throw new TokenScopeError('scopes must be a list of 1-64 capabilities');
  }
  const known = new Set<string>(allCapabilities());
  const out = new Set<Capability>();
  for (const s of requested) {
    if (typeof s !== 'string' || !known.has(s)) throw new TokenScopeError(`unknown capability ${String(s)}`);
    if (forbiddenTokenScope(s)) throw new TokenScopeError(`${s} cannot be given to an API token`);
    if (!creatorCaps.has(s) && !creatorCaps.has('*')) throw new TokenScopeError(`you do not hold ${s} yourself`);
    out.add(s as Capability);
  }
  return [...out].sort();
}
