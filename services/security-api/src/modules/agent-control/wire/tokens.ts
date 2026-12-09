/**
 * Enrolment token format (single-use and reusable tokens alike; the kind,
 * device group, limit and expiry live in the hashed row, see
 * enrolment-tokens.ts).
 *
 * Format: `siqe1.<tenant uuid>.<43 chars base64url of 32 random bytes>`.
 *
 * The tenant id is carried in the token because enrolment happens before the
 * device has any identity, and every token row sits behind forced row-level
 * security: the server binds the tenant named in the token, then looks the
 * token up UNDER that tenant. A forged tenant id simply finds nothing.
 *
 * Only SHA-256(token) is stored. The plaintext is shown once, at creation.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const PREFIX = 'siqe1';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SECRET_RE = /^[A-Za-z0-9_-]{43}$/;

export function generateEnrolmentToken(tenantId: string): { token: string; hash: string } {
  const tenant = tenantId.toLowerCase();
  if (!UUID_RE.test(tenant)) throw new Error('tenant id must be a uuid');
  const token = `${PREFIX}.${tenant}.${randomBytes(32).toString('base64url')}`;
  return { token, hash: hashEnrolmentToken(token) };
}

export function hashEnrolmentToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** Returns the tenant the token claims, or null if it is not well formed. */
export function parseEnrolmentToken(token: unknown): { tenantId: string } | null {
  if (typeof token !== 'string' || token.length > 200) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== PREFIX) return null;
  if (!UUID_RE.test(parts[1]) || !SECRET_RE.test(parts[2])) return null;
  return { tenantId: parts[1] };
}

/** Constant-time hex digest comparison. */
export function sameDigest(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}
