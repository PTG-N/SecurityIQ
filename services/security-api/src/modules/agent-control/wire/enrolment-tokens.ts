/**
 * Fleet and single-use enrolment tokens (decision 9): request rules and the
 * SQL that consumes a token. Plain TypeScript (no Nest, no TypeORM) so the
 * concurrency check can run the very same statements against Postgres
 * without node_modules.
 *
 * Rules:
 * - kind `single_use` (default; one device, burned on use) or `reusable`;
 * - bound to the creating tenant (the tenant id is inside the token) and an
 *   optional device group;
 * - MANDATORY expiry: default 30 days, at most 90 — a longer request is
 *   refused, never clamped;
 * - optional `max_devices` (reusable only), enforced atomically: the token row
 *   is locked (`FOR UPDATE`) for the enrolment transaction and the counter is
 *   moved by a conditional UPDATE, so concurrent enrolments serialise on the
 *   row and can never exceed the limit (the table CHECK refuses it as well);
 * - a device re-enrolling with a reusable token it already used does not take
 *   another slot;
 * - stored hashed (SHA-256), revocable, every use recorded with the device id.
 */

export type EnrolmentTokenKind = 'single_use' | 'reusable';

export const TOKEN_DEFAULT_TTL_DAYS = 30;
export const TOKEN_MAX_TTL_DAYS = 90;
export const TOKEN_MAX_DEVICES = 100_000;
export const DEVICE_GROUP_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface TokenRequest {
  kind: EnrolmentTokenKind;
  label: string | null;
  deviceGroup: string | null;
  maxDevices: number | null;
  ttlHours: number;
}

export class TokenRequestError extends Error {}

/**
 * Validate an operator's create request. `maxTtlHours` may LOWER the 90-day
 * ceiling (configuration), never raise it. Accepts `expires_in_days`
 * (preferred) or `ttl_hours` (round 1 API), not both.
 */
export function parseTokenRequest(body: unknown, maxTtlHours = TOKEN_MAX_TTL_DAYS * 24): TokenRequest {
  const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
  const ceiling = Math.min(maxTtlHours, TOKEN_MAX_TTL_DAYS * 24);

  const kindRaw = b.kind ?? 'single_use';
  if (kindRaw !== 'single_use' && kindRaw !== 'reusable') throw new TokenRequestError("kind must be 'single_use' or 'reusable'.");
  const kind = kindRaw as EnrolmentTokenKind;

  if (b.expires_in_days !== undefined && b.ttl_hours !== undefined) throw new TokenRequestError('Give expires_in_days or ttl_hours, not both.');
  let ttlHours: number;
  if (b.expires_in_days !== undefined) {
    const d = Number(b.expires_in_days);
    if (!Number.isInteger(d) || d < 1) throw new TokenRequestError('expires_in_days must be a whole number of days, at least 1.');
    ttlHours = d * 24;
  } else if (b.ttl_hours !== undefined) {
    const h = Number(b.ttl_hours);
    if (!Number.isInteger(h) || h < 1) throw new TokenRequestError('ttl_hours must be a whole number of hours, at least 1.');
    ttlHours = h;
  } else {
    ttlHours = Math.min(TOKEN_DEFAULT_TTL_DAYS * 24, ceiling);
  }
  if (ttlHours > ceiling) {
    throw new TokenRequestError(`Enrolment tokens expire within ${ceiling / 24} days at most (decision 9); ${ttlHours / 24} days was requested.`);
  }

  let maxDevices: number | null = null;
  if (b.max_devices !== undefined && b.max_devices !== null) {
    const n = Number(b.max_devices);
    if (!Number.isInteger(n) || n < 1 || n > TOKEN_MAX_DEVICES) throw new TokenRequestError(`max_devices must be 1–${TOKEN_MAX_DEVICES}.`);
    if (kind === 'single_use' && n !== 1) throw new TokenRequestError('A single-use token enrols exactly one device; use kind reusable for more.');
    maxDevices = kind === 'single_use' ? null : n;
  }

  let deviceGroup: string | null = null;
  if (b.device_group !== undefined && b.device_group !== null && b.device_group !== '') {
    if (typeof b.device_group !== 'string' || !DEVICE_GROUP_RE.test(b.device_group)) {
      throw new TokenRequestError('device_group must be lowercase letters, digits, . _ - (at most 64).');
    }
    deviceGroup = b.device_group;
  }

  const label = typeof b.label === 'string' && b.label.trim() ? b.label.trim().slice(0, 200) : null;
  return { kind, label, deviceGroup, maxDevices, ttlHours };
}

/** Status shown to operators; never the token or its hash. */
export function tokenStatus(t: {
  kind: string; revokedAt: Date | null; usedAt: Date | null; expiresAt: Date; maxDevices: number | null; useCount: number;
}, now = new Date()): 'active' | 'revoked' | 'expired' | 'used' | 'exhausted' {
  if (t.revokedAt) return 'revoked';
  if (t.kind === 'single_use' && t.usedAt) return 'used';
  if (t.expiresAt.getTime() <= now.getTime()) return 'expired';
  if (t.maxDevices !== null && t.useCount >= t.maxDevices) return 'exhausted';
  return 'active';
}

// ── SQL (bind the tenant first; every statement runs under forced RLS) ───────

/** $1 tenant, $2 token hash. Locks the usable token row for this transaction. */
export const LOCK_USABLE_TOKEN_SQL = `
  SELECT id, kind, device_group, max_devices, use_count
    FROM agent_enrolment_token
   WHERE tenant_id = $1 AND token_hash = $2
     AND revoked_at IS NULL AND used_at IS NULL AND expires_at > now()
   FOR UPDATE`;

/** $1 tenant, $2 token id, $3 device id. */
export const PRIOR_USE_SQL = `
  SELECT 1 FROM agent_enrolment_token_use WHERE tenant_id = $1 AND token_id = $2 AND device_id = $3 LIMIT 1`;

/**
 * $1 tenant, $2 token id, $3 device id, $4 slots taken (0 for a re-enrolment,
 * else 1). Conditional on the limit, the expiry and revocation, so even
 * without the row lock it cannot over-issue; RETURNING nothing = refused.
 */
export const CONSUME_TOKEN_SQL = `
  UPDATE agent_enrolment_token
     SET use_count = use_count + $4,
         last_used_at = now(),
         used_at = CASE WHEN kind = 'single_use' THEN now() ELSE used_at END,
         used_by_device_id = CASE WHEN kind = 'single_use' THEN $3 ELSE used_by_device_id END,
         updated_at = now()
   WHERE tenant_id = $1 AND id = $2
     AND revoked_at IS NULL AND used_at IS NULL AND expires_at > now()
     AND (max_devices IS NULL OR use_count + $4 <= max_devices)
   RETURNING id, kind, device_group, use_count, max_devices`;

/** $1 tenant, $2 token id, $3 device, $4 group, $5 hostname, $6 platform, $7 reenrolment, $8 command key sha256. */
export const RECORD_USE_SQL = `
  INSERT INTO agent_enrolment_token_use
    (tenant_id, token_id, device_id, device_group, hostname, platform, reenrolment, command_key_sha256)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`;

/** $1 tenant, $2 kind, $3 hash, $4 label, $5 group, $6 max devices, $7 ttl hours, $8 created by. Expiry from the DB clock. */
export const CREATE_TOKEN_SQL = `
  INSERT INTO agent_enrolment_token
    (tenant_id, kind, token_hash, label, device_group, max_devices, expires_at, created_by, created_at)
  VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(hours => $7::int), $8, now())
  RETURNING id, expires_at`;

/** $1 tenant, $2 token id, $3 actor. A used single-use token is spent, not revocable. */
export const REVOKE_TOKEN_SQL = `
  UPDATE agent_enrolment_token
     SET revoked_at = now(), revoked_by = $3, updated_at = now()
   WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND used_at IS NULL
   RETURNING id, kind, use_count`;
