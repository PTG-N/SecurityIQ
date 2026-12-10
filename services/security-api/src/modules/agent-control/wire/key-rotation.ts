/**
 * Command-key rotation (security review SR-22): the signing bytes of the
 * `key_rotation` notice and the per-device key choice. THE ONE PLACE these
 * are worked out; services, specs, the self-check and the Go interop all
 * import them from here.
 *
 * Contract (fixed with the core lane, 10 Dec 2026):
 *
 * - SessionResponse gains an optional `key_rotation`:
 *   `{ new_public_key: base64 (32-byte Ed25519 or DER SPKI P-256),
 *      not_before: unix seconds, signature: base64 }`;
 * - the signature is made by the device's CURRENT command key over
 *   length-prefixed fields (`len:value\n`, as every signing encoding):
 *   "securityiq-key-rotation-v1", device_id, lowercase hex SHA-256 of the new
 *   key bytes, not_before as a decimal string;
 * - the agent accepts either key for 24 h after not_before, then only the new;
 * - every SessionRequest carries `command_key_sha256`, the lowercase hex
 *   SHA-256 of the key the agent treats as current.
 *
 * Dependency-free (node:crypto only) so the self-check and the interop load
 * it with --experimental-strip-types.
 */
import { createHash } from 'node:crypto';
import { KEY_ROTATION_SIGNING_DOMAIN, lengthPrefixed } from './canonical';

export { KEY_ROTATION_SIGNING_DOMAIN };

/** The agent accepts the old key this long after not_before. */
export const KEY_ROTATION_GRACE_SECONDS = 24 * 60 * 60;
/** Default lead time between starting a rotation and not_before. */
export const KEY_ROTATION_DEFAULT_LEAD_SECONDS = 60 * 60;
/** Bounds on the configurable lead time: at least a minute, at most 30 days. */
export const KEY_ROTATION_MIN_LEAD_SECONDS = 60;
export const KEY_ROTATION_MAX_LEAD_SECONDS = 30 * 24 * 60 * 60;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Lowercase hex SHA-256 of command-key bytes (what `command_key_sha256` carries). */
export function commandKeySha256(publicKey: Buffer): string {
  return createHash('sha256').update(publicKey).digest('hex');
}

/**
 * `command_key_sha256` from a SessionRequest: 64 hex characters (upper case
 * is accepted and lowered), anything else is NULL ("not reported").
 */
export function parseReportedKeySha256(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.toLowerCase();
  return SHA256_HEX_RE.test(s) ? s : null;
}

/** The bytes the device's CURRENT command key signs for a key_rotation notice. */
export function keyRotationSigningBytes(deviceId: string, newPublicKey: Buffer, notBeforeSeconds: number): Buffer {
  if (!Number.isSafeInteger(notBeforeSeconds) || notBeforeSeconds <= 0) {
    throw new Error(`not_before must be positive whole Unix seconds, got ${notBeforeSeconds}`);
  }
  if (typeof deviceId !== 'string' || !deviceId) throw new Error('device_id is required');
  if (!Buffer.isBuffer(newPublicKey) || newPublicKey.length === 0) throw new Error('the new public key is required');
  return lengthPrefixed([KEY_ROTATION_SIGNING_DOMAIN, deviceId, commandKeySha256(newPublicKey), String(notBeforeSeconds)]);
}

/** Golden vector: the new key is RFC 8032 test vector 1's Ed25519 public key. */
export const GOLDEN_KEY_ROTATION = {
  deviceId: 'DEV-0123456789ABCDEF',
  newPublicKeyHex: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  notBefore: 1765281600,
};
export const GOLDEN_KEY_ROTATION_BYTES =
  '26:securityiq-key-rotation-v1\n20:DEV-0123456789ABCDEF\n'
  + '64:21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9\n10:1765281600\n';

/** SessionResponse.key_rotation as sent (proto JSON: int64 as a decimal string). */
export interface WireKeyRotation {
  new_public_key: string;
  not_before: string;
  signature: string;
}

export function toWireKeyRotation(newPublicKey: Buffer, notBeforeSeconds: number, signature: Buffer): WireKeyRotation {
  return { new_public_key: newPublicKey.toString('base64'), not_before: String(notBeforeSeconds), signature: signature.toString('base64') };
}

// ── Per-device key choice ────────────────────────────────────────────────────

/** The tenant's latest rotation that matters: the active one, else the last completed. */
export interface KeyRotationRow {
  id: string;
  state: 'active' | 'completed';
  provider: string;
  oldKeyRef: string;
  oldKeySha256: string;
  newKeyRef: string;
  newKeySha256: string;
  newPublicKey: Buffer;
  notBefore: Date;
  graceEndsAt: Date;
}

/** What the server knows about one device's key. NULL row = nothing reported yet. */
export interface DeviceKeyState {
  reportedSha256: string | null;
  needsReenrolment: boolean;
}

export type KeyChoice =
  /** No rotation was ever made: the provider's tenant key, as before SR-22. */
  | { key: 'tenant' }
  /**
   * Sign with the rotation's old or new key. `validUntil` (old key only) is
   * when the agent stops accepting it: anything signed with it must expire
   * by then. `sendRotation`: include the signed key_rotation notice.
   */
  | { key: 'old' | 'new'; validUntil: Date | null; sendRotation: boolean }
  /** Nothing is signed for this device: it must re-enrol. */
  | { key: 'refuse'; reason: string };

/**
 * The key that signs EVERYTHING for one device (commands, policy, artefacts,
 * manifests):
 *
 * - before not_before: the OLD key; the notice goes to every device that does
 *   not already report the new key;
 * - from not_before until not_before + 24 h: the NEW key for devices that
 *   report its hash, the OLD key (and the notice) for every other device;
 * - from not_before + 24 h (whether or not the sweep has marked the rotation
 *   completed): the NEW key for devices that report it; every other device
 *   is refused (it is flagged for re-enrolment; the old key is retired).
 *
 * A device already flagged for re-enrolment is refused until it re-enrols.
 */
export function chooseDeviceKey(rotation: KeyRotationRow | null, device: DeviceKeyState | null, now: Date): KeyChoice {
  if (!rotation) {
    if (device?.needsReenrolment) return { key: 'refuse', reason: 'the device is flagged for re-enrolment' };
    return { key: 'tenant' };
  }
  if (device?.needsReenrolment) return { key: 'refuse', reason: 'the device is flagged for re-enrolment after a command-key rotation' };
  const reportsNew = device?.reportedSha256 === rotation.newKeySha256;
  const t = now.getTime();
  if (rotation.state === 'active' && t < rotation.notBefore.getTime()) {
    return { key: 'old', validUntil: rotation.graceEndsAt, sendRotation: !reportsNew };
  }
  if (rotation.state === 'active' && t < rotation.graceEndsAt.getTime()) {
    return reportsNew
      ? { key: 'new', validUntil: null, sendRotation: false }
      : { key: 'old', validUntil: rotation.graceEndsAt, sendRotation: true };
  }
  return reportsNew
    ? { key: 'new', validUntil: null, sendRotation: false }
    : { key: 'refuse', reason: 'the device never reported the rotated command key; it must re-enrol' };
}

/**
 * The tenant-wide key: what a NEW enrolment pins and what signs a policy at
 * publish time. Old before not_before, new from then on.
 */
export function tenantKeyChoice(rotation: KeyRotationRow | null, now: Date): 'tenant' | 'old' | 'new' {
  if (!rotation) return 'tenant';
  if (rotation.state === 'active' && now.getTime() < rotation.notBefore.getTime()) return 'old';
  return 'new';
}

/** Rotation due for retirement of its old key (grace over, still active). */
export function rotationDue(rotation: KeyRotationRow, now: Date): boolean {
  return rotation.state === 'active' && now.getTime() >= rotation.graceEndsAt.getTime();
}

/** not_before for a rotation started at `now` with `leadSeconds`, whole seconds. Throws on an out-of-range lead. */
export function rotationSchedule(now: Date, leadSeconds: number): { notBefore: Date; graceEndsAt: Date } {
  if (!Number.isInteger(leadSeconds) || leadSeconds < KEY_ROTATION_MIN_LEAD_SECONDS || leadSeconds > KEY_ROTATION_MAX_LEAD_SECONDS) {
    throw new RangeError(`not_before must be ${KEY_ROTATION_MIN_LEAD_SECONDS} s to ${KEY_ROTATION_MAX_LEAD_SECONDS} s ahead`);
  }
  const nb = Math.ceil(now.getTime() / 1000) + leadSeconds;
  return { notBefore: new Date(nb * 1000), graceEndsAt: new Date((nb + KEY_ROTATION_GRACE_SECONDS) * 1000) };
}

/** Map a DB row (snake_case, from KEY_ROTATION_* SQL) to KeyRotationRow. */
export function keyRotationFromRow(r: any): KeyRotationRow | null {
  if (!r) return null;
  // KEY_ROTATION_* SQL selects the key as lowercase hex (no line breaks, unlike base64 from encode()).
  const pub = Buffer.isBuffer(r.new_public_key) ? r.new_public_key
    : typeof r.new_public_key === 'string' && /^([0-9a-f]{2})*$/.test(r.new_public_key) ? Buffer.from(r.new_public_key, 'hex')
      : Buffer.alloc(0);
  return {
    id: r.id, state: r.state, provider: r.provider,
    oldKeyRef: r.old_key_ref, oldKeySha256: r.old_key_sha256,
    newKeyRef: r.new_key_ref, newKeySha256: r.new_key_sha256, newPublicKey: pub,
    notBefore: new Date(r.not_before), graceEndsAt: new Date(r.grace_ends_at),
  };
}
