/**
 * BitLocker key escrow cryptography (decision 17, SME MGT-02.1;
 * docs/agent/BITLOCKER-RANSOMWARE.md 2.3, 2.4; WIRE.md "BitLocker key
 * escrow").
 *
 * 1. Opening the agent's sealed message: ECDH P-256 (ephemeral agent key,
 *    the tenant's escrow transport key), HKDF-SHA256 to an AES-256-GCM key
 *    and a MAC key, AES-256-GCM with the additional data binding device,
 *    command, volume, protector and key id. Mirror of Go internal/escrow.
 * 2. Envelope encryption at rest: a fresh data key per recovery password
 *    (AES-256-GCM, AAD tenant|device|protector), wrapped by the tenant's
 *    key-encryption key: a local key in the pilot, a Key Vault RSA-HSM key
 *    (wrapKey / unwrapKey RSA-OAEP-256) in production.
 *
 * Every provider FAILS CLOSED. Nothing here logs a password or a key.
 */
import {
  createCipheriv, createDecipheriv, createECDH, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, hkdfSync,
  randomBytes, timingSafeEqual,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const ESCROW_INFO = 'securityiq-bitlocker-escrow/v1';

export interface Binding { deviceId: string; commandId: string; volume: string; protectorId: string; keyId: string }
export interface Sealed { ephemeralPublicKey: Buffer; nonce: Buffer; ciphertext: Buffer }

/** Go escrow.AdditionalData: each field as a big-endian uint16 length, then the bytes. */
export function additionalData(b: Binding): Buffer {
  const parts: Buffer[] = [];
  for (const f of [ESCROW_INFO, b.deviceId, b.commandId, b.volume, b.protectorId, b.keyId]) {
    const v = Buffer.from(f, 'utf8');
    if (v.length > 0xffff) throw new Error('binding field too long');
    const len = Buffer.alloc(2);
    len.writeUInt16BE(v.length);
    parts.push(len, v);
  }
  return Buffer.concat(parts);
}

/** Go escrow.Fingerprint. */
export function fingerprint(macKey: Buffer, protectorId: string, password: Buffer): Buffer {
  return createHmac('sha256', macKey).update(protectorId, 'utf8').update(Buffer.from([0])).update(password).digest();
}

export class EscrowOpenError extends Error {}

/** The transport private key as an ECDH object (P-256 scalar). */
export interface TransportKey { scalar: Buffer; publicPoint: Buffer }

export function transportKeyFromPkcs8(pem: string): TransportKey {
  const k = createPrivateKey(pem);
  const jwk = k.export({ format: 'jwk' }) as { crv?: string; d?: string; x?: string; y?: string };
  if (jwk.crv !== 'P-256' || !jwk.d || !jwk.x || !jwk.y) throw new EscrowOpenError('escrow transport key is not a P-256 key');
  const scalar = Buffer.from(jwk.d, 'base64url');
  const publicPoint = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  return { scalar, publicPoint };
}

/** DER SubjectPublicKeyInfo of the transport key (the policy's escrow_public_key). */
export function transportPublicSpki(t: TransportKey): Buffer {
  const jwk = { kty: 'EC', crv: 'P-256', x: t.publicPoint.subarray(1, 33).toString('base64url'), y: t.publicPoint.subarray(33).toString('base64url') };
  return createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' }) as Buffer;
}

/** Open one sealed message; returns the password and the fingerprint to answer with. */
export function openSealed(t: TransportKey, b: Binding, s: Sealed): { password: Buffer; fingerprint: Buffer } {
  if (s.ephemeralPublicKey.length !== 65 || s.ephemeralPublicKey[0] !== 4) throw new EscrowOpenError('bad ephemeral key');
  if (s.nonce.length !== 12 || s.ciphertext.length < 17 || s.ciphertext.length > 4096) throw new EscrowOpenError('bad sealed message');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(t.scalar);
  let shared: Buffer;
  try {
    shared = ecdh.computeSecret(s.ephemeralPublicKey);
  } catch {
    throw new EscrowOpenError('bad ephemeral key');
  }
  const okm = Buffer.from(hkdfSync('sha256', shared, Buffer.concat([s.ephemeralPublicKey, t.publicPoint]), ESCROW_INFO, 64));
  shared.fill(0);
  const aesKey = okm.subarray(0, 32);
  const macKey = okm.subarray(32);
  try {
    const d = createDecipheriv('aes-256-gcm', aesKey, s.nonce);
    d.setAAD(additionalData(b));
    d.setAuthTag(s.ciphertext.subarray(s.ciphertext.length - 16));
    const pt = Buffer.concat([d.update(s.ciphertext.subarray(0, s.ciphertext.length - 16)), d.final()]);
    let payload: any;
    try { payload = JSON.parse(pt.toString('utf8')); } finally { pt.fill(0); }
    if (!payload || payload.protector_id !== b.protectorId || typeof payload.recovery_password !== 'string'
      || !/^[0-9]{6}(-[0-9]{6}){7}$/.test(payload.recovery_password)) {
      throw new EscrowOpenError('malformed or mismatched payload');
    }
    const password = Buffer.from(payload.recovery_password, 'utf8');
    payload.recovery_password = '';
    return { password, fingerprint: fingerprint(macKey, b.protectorId, password) };
  } catch (err) {
    if (err instanceof EscrowOpenError) throw err;
    throw new EscrowOpenError('message does not open (wrong key or binding)');
  } finally {
    okm.fill(0);
  }
}

// ── Envelope encryption ────────────────────────────────────────────────

export interface Envelope { ciphertext: Buffer; iv: Buffer; tag: Buffer; wrappedKey: Buffer; kekRef: string; provider: string }

export function envelopeAad(tenantId: string, deviceId: string, protectorId: string): Buffer {
  return Buffer.from(`${tenantId}|${deviceId}|${protectorId}`, 'utf8');
}

export interface EscrowKeyProvider {
  readonly name: string;
  /** The tenant's escrow key id and transport key (creates them for `local`). */
  transport(tenantId: string): Promise<{ keyId: string; key: TransportKey }>;
  wrap(tenantId: string, dek: Buffer): Promise<{ wrapped: Buffer; kekRef: string }>;
  unwrap(tenantId: string, wrapped: Buffer, kekRef: string): Promise<Buffer>;
}

export class EscrowKeysUnavailableError extends Error {}

export async function seal(p: EscrowKeyProvider, tenantId: string, deviceId: string, protectorId: string, password: Buffer): Promise<Envelope> {
  const dek = randomBytes(32);
  try {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', dek, iv);
    c.setAAD(envelopeAad(tenantId, deviceId, protectorId));
    const ciphertext = Buffer.concat([c.update(password), c.final()]);
    const { wrapped, kekRef } = await p.wrap(tenantId, dek);
    return { ciphertext, iv, tag: c.getAuthTag(), wrappedKey: wrapped, kekRef, provider: p.name };
  } finally {
    dek.fill(0);
  }
}

export async function unseal(p: EscrowKeyProvider, tenantId: string, deviceId: string, protectorId: string, e: Envelope): Promise<Buffer> {
  if (e.provider !== p.name) throw new EscrowKeysUnavailableError(`recovery key was stored with provider ${e.provider}, configured is ${p.name}`);
  const dek = await p.unwrap(tenantId, e.wrappedKey, e.kekRef);
  try {
    const d = createDecipheriv('aes-256-gcm', dek, e.iv);
    d.setAAD(envelopeAad(tenantId, deviceId, protectorId));
    d.setAuthTag(e.tag);
    return Buffer.concat([d.update(e.ciphertext), d.final()]);
  } finally {
    dek.fill(0);
  }
}

const TENANT_RE = /^[0-9A-Za-z-]{1,64}$/;

/**
 * Pilot provider: per tenant, `<dir>/<tenant>/transport.pem` (P-256 PKCS#8)
 * and `kek.bin` (32 random bytes), created 0600 on first use. Refused in
 * production (NODE_ENV=production).
 */
export class LocalEscrowKeyProvider implements EscrowKeyProvider {
  readonly name = 'local';
  constructor(private readonly dir: string, env: string = process.env.NODE_ENV ?? '') {
    if (env === 'production') throw new EscrowKeysUnavailableError('the local BitLocker escrow key provider is refused in production (use keyvault)');
    if (!dir) throw new EscrowKeysUnavailableError('SIQ_BITLOCKER_KEY_DIR is not set');
  }

  private tenantDir(tenantId: string): string {
    if (!TENANT_RE.test(tenantId)) throw new EscrowKeysUnavailableError('bad tenant id');
    const d = join(this.dir, tenantId);
    if (!existsSync(d)) mkdirSync(d, { recursive: true, mode: 0o700 });
    return d;
  }

  private file(path: string, make: () => string | Buffer): Buffer {
    if (!existsSync(path)) {
      writeFileSync(path, make(), { mode: 0o600, flag: 'wx' });
      chmodSync(path, 0o600);
    }
    return readFileSync(path);
  }

  async transport(tenantId: string) {
    const d = this.tenantDir(tenantId);
    const pem = this.file(join(d, 'transport.pem'), () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
      .export({ type: 'pkcs8', format: 'pem' }) as string).toString('utf8');
    const key = transportKeyFromPkcs8(pem);
    const keyId = `local:${tenantId}:${createHmac('sha256', 'securityiq-escrow-key-id').update(key.publicPoint).digest('hex').slice(0, 16)}`;
    return { keyId, key };
  }

  private kek(tenantId: string): Buffer {
    const k = this.file(join(this.tenantDir(tenantId), 'kek.bin'), () => randomBytes(32));
    if (k.length !== 32) throw new EscrowKeysUnavailableError('local key-encryption key is not 32 bytes');
    return k;
  }

  async wrap(tenantId: string, dek: Buffer) {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.kek(tenantId), iv);
    c.setAAD(Buffer.from(`kek|${tenantId}`));
    const ct = Buffer.concat([c.update(dek), c.final()]);
    return { wrapped: Buffer.concat([iv, c.getAuthTag(), ct]), kekRef: `local:${tenantId}` };
  }

  async unwrap(tenantId: string, wrapped: Buffer, kekRef: string) {
    if (kekRef !== `local:${tenantId}`) throw new EscrowKeysUnavailableError('key-encryption key of another tenant or provider');
    const d = createDecipheriv('aes-256-gcm', this.kek(tenantId), wrapped.subarray(0, 12));
    d.setAAD(Buffer.from(`kek|${tenantId}`));
    d.setAuthTag(wrapped.subarray(12, 28));
    return Buffer.concat([d.update(wrapped.subarray(28)), d.final()]);
  }
}

/** The part of KeyVaultClient this provider uses (keys/azure-key-vault.ts). */
export interface VaultLike {
  getKey(name: string, version?: string): Promise<{ kid: string }>;
  wrapKey(kid: string, alg: string, plaintext: Buffer): Promise<Buffer>;
  unwrapKey(kid: string, alg: string, wrapped: Buffer): Promise<Buffer>;
  getSecret(name: string): Promise<string>;
}

/**
 * Production provider: per tenant a Key Vault RSA-HSM key
 * `bitlocker-kek-<tenant>` (wrapKey / unwrapKey RSA-OAEP-256; the versioned
 * key id is stored with each row) and the transport key as the secret
 * `bitlocker-transport-<tenant>` (PEM). Both are created by the operator;
 * a missing one is an error, never a fallback.
 */
export class KeyVaultEscrowKeyProvider implements EscrowKeyProvider {
  readonly name = 'keyvault';
  private cache = new Map<string, { at: number; v: { keyId: string; key: TransportKey } }>();
  constructor(private readonly vaultFor: (tenantId: string) => VaultLike) {}

  async transport(tenantId: string) {
    if (!TENANT_RE.test(tenantId)) throw new EscrowKeysUnavailableError('bad tenant id');
    const hit = this.cache.get(tenantId);
    if (hit && Date.now() - hit.at < 10 * 60_000) return hit.v;
    const pem = await this.vaultFor(tenantId).getSecret(`bitlocker-transport-${tenantId}`);
    const key = transportKeyFromPkcs8(pem);
    const v = { keyId: `kv:${tenantId}:${createHmac('sha256', 'securityiq-escrow-key-id').update(key.publicPoint).digest('hex').slice(0, 16)}`, key };
    this.cache.set(tenantId, { at: Date.now(), v });
    return v;
  }

  async wrap(tenantId: string, dek: Buffer) {
    const v = this.vaultFor(tenantId);
    const { kid } = await v.getKey(`bitlocker-kek-${tenantId}`);
    return { wrapped: await v.wrapKey(kid, 'RSA-OAEP-256', dek), kekRef: kid };
  }

  async unwrap(tenantId: string, wrapped: Buffer, kekRef: string) {
    if (!kekRef.includes(`/keys/bitlocker-kek-${tenantId}/`)) throw new EscrowKeysUnavailableError('key-encryption key of another tenant');
    return this.vaultFor(tenantId).unwrapKey(kekRef, 'RSA-OAEP-256', wrapped);
  }
}

/** Constant-time compare for fingerprints. */
export function sameBytes(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export type { KeyObject };
