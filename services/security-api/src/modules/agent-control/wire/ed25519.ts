/**
 * Ed25519 helpers over node:crypto. Raw 32-byte public keys are what the agent
 * sends (hex in headers, base64 in JSON); node:crypto wants SPKI/PKCS#8.
 */
import { KeyObject, createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function publicKeyFromRaw(raw: Buffer): KeyObject {
  if (raw.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}

export function rawPublicKey(key: KeyObject): Buffer {
  const der = (key.type === 'private' ? createPublicKey(key) : key).export({ format: 'der', type: 'spki' }) as Buffer;
  if (der.length !== 44 || !der.subarray(0, 12).equals(SPKI_PREFIX)) throw new Error('not an Ed25519 key');
  return Buffer.from(der.subarray(12));
}

export function loadPrivateKeyPem(pem: string | Buffer): KeyObject {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('key is not Ed25519');
  return key;
}

export function signEd25519(key: KeyObject, data: Buffer): Buffer {
  return sign(null, data, key);
}

export function verifyEd25519(publicKeyRaw: Buffer, data: Buffer, signature: Buffer): boolean {
  try {
    if (signature.length !== 64) return false;
    return verify(null, data, publicKeyFromRaw(publicKeyRaw), signature);
  } catch {
    return false;
  }
}

/** Go identity.deriveDeviceID: "DEV-" + upper(hex(sha256(pub))[:16]). */
export function deviceIdFromPublicKey(raw: Buffer): string {
  return 'DEV-' + createHash('sha256').update(raw).digest('hex').slice(0, 16).toUpperCase();
}

/** Strict lowercase/uppercase hex decode; null on anything else. */
export function fromHex(value: unknown, expectedBytes?: number): Buffer | null {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(value)) return null;
  const buf = Buffer.from(value, 'hex');
  if (expectedBytes !== undefined && buf.length !== expectedBytes) return null;
  return buf;
}

/** Strict standard base64 decode (proto JSON `bytes`); null on anything else. */
export function fromBase64(value: unknown): Buffer | null {
  if (typeof value !== 'string') return null;
  // Proto JSON parsers accept URL-safe too; normalise before the strict check.
  const s = value.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  const buf = Buffer.from(s, 'base64');
  return buf;
}
