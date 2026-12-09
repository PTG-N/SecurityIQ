/**
 * The control plane's command key as the agent sees it — the TypeScript twin
 * of agent/securityiq-agent/internal/sigkey (decision 8, docs/agent/WIRE.md
 * "Signing keys: Ed25519 or P-256").
 *
 * command_public_key (EnrolResponse):
 *   - exactly 32 bytes: a raw Ed25519 public key;
 *   - otherwise: a DER SubjectPublicKeyInfo holding an ECDSA P-256 key.
 *
 * Signatures over commands, policy and artefacts:
 *   - Ed25519: 64 bytes;
 *   - ES256: ECDSA P-256 over SHA-256 of the signed bytes, sent as the 64-byte
 *     r||s form Azure Key Vault returns (the agent also accepts ASN.1 DER, but
 *     the control plane always sends r||s).
 *
 * Dependency-free (node:crypto only) so the self-check and the Go interop
 * check load it with --experimental-strip-types.
 */
import { createPublicKey, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { publicKeyFromRaw, rawPublicKey } from './ed25519';

export type CommandKeyAlgorithm = 'Ed25519' | 'ES256';

/** DER SPKI header of an uncompressed P-256 public key (id-ecPublicKey, prime256v1). */
export const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

/** SPKI DER for a P-256 point given as JWK/Key Vault x and y (32 bytes each). */
export function p256SpkiFromXY(x: Buffer, y: Buffer): Buffer {
  if (x.length !== 32 || y.length !== 32) throw new Error('P-256 coordinates must be 32 bytes each');
  const spki = Buffer.concat([P256_SPKI_PREFIX, Buffer.from([4]), x, y]);
  // Parsing proves the point is on the curve.
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('not a P-256 key');
  return spki;
}

/** Which algorithm a private (or public) key signs with; throws for anything else. */
export function commandKeyAlgorithm(key: KeyObject): CommandKeyAlgorithm {
  if (key.asymmetricKeyType === 'ed25519') return 'Ed25519';
  if (key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1') return 'ES256';
  throw new Error('the command key must be Ed25519 or ECDSA P-256');
}

/** The command_public_key encoding of a key: raw 32 bytes (Ed25519) or DER SPKI (P-256). */
export function commandPublicKeyBytes(key: KeyObject): Buffer {
  const pub = key.type === 'private' ? createPublicKey(key) : key;
  if (commandKeyAlgorithm(pub) === 'Ed25519') return rawPublicKey(pub);
  const der = pub.export({ format: 'der', type: 'spki' }) as Buffer;
  if (der.length !== 91 || !der.subarray(0, P256_SPKI_PREFIX.length).equals(P256_SPKI_PREFIX)) {
    throw new Error('unexpected P-256 SPKI encoding');
  }
  return der;
}

/** Sign with a local key: Ed25519, or ES256 as 64-byte r||s (the Key Vault form). */
export function signWithKey(key: KeyObject, data: Buffer): Buffer {
  return commandKeyAlgorithm(key) === 'Ed25519'
    ? nodeSign(null, data, key)
    : nodeSign('sha256', data, { key, dsaEncoding: 'ieee-p1363' });
}

export interface ParsedCommandKey {
  algorithm: CommandKeyAlgorithm;
  key: KeyObject;
  bytes: Buffer;
}

/** Mirrors Go sigkey.Parse. Null for anything that is neither form. */
export function parseCommandPublicKey(bytes: Buffer): ParsedCommandKey | null {
  try {
    if (bytes.length === 32) return { algorithm: 'Ed25519', key: publicKeyFromRaw(bytes), bytes: Buffer.from(bytes) };
    const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
    return { algorithm: 'ES256', key, bytes: Buffer.from(bytes) };
  } catch {
    return null;
  }
}

/** Mirrors Go sigkey.PublicKey.Verify: never throws, fails closed. */
export function verifyCommandSignature(publicKey: Buffer, data: Buffer, signature: Buffer): boolean {
  const parsed = parseCommandPublicKey(publicKey);
  if (!parsed) return false;
  try {
    if (parsed.algorithm === 'Ed25519') return signature.length === 64 && nodeVerify(null, data, parsed.key, signature);
    if (signature.length === 64) return nodeVerify('sha256', data, { key: parsed.key, dsaEncoding: 'ieee-p1363' }, signature);
    return nodeVerify('sha256', data, { key: parsed.key, dsaEncoding: 'der' }, signature);
  } catch {
    return false;
  }
}
