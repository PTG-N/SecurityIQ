import { createPublicKey, generateKeyPairSync, sign } from 'crypto';
import { rawPublicKey } from './ed25519';
import {
  commandKeyAlgorithm, commandPublicKeyBytes, p256SpkiFromXY, parseCommandPublicKey, signWithKey, verifyCommandSignature,
} from './sigkey';

/** Mirrors agent internal/sigkey (sigkey_test.go): both key forms, both ES256 encodings, fail closed. */
describe('command key encodings (decision 8)', () => {
  const msg = Buffer.from('21:securityiq-command-v1\n');

  it('Ed25519: 32-byte raw key, 64-byte signature', () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const pub = commandPublicKeyBytes(privateKey);
    expect(pub).toEqual(rawPublicKey(privateKey));
    expect(commandKeyAlgorithm(privateKey)).toBe('Ed25519');
    const sig = signWithKey(privateKey, msg);
    expect(sig).toHaveLength(64);
    expect(verifyCommandSignature(pub, msg, sig)).toBe(true);
    expect(verifyCommandSignature(pub, Buffer.from('other'), sig)).toBe(false);
  });

  it('P-256: DER SPKI key; ES256 r||s (what Key Vault returns) and ASN.1 DER both verify', () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pub = commandPublicKeyBytes(privateKey);
    expect(pub).toHaveLength(91);
    expect(parseCommandPublicKey(pub)?.algorithm).toBe('ES256');
    const raw = signWithKey(privateKey, msg);
    expect(raw).toHaveLength(64);
    expect(verifyCommandSignature(pub, msg, raw)).toBe(true);
    const der = sign('sha256', msg, privateKey);
    expect(verifyCommandSignature(pub, msg, der)).toBe(true);
    const bad = Buffer.from(raw);
    bad[10] ^= 1;
    expect(verifyCommandSignature(pub, msg, bad)).toBe(false);
  });

  it('builds the same SPKI from Key Vault x/y as node:crypto exports', () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk: any = publicKey.export({ format: 'jwk' });
    const spki = p256SpkiFromXY(Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url'));
    expect(spki).toEqual(publicKey.export({ format: 'der', type: 'spki' }));
    expect(() => p256SpkiFromXY(Buffer.alloc(32, 1), Buffer.alloc(32, 2))).toThrow();
  });

  it('fails closed on other key types and garbage', () => {
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
    expect(parseCommandPublicKey(p384)).toBeNull();
    expect(parseCommandPublicKey(Buffer.alloc(31))).toBeNull();
    expect(verifyCommandSignature(p384, msg, Buffer.alloc(64))).toBe(false);
    expect(verifyCommandSignature(Buffer.alloc(0), msg, Buffer.alloc(64))).toBe(false);
    expect(() => commandKeyAlgorithm(generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey)).toThrow(/Ed25519 or ECDSA P-256/);
    // An Ed25519 signature does not verify under a P-256 key, nor vice versa.
    const ed = generateKeyPairSync('ed25519').privateKey;
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    expect(verifyCommandSignature(commandPublicKeyBytes(ec), msg, signWithKey(ed, msg))).toBe(false);
    expect(verifyCommandSignature(commandPublicKeyBytes(ed), msg, signWithKey(ec, msg))).toBe(false);
    expect(createPublicKey({ key: commandPublicKeyBytes(ec), format: 'der', type: 'spki' }).asymmetricKeyType).toBe('ec');
  });
});
