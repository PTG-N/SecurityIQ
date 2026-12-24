import { createECDH, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  EscrowKeysUnavailableError, EscrowOpenError, LocalEscrowKeyProvider, additionalData, fingerprint, openSealed, seal, transportKeyFromPkcs8,
  transportPublicSpki, unseal,
} from './escrow-crypto';

// Produced by Go internal/escrow.Seal (agent) with the test scalar below:
// the server must open it and answer the same fingerprint.
const TEST_SCALAR_HEX = '1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988';
const GO = {
  "ephemeral_public_key": "BDiuVMoykUFdwlQ/PYc11ORdTMmg7NxeQnh1emvJRT93W875ea9VH+3Grh5BqhzdLZD6bA+dO37c5WxEDH00lKE=",
  "nonce": "XWH/ki6g0cYLuJcD",
  "ciphertext": "PUNHJRERBHhJULpLPVTJfC/UbvHyIepgYSmYoPybJ+LXoNj8sReGmjcAGKef0Ti+/6QtiBaodQhTsLIH7KKqZ+EueqCv/FhXtUezp0eS4PKizUBvL6sUvhGouXpuipzGpVnUW5kzVwriX+qb05OfVCuebiyRh2ipdSfMp5/M1FpEQD5u5PMDKhgcqoe8zf8Cr1eIeLppwg==",
  "fingerprint": "dWPGnYdZEzpoFTb+qpRbbSjJs3w1Gqc1/mmiZkRv5ME=",
  "device_id": "DEV-VECTOR000000001",
  "command_id": "cmd-vector-1",
  "volume": "C:",
  "protector_id": "{6F1D2C3B-0000-4000-8000-00000000000A}",
  "key_id": "pilot-1",
  "password": "111111-222222-333333-444444-555555-666666-777777-888888",
  "public_spki": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvXxzuIsum0ztpiAistqL4TGTpbVu3Cbn33hC4kzQtesGBa2nvag6xqK4DX4xQED6R/8WuDushc7bAURRu3znGg=="
};

function testTransport() {
  const e = createECDH('prime256v1');
  e.setPrivateKey(Buffer.from(TEST_SCALAR_HEX, 'hex'));
  return { scalar: Buffer.from(TEST_SCALAR_HEX, 'hex'), publicPoint: e.getPublicKey() };
}
const binding = { deviceId: GO.device_id, commandId: GO.command_id, volume: GO.volume, protectorId: GO.protector_id, keyId: GO.key_id };
const sealed = { ephemeralPublicKey: Buffer.from(GO.ephemeral_public_key, 'base64'), nonce: Buffer.from(GO.nonce, 'base64'), ciphertext: Buffer.from(GO.ciphertext, 'base64') };

describe('BitLocker escrow message (Go internal/escrow mirror)', () => {
  it('opens the Go agent\'s sealed message and answers the same fingerprint', () => {
    const t = testTransport();
    expect(transportPublicSpki(t).toString('base64')).toBe(GO.public_spki);
    const { password, fingerprint: fp } = openSealed(t, binding, sealed);
    expect(password.toString()).toBe(GO.password);
    expect(fp.toString('base64')).toBe(GO.fingerprint);
  });

  it('refuses another binding, a tampered message or another key', () => {
    const t = testTransport();
    for (const b of [{ ...binding, deviceId: 'DEV-OTHER' }, { ...binding, commandId: 'cmd-2' }, { ...binding, volume: 'D:' }, { ...binding, keyId: 'k2' }]) {
      expect(() => openSealed(t, b, sealed)).toThrow(EscrowOpenError);
    }
    const ct = Buffer.from(sealed.ciphertext); ct[0] ^= 1;
    expect(() => openSealed(t, binding, { ...sealed, ciphertext: ct })).toThrow(EscrowOpenError);
    const other = createECDH('prime256v1'); other.generateKeys();
    expect(() => openSealed({ scalar: other.getPrivateKey(), publicPoint: other.getPublicKey() }, binding, sealed)).toThrow(EscrowOpenError);
    expect(() => openSealed(t, binding, { ...sealed, ephemeralPublicKey: Buffer.alloc(65, 4) })).toThrow(EscrowOpenError);
  });

  it('matches the Go vectors for additional data and fingerprint', () => {
    const ad = additionalData({ deviceId: 'D', commandId: 'C', volume: 'C:', protectorId: 'P', keyId: 'K' });
    expect(ad.toString('hex')).toBe('001e' + Buffer.from('securityiq-bitlocker-escrow/v1').toString('hex') + '0001440001430002433a00015000014b');
    expect(fingerprint(Buffer.alloc(32, 7), 'P', Buffer.from('pw')).toString('hex')).toBe('66d3a461cd2e5f39e7869b2371c88c6cd414065e1a452750e9ed93b7dabfd28b');
  });
});

describe('envelope encryption at rest', () => {
  it('stores ciphertext only, binds tenant, device and protector, and round-trips', async () => {
    const p = new LocalEscrowKeyProvider(mkdtempSync(join(tmpdir(), 'bl-keys-')), 'test');
    const pw = Buffer.from(GO.password);
    const e = await seal(p, 'tenant-a', 'DEV-1', '{X}', pw);
    expect(e.ciphertext.toString()).not.toContain('111111');
    expect(e.wrappedKey.length).toBeGreaterThan(32);
    expect((await unseal(p, 'tenant-a', 'DEV-1', '{X}', e)).toString()).toBe(GO.password);
    await expect(unseal(p, 'tenant-a', 'DEV-2', '{X}', e)).rejects.toThrow();
    await expect(unseal(p, 'tenant-b', 'DEV-1', '{X}', e)).rejects.toThrow();
    const t1 = await p.transport('tenant-a');
    const t2 = await p.transport('tenant-a');
    expect(t1.keyId).toBe(t2.keyId);
    expect((await p.transport('tenant-b')).keyId).not.toBe(t1.keyId);
  });

  it('the local provider is refused in production and without a folder', () => {
    expect(() => new LocalEscrowKeyProvider('/x', 'production')).toThrow(EscrowKeysUnavailableError);
    expect(() => new LocalEscrowKeyProvider('', 'test')).toThrow(EscrowKeysUnavailableError);
  });

  it('reads a PKCS#8 transport key', () => {
    const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const k = transportKeyFromPkcs8(pem);
    expect(k.scalar.length).toBe(32);
    expect(k.publicPoint.length).toBe(65);
    expect(randomBytes(1).length).toBe(1);
  });
});
