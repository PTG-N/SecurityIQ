/**
 * A minimal fake Azure Key Vault / Managed HSM for the interop check: one
 * EC-HSM P-256 key, `GET /keys/{name}` and `POST /keys/{name}/{version}/sign`
 * with `alg: ES256` over a 32-byte DIGEST, answering the 64-byte r||s as
 * base64url — the REST shapes KeyVaultClient speaks (api-version 7.4).
 *
 * node:crypto only signs messages, never a precomputed digest, so ECDSA over
 * the digest is done here with BigInt arithmetic (test-only; every signature
 * is then verified by node:crypto in the provider and by Go's crypto/ecdsa).
 */
import { createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { AzureCredential, KeyVaultClient } from '../keys/azure-key-vault';

const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const G: [bigint, bigint] = [
  BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'),
  BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'),
];
const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
function inv(a: bigint, m: bigint): bigint {
  let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
  while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return mod(s0, m);
}
function add(a: [bigint, bigint] | null, b: [bigint, bigint] | null): [bigint, bigint] | null {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], P) === 0n) return null;
  const l = a[0] === b[0] ? mod((3n * a[0] * a[0] - 3n) * inv(2n * a[1], P), P) : mod((b[1] - a[1]) * inv(b[0] - a[0], P), P);
  const x = mod(l * l - a[0] - b[0], P);
  return [x, mod(l * (a[0] - x) - a[1], P)];
}
function mul(k: bigint, pt: [bigint, bigint]): [bigint, bigint] {
  let r: [bigint, bigint] | null = null;
  let q: [bigint, bigint] | null = pt;
  while (k > 0n) { if (k & 1n) r = add(r, q); q = add(q, q); k >>= 1n; }
  return r as [bigint, bigint];
}
const big = (b: Buffer) => BigInt(`0x${b.toString('hex') || '0'}`);
const be32 = (v: bigint) => Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
const b64url = (b: Buffer) => b.toString('base64url');

export function signDigestP256(priv: KeyObject, digest: Buffer): Buffer {
  const d = big(Buffer.from((priv.export({ format: 'jwk' }) as any).d, 'base64url'));
  const z = big(digest);
  for (;;) {
    const k = mod(big(randomBytes(32)), N);
    if (k === 0n) continue;
    const r = mod(mul(k, G)[0], N);
    const s = mod(inv(k, N) * (z + r * d), N);
    if (r && s) return Buffer.concat([be32(r), be32(s)]);
  }
}

export const FAKE_VAULT = 'https://siq-interop.managedhsm.azure.net';

/** A KeyVaultClient talking to an in-process fake holding `siq-command-key-<tenant>` as EC-HSM P-256. */
export function fakeKeyVault(tenantId: string): { client: KeyVaultClient; key: KeyObject; signCalls: () => number } {
  const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const name = `siq-command-key-${tenantId}`;
  const version = '0123abcd';
  let signs = 0;
  const json = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
  const fetch = async (url: string, init: any = {}) => {
    if (url.startsWith('http://169.254.169.254/')) return json(200, { access_token: 'mi', expires_on: String(Math.floor(Date.now() / 1000) + 3600) });
    const u = new URL(url);
    const parts = u.pathname.split('/').filter(Boolean);
    if (u.origin !== FAKE_VAULT || u.searchParams.get('api-version') !== '7.4' || parts[0] !== 'keys' || parts[1] !== name) {
      return json(404, { error: { code: 'KeyNotFound' } });
    }
    const kid = `${FAKE_VAULT}/keys/${name}/${version}`;
    if ((init.method ?? 'GET') === 'GET') {
      const jwk: any = createPublicKey(key).export({ format: 'jwk' });
      return json(200, { key: { kid, kty: 'EC-HSM', crv: 'P-256', x: jwk.x, y: jwk.y, key_ops: ['sign', 'verify'] }, attributes: { enabled: true } });
    }
    const body = JSON.parse(init.body);
    const digest = Buffer.from(body.value, 'base64url');
    if (parts[2] !== version || parts[3] !== 'sign' || body.alg !== 'ES256' || digest.length !== 32) return json(400, { error: { code: 'BadParameter' } });
    signs++;
    return json(200, { kid, value: b64url(signDigestP256(key, digest)) });
  };
  const client = new KeyVaultClient({ vaultUrl: FAKE_VAULT, credential: new AzureCredential({ env: {}, fetch: fetch as any }), fetch: fetch as any });
  return { client, key, signCalls: () => signs };
}
