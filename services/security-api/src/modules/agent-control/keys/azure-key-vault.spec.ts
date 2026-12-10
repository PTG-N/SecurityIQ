import { loadAgentControlConfig } from '../agent-control.config';
import {
  KeyObject, X509Certificate, constants, createHash, createPublicKey, generateKeyPairSync, privateDecrypt, publicEncrypt, sign,
} from 'crypto';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { verifyEd25519 } from '../wire/ed25519';
import { buildCsr, buildSelfSignedCa, buildSelfSignedCaWith, ecdsaRawToDer, parseAndVerifyCsr, parseCaCertificate } from '../wire/x509';
import {
  AzureCredential, KeyVaultClient, KeyVaultCommandKeyProvider, KeyVaultDeviceCaProvider, KeyVaultWrappedCommandKeyProvider,
  createWrappedCommandKey, keyVaultName,
} from './azure-key-vault';
import { commandSigningBytes } from '../wire/canonical';
import { p256SpkiFromXY, parseCommandPublicKey, verifyCommandSignature } from '../wire/sigkey';
import { CommandKeyUnavailableError, DeviceCaUnavailableError } from './providers';

const VAULT = 'https://siq-test.vault.azure.net';
const TENANT = '11111111-1111-4111-8111-111111111111';
const b64url = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s: string) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

/**
 * A fake Azure Key Vault speaking the REST shapes the client uses (api-version
 * 7.4): GET keys, POST sign (ES256, raw r||s), wrapkey/unwrapkey
 * (RSA-OAEP-256), GET secrets. Keys are real node:crypto keys, so signatures
 * and ciphertexts are genuine.
 */
function fakeVault(opts: { ecKty?: string; rsaKty?: string; cmdKty?: string; cmdCurve?: 'P-256' | 'P-384'; cmdOps?: string[] } = {}) {
  const keys = new Map<string, { kty: string; priv: KeyObject; version: string }>();
  const secrets = new Map<string, string>();
  const calls: Array<{ method: string; url: string; auth: string }> = [];
  const creates: Array<{ name: string; body: any }> = [];
  const add = (name: string, kty: string, priv: KeyObject) => keys.set(name, { kty, priv, version: 'abc123' });
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  add(`siq-device-ca-${TENANT}`, opts.ecKty ?? 'EC-HSM', ec);
  add('siq-command-wrap', opts.rsaKty ?? 'RSA-HSM', rsa);
  const cmd = generateKeyPairSync('ec', { namedCurve: opts.cmdCurve ?? 'P-256' }).privateKey;
  add(`siq-command-key-${TENANT}`, opts.cmdKty ?? 'EC-HSM', cmd);
  secrets.set(`siq-device-ca-cert-${TENANT}`, buildSelfSignedCa(ec, 'SecurityIQ Device CA (kv test)', new Date(), 365 * 86400));

  const json = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
  const fetch = async (url: string, init: any = {}) => {
    calls.push({ method: init.method ?? 'GET', url, auth: init.headers?.Authorization ?? '' });
    if (url.startsWith('http://169.254.169.254/')) {
      return json(200, { access_token: 'mi-token', expires_on: String(Math.floor(Date.now() / 1000) + 3600) });
    }
    if (init.headers?.Authorization !== 'Bearer mi-token') return json(401, { error: { code: 'Unauthorized' } });
    const u = new URL(url);
    if (u.searchParams.get('api-version') !== '7.4') return json(400, { error: { code: 'BadParameter' } });
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts[0] === 'secrets' && init.method === 'PUT') {
      secrets.set(parts[1], JSON.parse(init.body).value);
      return json(200, { id: `${VAULT}/secrets/${parts[1]}/v1` });
    }
    if (parts[0] === 'secrets') {
      const v = secrets.get(parts[1]);
      return v ? json(200, { value: v }) : json(404, { error: { code: 'SecretNotFound' } });
    }
    if (parts[0] === 'keys' && parts[2] === 'create' && init.method === 'POST') {
      // SR-22 rotation: POST /keys/{name}/create (a new key, or a new version of an existing name).
      const body = JSON.parse(init.body);
      if (!['EC-HSM', 'EC'].includes(body.kty) || body.crv !== 'P-256') return json(400, { error: { code: 'BadParameter' } });
      const priv = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
      const version = require('crypto').randomBytes(16).toString('hex');
      keys.set(parts[1], { kty: body.kty, priv, version });
      creates.push({ name: parts[1], body });
      const jwk: any = createPublicKey(priv).export({ format: 'jwk' });
      return json(200, { key: { ...jwk, kid: `${VAULT}/keys/${parts[1]}/${version}`, kty: body.kty, key_ops: body.key_ops }, attributes: { enabled: true } });
    }
    const k = keys.get(parts[1]);
    if (parts[0] !== 'keys' || !k) return json(404, { error: { code: 'KeyNotFound' } });
    const kid = `${VAULT}/keys/${parts[1]}/${k.version}`;
    if ((init.method ?? 'GET') === 'GET') {
      const jwk: any = createPublicKey(k.priv).export({ format: 'jwk' });
      const ops = parts[1].startsWith('siq-command-key-') && opts.cmdOps ? { key_ops: opts.cmdOps } : {};
      return json(200, { key: { ...jwk, kid, kty: k.kty, ...ops }, attributes: { enabled: true } });
    }
    const body = JSON.parse(init.body);
    const value = unb64url(body.value);
    switch (parts[3]) {
      case 'sign':
        if (body.alg !== 'ES256' || value.length !== 32) return json(400, { error: { code: 'BadParameter' } });
        // Key Vault signs the DIGEST it is given: emulate with a prehashed ECDSA.
        return json(200, { kid, value: b64url(signDigestP256(k.priv, value)) });
      case 'wrapkey':
        return json(200, { kid, value: b64url(publicEncrypt({ key: createPublicKey(k.priv), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, value)) });
      case 'unwrapkey':
        return json(200, { kid, value: b64url(privateDecrypt({ key: k.priv, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, value)) });
      default:
        return json(400, { error: { code: 'BadParameter' } });
    }
  };
  const client = new KeyVaultClient({ vaultUrl: VAULT, credential: new AzureCredential({ env: {}, fetch: fetch as any }), fetch: fetch as any });
  return { client, calls, keys, secrets, ec, cmd, creates };
}

/**
 * ECDSA P-256 over a precomputed digest, as Key Vault's `sign` does.
 * node:crypto only signs messages, so the fake vault carries this small
 * BigInt implementation (test-only; correctness is checked by node:crypto
 * verifying the resulting certificates).
 */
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
function signDigestP256(priv: KeyObject, digest: Buffer): Buffer {
  const d = big(unb64url((priv.export({ format: 'jwk' }) as any).d));
  const z = big(digest);
  for (;;) {
    const k = mod(big(require('crypto').randomBytes(32)), N);
    if (k === 0n) continue;
    const r = mod(mul(k, G)[0], N);
    const s = mod(inv(k, N) * (z + r * d), N);
    if (r && s) return Buffer.concat([be32(r), be32(s)]);
  }
}

describe('Azure Key Vault client', () => {
  it('uses a managed identity token and api-version 7.4, and refuses non-https vault URLs', async () => {
    const v = fakeVault();
    expect(await v.client.getSecret(`siq-device-ca-cert-${TENANT}`)).toMatch(/BEGIN CERTIFICATE/);
    expect(v.calls[0].url).toMatch(/^http:\/\/169\.254\.169\.254\/metadata\/identity\/oauth2\/token\?.*resource=https%3A%2F%2Fvault\.azure\.net/);
    expect(v.calls[1]).toMatchObject({ method: 'GET', auth: 'Bearer mi-token' });
    expect(() => new KeyVaultClient({ vaultUrl: 'http://siq.vault.azure.net', credential: { getToken: async () => 'x' } })).toThrow(/https/);
    expect(() => new KeyVaultClient({ vaultUrl: 'https://siq.vault.azure.net/path', credential: { getToken: async () => 'x' } })).toThrow();
  });

  it('refuses a key id that points at another vault', () => {
    const v = fakeVault();
    expect(() => v.client.checkKid('https://evil.vault.azure.net/keys/k/1')).toThrow(/configured vault/);
    expect(() => v.client.checkKid(`${VAULT}/keys/k/1/../../x`)).toThrow();
  });

  it('validates object names built from templates', () => {
    expect(keyVaultName('siq-ca-{tenant}', TENANT)).toBe(`siq-ca-${TENANT}`);
    expect(() => keyVaultName('siq/{tenant}', TENANT)).toThrow();
  });

  it('client-secret and workload-identity credentials post to Entra ID with the vault scope', async () => {
    const seen: any[] = [];
    const fetch = async (url: string, init: any) => {
      seen.push({ url, body: String(init.body) });
      return { ok: true, status: 200, json: async () => ({ access_token: 'sp', expires_in: 3600 }), text: async () => '' };
    };
    const cred = new AzureCredential({ env: { AZURE_TENANT_ID: 'tid', AZURE_CLIENT_ID: 'cid', AZURE_CLIENT_SECRET: 's3cret' }, fetch: fetch as any });
    expect(await cred.getToken()).toBe('sp');
    expect(await cred.getToken()).toBe('sp');
    expect(seen).toHaveLength(1); // cached
    expect(seen[0].url).toBe('https://login.microsoftonline.com/tid/oauth2/v2.0/token');
    expect(seen[0].body).toMatch(/scope=https%3A%2F%2Fvault\.azure\.net%2F\.default/);
    expect(seen[0].body).toMatch(/grant_type=client_credentials/);
  });
});

describe('KeyVaultDeviceCaProvider (EC-HSM P-256, ES256)', () => {
  function provider(v: ReturnType<typeof fakeVault>, requireHsm = true) {
    return new KeyVaultDeviceCaProvider({
      client: v.client, keyTemplate: 'siq-device-ca-{tenant}', certSecretTemplate: 'siq-device-ca-cert-{tenant}',
      lifetimeSeconds: 30 * 86400, cacheSeconds: 3600, requireHsm,
    });
  }

  it('issues an Ed25519 client certificate signed in the vault, verifiable against the CA certificate', async () => {
    const v = fakeVault();
    const ca = await provider(v).caFor(TENANT);
    expect(ca).not.toBeNull();
    const { privateKey } = generateKeyPairSync('ed25519');
    const csr = parseAndVerifyCsr(buildCsr(privateKey, 'DEV-0123456789ABCDEF'));
    const cert = await ca!.issue(csr.spki, 'DEV-0123456789ABCDEF', TENANT, new Date());
    const leaf = new X509Certificate(cert.der);
    expect(leaf.verify(createPublicKey(v.ec))).toBe(true);
    expect(leaf.subject).toContain('CN=DEV-0123456789ABCDEF');
    expect(leaf.publicKey.asymmetricKeyType).toBe('ed25519');
    expect(cert.chainPem).toContain(ca!.ca.x509.toString().trim());
    expect(v.calls.some((c) => c.method === 'POST' && /\/keys\/siq-device-ca-[^/]+\/abc123\/sign\?api-version=7\.4$/.test(c.url))).toBe(true);
  });

  it('refuses a software-protected key when HSM is required, a mismatched certificate, and a missing secret', async () => {
    await expect(provider(fakeVault({ ecKty: 'EC' })).caFor(TENANT)).rejects.toBeInstanceOf(DeviceCaUnavailableError);
    expect(await provider(fakeVault({ ecKty: 'EC' }), false).caFor(TENANT)).not.toBeNull();
    const v = fakeVault();
    v.secrets.set(`siq-device-ca-cert-${TENANT}`, buildSelfSignedCa(generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey, 'x', new Date(), 86400));
    await expect(provider(v).caFor(TENANT)).rejects.toThrow(/does not match/);
    await expect(provider(fakeVault()).caFor('22222222-2222-4222-8222-222222222222')).rejects.toThrow(/SecretNotFound|404/);
  });
});

describe('tools/make-device-ca: a CA certificate for a non-exportable HSM key', () => {
  it('is signed inside the vault, accepted by the API parser and the provider, and issues verifiable client certificates', async () => {
    const v = fakeVault();
    v.secrets.clear(); // a fresh tenant: key only, no certificate yet
    const key = await v.client.getKey(`siq-device-ca-${TENANT}`);
    const spki = p256SpkiFromXY(key.x as Buffer, key.y as Buffer);
    const pem = await buildSelfSignedCaWith(spki, {
      algorithm: 'ecdsa-p256-sha256',
      sign: async (tbs) => ecdsaRawToDer(await v.client.sign(key.kid, 'ES256', createHash('sha256').update(tbs).digest())),
    }, `SecurityIQ Device CA ${TENANT}`, new Date(), 1825 * 86400);
    const parsed = parseCaCertificate(Buffer.from(pem));
    expect(parsed.keyAlgorithm).toBe('ecdsa-p256');
    expect(parsed.x509.ca).toBe(true);
    expect(new X509Certificate(pem).verify(createPublicKey(v.ec))).toBe(true);
    await v.client.setSecret(`siq-device-ca-cert-${TENANT}`, pem);
    const ca = await new KeyVaultDeviceCaProvider({
      client: v.client, keyTemplate: 'siq-device-ca-{tenant}', certSecretTemplate: 'siq-device-ca-cert-{tenant}',
      lifetimeSeconds: 30 * 86400, cacheSeconds: 3600, requireHsm: true,
    }).caFor(TENANT);
    const { privateKey } = generateKeyPairSync('ed25519');
    const cert = await ca!.issue(parseAndVerifyCsr(buildCsr(privateKey, 'DEV-0123456789ABCDEF')).spki, 'DEV-0123456789ABCDEF', TENANT, new Date());
    expect(new X509Certificate(cert.der).verify(createPublicKey(v.ec))).toBe(true);
    expect(new X509Certificate(cert.der).checkIssued(new X509Certificate(pem))).toBe(true);
  });

  it('refuses a signer whose signature does not match the CA key, and a non-P-256 key', async () => {
    const v = fakeVault();
    const key = await v.client.getKey(`siq-device-ca-${TENANT}`);
    const spki = p256SpkiFromXY(key.x as Buffer, key.y as Buffer);
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    await expect(buildSelfSignedCaWith(spki, { algorithm: 'ecdsa-p256-sha256', sign: async (tbs) => sign('sha256', tbs, other) },
      'x', new Date(), 86400)).rejects.toThrow(/does not verify/);
    const ed = createPublicKey(generateKeyPairSync('ed25519').privateKey).export({ format: 'der', type: 'spki' }) as Buffer;
    await expect(buildSelfSignedCaWith(ed, { algorithm: 'ecdsa-p256-sha256', sign: async () => Buffer.alloc(0) }, 'x', new Date(), 86400))
      .rejects.toThrow(/P-256/);
  });
});

describe('KeyVaultDeviceCaProvider with a Managed HSM (keys) and a Key Vault (CA certificate secret)', () => {
  it('reads the CA certificate from the secret vault and signs with the key vault', async () => {
    const keys = fakeVault();
    const secrets = fakeVault();
    // The HSM holds no secrets; the certificate lives only in the other vault.
    secrets.secrets.set(`siq-device-ca-cert-${TENANT}`, keys.secrets.get(`siq-device-ca-cert-${TENANT}`) as any);
    keys.secrets.clear();
    const p = new KeyVaultDeviceCaProvider({
      client: keys.client, secretClient: secrets.client, keyTemplate: 'siq-device-ca-{tenant}', certSecretTemplate: 'siq-device-ca-cert-{tenant}',
      lifetimeSeconds: 30 * 86400, cacheSeconds: 3600, requireHsm: true,
    });
    const ca = await p.caFor(TENANT);
    const { privateKey } = generateKeyPairSync('ed25519');
    const csr = parseAndVerifyCsr(buildCsr(privateKey, 'DEV-0123456789ABCDEF'));
    const cert = await ca!.issue(csr.spki, 'DEV-0123456789ABCDEF', TENANT, new Date());
    expect(new X509Certificate(cert.der).verify(createPublicKey(keys.ec))).toBe(true);
    expect(secrets.calls.some((c) => /\/secrets\/siq-device-ca-cert-/.test(c.url))).toBe(true);
    expect(keys.calls.some((c) => /\/secrets\//.test(c.url))).toBe(false);
    expect(keys.calls.some((c) => c.method === 'POST' && /\/sign\?/.test(c.url))).toBe(true);
  });

  it('AGENT_AZURE_KV_SECRET_URL defaults to the key vault URL', () => {
    expect(loadAgentControlConfig({ AGENT_AZURE_KEYVAULT_URL: 'https://a.vault.azure.net/' }).azureKeyVault.secretUrl).toBe('https://a.vault.azure.net');
    expect(loadAgentControlConfig({ AGENT_AZURE_KEYVAULT_URL: 'https://a.managedhsm.azure.net', AGENT_AZURE_KV_SECRET_URL: 'https://b.vault.azure.net' })
      .azureKeyVault.secretUrl).toBe('https://b.vault.azure.net');
  });
});

describe('KeyVaultCommandKeyProvider (EC-HSM P-256, ES256; decision 8)', () => {
  const mk = (v: ReturnType<typeof fakeVault>, requireHsm = true) =>
    new KeyVaultCommandKeyProvider({ client: v.client, keyTemplate: 'siq-command-key-{tenant}', requireHsm });

  it('signs the SHA-256 digest inside Key Vault and returns the 64-byte r||s; command_public_key is DER SPKI', async () => {
    const v = fakeVault();
    const signer = await mk(v).signerFor(TENANT);
    expect(signer.algorithm).toBe('ES256');
    const spki = signer.publicKeyBytes();
    expect(spki.length).toBe(91);
    expect(spki).toEqual(createPublicKey(v.cmd).export({ format: 'der', type: 'spki' }));
    expect(parseCommandPublicKey(spki)?.algorithm).toBe('ES256');

    const bytes = commandSigningBytes({
      id: 'cmd-1', type: 'INSTALL_SOFTWARE', device_id: 'DEV-0123456789ABCDEF', approval_ref: 'gate-1',
      issued_at: 1765195200, expires_at: 1765195500, params: { softwareId: 'vlc' },
    });
    const sig = await signer.sign(bytes);
    expect(sig.length).toBe(64);
    expect(verifyCommandSignature(spki, bytes, sig)).toBe(true);
    expect(verifyCommandSignature(spki, Buffer.concat([bytes, Buffer.from('x')]), sig)).toBe(false);
    // The vault saw a digest, never the signed bytes, and the pinned version.
    const sign = v.calls.filter((c) => c.method === 'POST' && c.url.includes('/sign'));
    expect(sign).toHaveLength(1);
    expect(sign[0].url).toMatch(new RegExp(`/keys/siq-command-key-${TENANT}/abc123/sign\\?api-version=7\\.4$`));
  });

  it('reads the public key once per tenant and pins its version', async () => {
    const v = fakeVault();
    const p = mk(v);
    await p.signerFor(TENANT);
    await p.signerFor(TENANT);
    const gets = () => v.calls.filter((c) => c.method === 'GET' && c.url.includes('/keys/siq-command-key-')).length;
    expect(gets()).toBe(1);
    p.forget(TENANT);
    await p.signerFor(TENANT);
    expect(gets()).toBe(2);
  });

  it('refuses a signature that does not verify with the pinned key', async () => {
    const v = fakeVault();
    const signer = await mk(v).signerFor(TENANT);
    // The key in the vault changes under the pinned public key (e.g. a new version).
    v.keys.set(`siq-command-key-${TENANT}`, { kty: 'EC-HSM', priv: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey, version: 'abc123' });
    await expect(signer.sign(Buffer.from('x'))).rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });

  it('fails closed: software key when HSM required, wrong curve, no sign op, missing key, no {tenant}', async () => {
    await expect(mk(fakeVault({ cmdKty: 'EC' })).signerFor(TENANT)).rejects.toThrow(/EC-HSM/);
    expect((await mk(fakeVault({ cmdKty: 'EC' }), false).signerFor(TENANT)).algorithm).toBe('ES256');
    await expect(mk(fakeVault({ cmdCurve: 'P-384' })).signerFor(TENANT)).rejects.toThrow(/P-256/);
    await expect(mk(fakeVault({ cmdOps: ['verify'] })).signerFor(TENANT)).rejects.toThrow(/sign/);
    expect((await mk(fakeVault({ cmdOps: ['sign', 'verify'] })).signerFor(TENANT)).algorithm).toBe('ES256');
    await expect(mk(fakeVault()).signerFor('22222222-2222-4222-8222-222222222222')).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(new KeyVaultCommandKeyProvider({ client: fakeVault().client, keyTemplate: 'one-key', requireHsm: true }).signerFor(TENANT))
      .rejects.toThrow(/\{tenant\}/);
  });
});

describe('KeyVaultCommandKeyProvider rotation (SR-22)', () => {
  const mk = (v: ReturnType<typeof fakeVault>) =>
    new KeyVaultCommandKeyProvider({ client: v.client, keyTemplate: 'siq-command-key-{tenant}', requireHsm: true });

  it('creates a NEW non-exportable EC-HSM P-256 key (new name), so the tenant key and its latest version are untouched', async () => {
    const v = fakeVault();
    const p = mk(v);
    const oldRef = await p.currentKeyRef(TENANT);
    expect(oldRef).toBe(`${VAULT}/keys/siq-command-key-${TENANT}/abc123`);
    const newRef = await p.createRotationKey(TENANT);
    expect(v.creates).toHaveLength(1);
    expect(v.creates[0].name).toMatch(new RegExp(`^siq-command-key-${TENANT}-r[0-9a-z]+$`));
    expect(v.creates[0].body).toMatchObject({ kty: 'EC-HSM', crv: 'P-256', key_ops: ['sign', 'verify'], attributes: { exportable: false } });
    expect(newRef).toMatch(new RegExp(`^${VAULT}/keys/${v.creates[0].name}/[0-9a-f]{32}$`));

    const oldSigner = await p.signerForRef(TENANT, oldRef);
    const newSigner = await p.signerForRef(TENANT, newRef);
    expect(newSigner.publicKeyBytes()).not.toEqual(oldSigner.publicKeyBytes());
    // signerFor keeps the tenant's own key: nothing switched by creating the new one.
    expect((await mk(v).signerFor(TENANT)).publicKeyBytes()).toEqual(oldSigner.publicKeyBytes());
    const bytes = commandSigningBytes({ id: 'c', type: 'REFRESH_POLICY', device_id: 'DEV-0123456789ABCDEF', issued_at: 1, expires_at: 2, params: {} });
    expect(verifyCommandSignature(newSigner.publicKeyBytes(), bytes, await newSigner.sign(bytes))).toBe(true);
    expect(v.calls.some((c) => c.method === 'POST' && c.url.includes(`/keys/${v.creates[0].name}/`) && c.url.includes('/sign'))).toBe(true);
  });

  it('fails closed on a ref of another tenant, another vault or an unrelated key', async () => {
    const v = fakeVault();
    const p = mk(v);
    const newRef = await p.createRotationKey(TENANT);
    const other = '22222222-2222-4222-8222-222222222222';
    await expect(p.signerForRef(other, newRef)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(p.signerForRef(TENANT, newRef.replace('siq-test', 'evil'))).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(p.signerForRef(TENANT, `${VAULT}/keys/siq-device-ca-${TENANT}/abc123`)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(p.signerForRef(TENANT, `${VAULT}/keys/siq-command-key-${TENANT}/deadbeef`)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });
});

describe('KeyVaultWrappedCommandKeyProvider (DEPRECATED: Ed25519 seed wrapped by RSA-HSM)', () => {
  function blobDir() {
    return mkdtempSync(join(tmpdir(), 'siq-kv-'));
  }

  it('round-trips: create a wrapped key, then sign with it after unwrapping', async () => {
    const v = fakeVault();
    const blob = await createWrappedCommandKey(v.client, 'siq-command-wrap', TENANT);
    expect(JSON.stringify(blob)).not.toMatch(/PRIVATE/);
    const dir = blobDir();
    writeFileSync(join(dir, `command-${TENANT}.json`), JSON.stringify(blob));
    const p = new KeyVaultWrappedCommandKeyProvider({
      client: v.client, unwrapKeyName: 'siq-command-wrap', blobTemplate: join(dir, 'command-{tenant}.json'), cacheSeconds: 60, requireHsm: true,
    });
    const signer = await p.signerFor(TENANT);
    expect(signer.algorithm).toBe('Ed25519');
    expect(signer.publicKeyBytes()).toEqual(Buffer.from(blob.public_key, 'base64'));
    const sig = await signer.sign(Buffer.from('policy'));
    expect(verifyEd25519(signer.publicKeyBytes(), Buffer.from('policy'), sig)).toBe(true);
    const unwraps = () => v.calls.filter((c) => c.url.includes('/unwrapkey')).length;
    await p.signerFor(TENANT);
    expect(unwraps()).toBe(1); // cached within cacheSeconds
    p.forget();
    await p.signerFor(TENANT);
    expect(unwraps()).toBe(2);
  });

  it('fails closed: other tenant\'s blob, foreign vault, wrong key name, tampered public key, software key', async () => {
    const v = fakeVault();
    const blob = await createWrappedCommandKey(v.client, 'siq-command-wrap', TENANT);
    const mk = (b: any, o: any = {}) => new KeyVaultWrappedCommandKeyProvider({
      client: o.client ?? v.client, unwrapKeyName: o.name ?? 'siq-command-wrap', blobTemplate: '/kv/command-{tenant}.json',
      cacheSeconds: 0, requireHsm: true, readBlob: () => JSON.stringify(b),
    });
    for (const [b, o] of [
      [{ ...blob, tenant_id: '99999999-9999-4999-8999-999999999999' }, {}],
      [{ ...blob, kid: blob.kid.replace('siq-test', 'evil') }, {}],
      [blob, { name: 'another-key' }],
      [{ ...blob, public_key: Buffer.alloc(32, 1).toString('base64') }, {}],
      [blob, { client: fakeVault({ rsaKty: 'RSA' }).client }],
    ] as Array<[any, any]>) {
      await expect(mk(b, o).signerFor(TENANT)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    }
    await expect(new KeyVaultWrappedCommandKeyProvider({
      client: v.client, unwrapKeyName: 'siq-command-wrap', blobTemplate: '/kv/one-for-all.json', cacheSeconds: 0, requireHsm: true,
    }).signerFor(TENANT)).rejects.toThrow(/\{tenant\}/);
  });
});
