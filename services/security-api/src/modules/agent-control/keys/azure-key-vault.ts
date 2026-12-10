/**
 * Azure Key Vault signing backends, over plain `fetch` (no Azure SDK: a new
 * runtime dependency of the API needs the architect's approval, and the REST
 * surface used here is five calls).
 *
 * ── Keys (decision 8, docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md) ──
 * Azure Key Vault and Managed HSM do NOT support Ed25519/EdDSA (RSA, EC and
 * oct keys only). The agent therefore accepts ECDSA P-256 / ES256 too
 * (agent internal/sigkey), and:
 *
 * - COMMAND KEY → a non-exportable **EC-HSM P-256** key per tenant. Signing =
 *   SHA-256 of the signed bytes, then `POST /keys/{name}/{version}/sign` with
 *   `alg: ES256`; Key Vault returns the 64-byte r||s (base64url), which is the
 *   signature the agent receives. The public key is read once (x, y → DER
 *   SPKI) and is `command_public_key`. The key never leaves the HSM.
 *   (`KeyVaultCommandKeyProvider`)
 * - DEVICE CA → a non-exportable EC-HSM P-256 key signs certificates with
 *   ES256. (`KeyVaultDeviceCaProvider`)
 * - DEPRECATED, migration only: `KeyVaultWrappedCommandKeyProvider`, an
 *   Ed25519 seed wrapped by an RSA-HSM key and unwrapped into API memory. It
 *   exists so tenants whose agents pinned an Ed25519 key keep working until
 *   those agents are re-enrolled under the HSM key. Do not provision new
 *   tenants with it.
 *
 * Plain TypeScript (no decorators, no parameter properties) so it loads under
 * `node --experimental-strip-types` for the self-check.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, verify as nodeVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { rawPublicKey, signEd25519 } from '../wire/ed25519';
import { p256SpkiFromXY } from '../wire/sigkey';
import { ecdsaRawToDer, parseCaCertificate } from '../wire/x509';
import type { CaSigner, ParsedCaCert } from '../wire/x509';
import {
  CommandKeyUnavailableError, DeviceCaUnavailableError, deviceCaFrom,
} from './providers';
import type { CommandKeyProvider, CommandSigner, DeviceCa, DeviceCaProvider, RotatableCommandKeyProvider } from './providers';

export const KEY_VAULT_API_VERSION = '7.4';
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const NAME_RE = /^[0-9A-Za-z-]{1,127}$/;
const TIMEOUT_MS = 10_000;

type FetchFn = (url: string, init?: any) => Promise<{ ok: boolean; status: number; json(): Promise<any>; text(): Promise<string> }>;

export class KeyVaultError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

const b64url = (b: Buffer): string => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (s: unknown): Buffer => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new Error('not base64url');
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
};

/** `{tenant}` substitution with a strict Key Vault name check. */
export function keyVaultName(template: string, tenantId: string): string {
  const name = template.split('{tenant}').join(tenantId);
  if (!NAME_RE.test(name)) throw new Error(`'${name}' is not a valid Key Vault object name`);
  return name;
}

// ── Credentials (Microsoft Entra ID tokens for https://vault.azure.net) ───────

export interface AccessTokenSource {
  getToken(): Promise<string>;
}

/**
 * Picks the credential from the standard Azure environment variables:
 * - AZURE_FEDERATED_TOKEN_FILE + AZURE_CLIENT_ID + AZURE_TENANT_ID: workload identity (AKS);
 * - AZURE_CLIENT_SECRET + AZURE_CLIENT_ID + AZURE_TENANT_ID: service principal;
 * - otherwise managed identity (App Service IDENTITY_ENDPOINT, else IMDS),
 *   user-assigned when AZURE_CLIENT_ID is set.
 * Tokens are cached until five minutes before expiry and never logged.
 */
export class AzureCredential implements AccessTokenSource {
  private readonly env: Record<string, string | undefined>;
  private readonly fetchImpl: FetchFn;
  private readonly resource: string;
  private cached: { token: string; expiresAt: number } | null = null;

  constructor(opts: { env?: Record<string, string | undefined>; fetch?: FetchFn; resource?: string } = {}) {
    this.env = opts.env ?? process.env;
    this.fetchImpl = opts.fetch ?? (globalThis.fetch as unknown as FetchFn);
    this.resource = opts.resource ?? 'https://vault.azure.net';
  }

  async getToken(): Promise<string> {
    if (this.cached && Date.now() < this.cached.expiresAt - 300_000) return this.cached.token;
    const { token, expiresInSeconds } = await this.fetchToken();
    this.cached = { token, expiresAt: Date.now() + expiresInSeconds * 1000 };
    return token;
  }

  private async fetchToken(): Promise<{ token: string; expiresInSeconds: number }> {
    const e = this.env;
    const authority = (e.AZURE_AUTHORITY_HOST ?? 'https://login.microsoftonline.com').replace(/\/+$/, '');
    if (e.AZURE_TENANT_ID && e.AZURE_CLIENT_ID && (e.AZURE_FEDERATED_TOKEN_FILE || e.AZURE_CLIENT_SECRET)) {
      const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: e.AZURE_CLIENT_ID, scope: `${this.resource}/.default` });
      if (e.AZURE_FEDERATED_TOKEN_FILE) {
        form.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
        form.set('client_assertion', readFileSync(e.AZURE_FEDERATED_TOKEN_FILE, 'utf8').trim());
      } else {
        form.set('client_secret', e.AZURE_CLIENT_SECRET as string);
      }
      const body = await this.call(`${authority}/${encodeURIComponent(e.AZURE_TENANT_ID)}/oauth2/v2.0/token`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString(),
      });
      return { token: body.access_token, expiresInSeconds: Number(body.expires_in) || 300 };
    }
    // Managed identity.
    const q = new URLSearchParams({ resource: this.resource });
    if (e.AZURE_CLIENT_ID) q.set('client_id', e.AZURE_CLIENT_ID);
    let body: any;
    if (e.IDENTITY_ENDPOINT && e.IDENTITY_HEADER) {
      q.set('api-version', '2019-08-01');
      body = await this.call(`${e.IDENTITY_ENDPOINT}?${q}`, { headers: { 'X-IDENTITY-HEADER': e.IDENTITY_HEADER } });
    } else {
      q.set('api-version', '2018-02-01');
      body = await this.call(`http://169.254.169.254/metadata/identity/oauth2/token?${q}`, { headers: { Metadata: 'true' } });
    }
    const expiresOn = Number(body.expires_on);
    return { token: body.access_token, expiresInSeconds: expiresOn ? Math.max(60, expiresOn - Date.now() / 1000) : 300 };
  }

  private async call(url: string, init: any): Promise<any> {
    const res = await this.fetchImpl(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!res.ok) throw new KeyVaultError(`Entra ID token request failed (${res.status})`, res.status);
    const body = await res.json();
    if (typeof body?.access_token !== 'string' || !body.access_token) throw new KeyVaultError('Entra ID returned no access token', 502);
    return body;
  }
}

// ── Key Vault REST client ─────────────────────────────────────────────────────

export interface KeyVaultKey {
  /** Full key id including version: https://<vault>/keys/<name>/<version>. */
  kid: string;
  kty: string;
  crv?: string;
  x?: Buffer;
  y?: Buffer;
  /** key_ops as Key Vault reports them (absent = not reported). */
  keyOps?: string[];
  enabled: boolean;
}

export class KeyVaultClient {
  readonly vaultUrl: string;
  private readonly credential: AccessTokenSource;
  private readonly fetchImpl: FetchFn;

  constructor(opts: { vaultUrl: string; credential: AccessTokenSource; fetch?: FetchFn }) {
    const url = (opts.vaultUrl ?? '').replace(/\/+$/, '');
    if (!/^https:\/\/[A-Za-z0-9.-]+$/.test(url)) {
      throw new Error('AGENT_AZURE_KEYVAULT_URL must be https://<vault host> with no path');
    }
    this.vaultUrl = url;
    this.credential = opts.credential;
    this.fetchImpl = opts.fetch ?? (globalThis.fetch as unknown as FetchFn);
  }

  async getKey(name: string, version = ''): Promise<KeyVaultKey> {
    if (!NAME_RE.test(name) || (version && !/^[0-9A-Za-z]{1,64}$/.test(version))) throw new Error('invalid key name or version');
    return this.keyBundle(name, await this.request('GET', `${this.vaultUrl}/keys/${name}${version ? `/${version}` : ''}`));
  }

  /**
   * Create a key (or, for an existing name, a new version of it):
   * `POST /keys/{name}/create`. Used by command-key rotation (SR-22), which
   * always creates a NEW name, so nothing that reads the latest version of
   * an existing key changes. Needs the `keys/create` permission.
   */
  async createKey(name: string, spec: { kty: 'EC-HSM' | 'EC'; crv: 'P-256'; keyOps: string[]; tags?: Record<string, string> }): Promise<KeyVaultKey> {
    if (!NAME_RE.test(name)) throw new Error('invalid key name');
    return this.keyBundle(name, await this.request('POST', `${this.vaultUrl}/keys/${name}/create`, {
      kty: spec.kty, crv: spec.crv, key_ops: spec.keyOps, attributes: { enabled: true, exportable: false },
      ...(spec.tags ? { tags: spec.tags } : {}),
    }));
  }

  private keyBundle(name: string, body: any): KeyVaultKey {
    const k = body?.key ?? {};
    if (typeof k.kid !== 'string') throw new KeyVaultError(`key ${name} has no kid`, 502);
    this.checkKid(k.kid);
    return {
      kid: k.kid, kty: String(k.kty ?? ''), crv: k.crv,
      x: k.x ? fromB64url(k.x) : undefined, y: k.y ? fromB64url(k.y) : undefined,
      keyOps: Array.isArray(k.key_ops) ? k.key_ops.map(String) : undefined,
      enabled: body?.attributes?.enabled !== false,
    };
  }

  /** ES256 etc.: `digest` is the hash the algorithm names; returns the JOSE signature (r || s). */
  async sign(kid: string, alg: string, digest: Buffer): Promise<Buffer> {
    this.checkKid(kid);
    const body = await this.request('POST', `${kid}/sign`, { alg, value: b64url(digest) });
    return fromB64url(body?.value);
  }

  async wrapKey(kid: string, alg: string, plaintext: Buffer): Promise<Buffer> {
    this.checkKid(kid);
    return fromB64url((await this.request('POST', `${kid}/wrapkey`, { alg, value: b64url(plaintext) }))?.value);
  }

  async unwrapKey(kid: string, alg: string, wrapped: Buffer): Promise<Buffer> {
    this.checkKid(kid);
    return fromB64url((await this.request('POST', `${kid}/unwrapkey`, { alg, value: b64url(wrapped) }))?.value);
  }

  async getSecret(name: string): Promise<string> {
    if (!NAME_RE.test(name)) throw new Error('invalid secret name');
    const body = await this.request('GET', `${this.vaultUrl}/secrets/${name}`);
    if (typeof body?.value !== 'string') throw new KeyVaultError(`secret ${name} has no value`, 502);
    return body.value;
  }

  /**
   * Store a secret (operator tooling only: tools/make-device-ca.ts). The API
   * itself never writes secrets and needs no secrets/set permission.
   */
  async setSecret(name: string, value: string, contentType = 'application/x-pem-file'): Promise<void> {
    if (!NAME_RE.test(name)) throw new Error('invalid secret name');
    await this.request('PUT', `${this.vaultUrl}/secrets/${name}`, { value, contentType });
  }

  /** A kid must point into THIS vault: a blob or response naming another vault is refused. */
  checkKid(kid: string): void {
    if (typeof kid !== 'string' || !kid.startsWith(`${this.vaultUrl}/keys/`)
      || !/^\/keys\/[0-9A-Za-z-]{1,127}\/[0-9A-Za-z]{1,64}$/.test(kid.slice(this.vaultUrl.length))) {
      throw new KeyVaultError('key id does not belong to the configured vault', 400);
    }
  }

  private async request(method: string, url: string, json?: unknown): Promise<any> {
    const token = await this.credential.getToken();
    const res = await this.fetchImpl(`${url}?api-version=${KEY_VAULT_API_VERSION}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: json !== undefined ? JSON.stringify(json) : undefined,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) {
      let code = '';
      try { code = String((await res.json())?.error?.code ?? ''); } catch { /* body is not JSON */ }
      throw new KeyVaultError(`Key Vault ${method} ${url.slice(this.vaultUrl.length) || url} failed (${res.status}${code ? ` ${code}` : ''})`, res.status);
    }
    return res.json();
  }
}

// ── Device CA: EC-HSM P-256 key, ES256 ───────────────────────────────────────

/**
 * Per-tenant device CA whose private key is a non-exportable P-256 key in Key
 * Vault. The CA certificate PEM is a Key Vault secret (public data, kept next
 * to its key). Every issued certificate is verified against the CA
 * certificate before it is returned (issueClientCertificateWith).
 */
export class KeyVaultDeviceCaProvider implements DeviceCaProvider {
  readonly name = 'azure-keyvault';
  private readonly client: KeyVaultClient;
  /** Where the CA certificate secret lives: the key's vault, or a separate vault next to a Managed HSM (which has no secrets). */
  private readonly secretClient: KeyVaultClient;
  private readonly keyTemplate: string;
  private readonly certTemplate: string;
  private readonly lifetimeSeconds: number;
  private readonly cacheMs: number;
  private readonly requireHsm: boolean;
  private readonly cache = new Map<string, { ca: ParsedCaCert; kid: string; until: number }>();

  constructor(opts: {
    client: KeyVaultClient; keyTemplate: string; certSecretTemplate: string;
    lifetimeSeconds: number; cacheSeconds: number; requireHsm: boolean; secretClient?: KeyVaultClient;
  }) {
    this.client = opts.client;
    this.secretClient = opts.secretClient ?? opts.client;
    this.keyTemplate = opts.keyTemplate;
    this.certTemplate = opts.certSecretTemplate;
    this.lifetimeSeconds = opts.lifetimeSeconds;
    this.cacheMs = opts.cacheSeconds * 1000;
    this.requireHsm = opts.requireHsm;
  }

  async caFor(tenantId: string): Promise<DeviceCa | null> {
    let entry = this.cache.get(tenantId);
    if (!entry || Date.now() >= entry.until) {
      try {
        const ca = parseCaCertificate(Buffer.from(await this.secretClient.getSecret(keyVaultName(this.certTemplate, tenantId)), 'utf8'));
        if (ca.keyAlgorithm !== 'ecdsa-p256') throw new Error('the Key Vault device CA certificate must carry a P-256 key');
        const key = await this.client.getKey(keyVaultName(this.keyTemplate, tenantId));
        if (!key.enabled) throw new Error('the CA key is disabled');
        if (key.kty !== 'EC-HSM' && (this.requireHsm || key.kty !== 'EC')) {
          throw new Error(`the CA key must be EC-HSM (got ${key.kty || 'unknown'})`);
        }
        if (key.crv !== 'P-256' || !key.x || !key.y) throw new Error('the CA key must be P-256');
        const point = Buffer.concat([Buffer.from([4]), key.x, key.y]);
        if (!point.equals(ca.publicKey)) throw new Error('the CA key does not match the CA certificate');
        entry = { ca, kid: key.kid, until: Date.now() + this.cacheMs };
        this.cache.set(tenantId, entry);
      } catch (err) {
        throw new DeviceCaUnavailableError(`Key Vault device CA for tenant ${tenantId}: ${(err as Error).message}`);
      }
    }
    const kid = entry.kid;
    const client = this.client;
    const signer: CaSigner = {
      algorithm: 'ecdsa-p256-sha256',
      sign: async (tbs) => ecdsaRawToDer(await client.sign(kid, 'ES256', createHash('sha256').update(tbs).digest())),
    };
    return deviceCaFrom(entry.ca, signer, this.lifetimeSeconds);
  }
}

// ── Command key: EC-HSM P-256, ES256 (decision 8) ────────────────────────────

/**
 * Per-tenant command key that is a non-exportable P-256 key in Key Vault /
 * Managed HSM. The key version is pinned the first time a tenant's key is
 * read: agents pin the public key at enrolment, so a new key version
 * appearing in the vault must not silently change what signs. Rotation
 * (SR-22) is explicit: createRotationKey makes a NEW key name, and the
 * rotation record says which exact key id (signerForRef) signs for which
 * device; see AgentKeyRotationService.
 *
 * Every signature is checked against the pinned public key before it is
 * returned, so a Key Vault answer from the wrong key, or a truncated one, is
 * an error rather than a command the agent will reject.
 */
export class KeyVaultCommandKeyProvider implements RotatableCommandKeyProvider {
  readonly name = 'azure-keyvault';
  private readonly client: KeyVaultClient;
  private readonly keyTemplate: string;
  private readonly requireHsm: boolean;
  private readonly pinned = new Map<string, { kid: string; spki: Buffer }>();
  /** Keys loaded by exact versioned id (rotation refs), keyed by `tenant|kid`. */
  private readonly byRef = new Map<string, { kid: string; spki: Buffer }>();

  constructor(opts: { client: KeyVaultClient; keyTemplate: string; requireHsm: boolean }) {
    this.client = opts.client;
    this.keyTemplate = opts.keyTemplate;
    this.requireHsm = opts.requireHsm;
  }

  async signerFor(tenantId: string): Promise<CommandSigner> {
    let entry = this.pinned.get(tenantId);
    if (!entry) {
      try {
        entry = await this.load(tenantId);
      } catch (err) {
        throw new CommandKeyUnavailableError(`Key Vault command key for tenant ${tenantId}: ${(err as Error).message}`);
      }
      this.pinned.set(tenantId, entry);
    }
    return this.signer(tenantId, entry.kid, entry.spki);
  }

  /** SR-22: the versioned id of the key signerFor pins (the first rotation's old key). */
  async currentKeyRef(tenantId: string): Promise<string> {
    await this.signerFor(tenantId);
    return this.pinned.get(tenantId)!.kid;
  }

  /**
   * SR-22: a NEW non-exportable EC-HSM P-256 key named
   * `<tenant key name>-r<time><random>`. A new name rather than a new
   * version of the tenant key, so no replica that reads "the latest version"
   * of the tenant key can start signing with it before not_before. Returns
   * its versioned id, which the rotation stores.
   */
  async createRotationKey(tenantId: string): Promise<string> {
    try {
      const base = this.baseName(tenantId);
      const name = `${base}-r${Date.now().toString(36)}${randomBytes(3).toString('hex')}`;
      if (!NAME_RE.test(name)) throw new Error(`rotated key name '${name}' is not a valid Key Vault object name`);
      const key = await this.client.createKey(name, {
        kty: 'EC-HSM', crv: 'P-256', keyOps: ['sign', 'verify'], tags: { 'securityiq-tenant': tenantId, 'securityiq-use': 'agent-command-key' },
      });
      const entry = this.check(key);
      this.byRef.set(`${tenantId}|${entry.kid}`, entry);
      return entry.kid;
    } catch (err) {
      throw new CommandKeyUnavailableError(`Key Vault: cannot create a rotated command key for tenant ${tenantId}: ${(err as Error).message}`);
    }
  }

  /** The signer of exactly this versioned key id, which must be the tenant's key or one of its rotated keys. */
  async signerForRef(tenantId: string, ref: string): Promise<CommandSigner> {
    // Cached per (tenant, ref): a ref is only ever resolved for the tenant it was checked against.
    let entry = this.byRef.get(`${tenantId}|${ref}`);
    if (!entry) {
      try {
        this.client.checkKid(ref);
        const [, , name, version] = ref.slice(this.client.vaultUrl.length).split('/');
        const base = this.baseName(tenantId);
        if (name !== base && !(name.startsWith(`${base}-r`) && /^[0-9a-z]{1,24}$/.test(name.slice(base.length + 2)))) {
          throw new Error('the key ref names a key of another tenant');
        }
        entry = this.check(await this.client.getKey(name, version));
        if (entry.kid !== ref) throw new Error('Key Vault returned another key version');
      } catch (err) {
        throw new CommandKeyUnavailableError(`Key Vault command key ${ref} for tenant ${tenantId}: ${(err as Error).message}`);
      }
      this.byRef.set(`${tenantId}|${ref}`, entry);
    }
    return this.signer(tenantId, entry.kid, entry.spki);
  }

  /** Drop pinned keys (after an operator rotates a tenant's key). */
  forget(tenantId?: string): void {
    if (tenantId) this.pinned.delete(tenantId);
    else this.pinned.clear();
  }

  private signer(tenantId: string, kid: string, spki: Buffer): CommandSigner {
    const client = this.client;
    const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    return {
      algorithm: 'ES256',
      publicKeyBytes: () => Buffer.from(spki),
      sign: async (data: Buffer) => {
        let sig: Buffer;
        try {
          sig = await client.sign(kid, 'ES256', createHash('sha256').update(data).digest());
        } catch (err) {
          throw new CommandKeyUnavailableError(`Key Vault ES256 sign failed for tenant ${tenantId}: ${(err as Error).message}`);
        }
        if (sig.length !== 64 || !nodeVerify('sha256', data, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig)) {
          throw new CommandKeyUnavailableError(`Key Vault returned a signature that does not verify with the command key of tenant ${tenantId}`);
        }
        return sig;
      },
    };
  }

  private baseName(tenantId: string): string {
    if (!this.keyTemplate.includes('{tenant}')) throw new Error('AGENT_AZURE_KV_COMMAND_KEY must contain {tenant}: one key per tenant');
    return keyVaultName(this.keyTemplate, tenantId);
  }

  private async load(tenantId: string): Promise<{ kid: string; spki: Buffer }> {
    return this.check(await this.client.getKey(this.baseName(tenantId)));
  }

  private check(key: KeyVaultKey): { kid: string; spki: Buffer } {
    if (!key.enabled) throw new Error('the command key is disabled');
    if (key.kty !== 'EC-HSM' && (this.requireHsm || key.kty !== 'EC')) {
      throw new Error(`the command key must be EC-HSM (got ${key.kty || 'unknown'})`);
    }
    if (key.crv !== 'P-256' || !key.x || !key.y) throw new Error('the command key must be P-256');
    if (key.keyOps && !key.keyOps.includes('sign')) throw new Error("the command key does not permit 'sign'");
    return { kid: key.kid, spki: p256SpkiFromXY(key.x, key.y) };
  }
}

// ── DEPRECATED command key: Ed25519 seed wrapped by an RSA-HSM key ───────────

export const WRAPPED_KEY_FORMAT = 'securityiq-wrapped-ed25519-v1';

/** The wrapped command key blob. Ciphertext and public data only: safe on disk. */
export interface WrappedCommandKey {
  format: typeof WRAPPED_KEY_FORMAT;
  tenant_id: string;
  /** RSA key (with version) that wrapped the seed. */
  kid: string;
  alg: 'RSA-OAEP-256';
  /** base64url RSA-OAEP-256 ciphertext of the 32-byte Ed25519 seed. */
  wrapped_seed: string;
  /** base64 raw Ed25519 public key, checked after every unwrap. */
  public_key: string;
  created_at: string;
}

/**
 * Generate a tenant's command key and wrap it. The plaintext seed exists only
 * inside this call. Run once per tenant (and on rotation) by an operator with
 * `wrapKey` permission; the API itself needs only `unwrapKey` and `get`.
 */
/** @deprecated Decision 8: provision an EC-HSM P-256 key instead (KeyVaultCommandKeyProvider). */
export async function createWrappedCommandKey(client: KeyVaultClient, wrapKeyName: string, tenantId: string): Promise<WrappedCommandKey> {
  const key = await client.getKey(wrapKeyName);
  if (!key.kty.startsWith('RSA')) throw new Error('the wrapping key must be RSA');
  const { privateKey } = generateKeyPairSync('ed25519');
  const der = privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
  const seed = Buffer.from(der.subarray(PKCS8_ED25519_PREFIX.length));
  try {
    const wrapped = await client.wrapKey(key.kid, 'RSA-OAEP-256', seed);
    return {
      format: WRAPPED_KEY_FORMAT, tenant_id: tenantId, kid: key.kid, alg: 'RSA-OAEP-256',
      wrapped_seed: b64url(wrapped), public_key: rawPublicKey(privateKey).toString('base64'),
      created_at: new Date().toISOString(),
    };
  } finally {
    seed.fill(0);
    der.fill(0);
  }
}

/**
 * @deprecated Decision 8. MIGRATION PATH ONLY: keeps tenants whose agents
 * pinned an Ed25519 command key working until they are re-enrolled under the
 * HSM key. The Ed25519 key is unwrapped into API memory, which is weaker than
 * KeyVaultCommandKeyProvider, where the key never leaves the HSM.
 */
export class KeyVaultWrappedCommandKeyProvider implements CommandKeyProvider {
  readonly name = 'azure-keyvault-wrapped';
  private readonly client: KeyVaultClient;
  private readonly unwrapKeyName: string;
  private readonly blobTemplate: string;
  private readonly cacheMs: number;
  private readonly requireHsm: boolean;
  private readonly readBlob: (path: string) => string;
  private readonly cache = new Map<string, { key: KeyObject; pub: Buffer; until: number }>();
  private readonly checkedKids = new Set<string>();

  constructor(opts: {
    client: KeyVaultClient; unwrapKeyName: string; blobTemplate: string; cacheSeconds: number; requireHsm: boolean;
    readBlob?: (path: string) => string;
  }) {
    this.client = opts.client;
    this.unwrapKeyName = opts.unwrapKeyName;
    this.blobTemplate = opts.blobTemplate;
    this.cacheMs = opts.cacheSeconds * 1000;
    this.requireHsm = opts.requireHsm;
    this.readBlob = opts.readBlob ?? ((p) => readFileSync(p, 'utf8'));
  }

  async signerFor(tenantId: string): Promise<CommandSigner> {
    let entry = this.cache.get(tenantId);
    if (!entry || Date.now() >= entry.until) {
      try {
        entry = await this.unwrap(tenantId);
      } catch (err) {
        throw new CommandKeyUnavailableError(`Key Vault command key for tenant ${tenantId}: ${(err as Error).message}`);
      }
      if (this.cacheMs > 0) this.cache.set(tenantId, entry);
    }
    const { key, pub } = entry;
    return { algorithm: 'Ed25519', publicKeyBytes: () => Buffer.from(pub), sign: async (data: Buffer) => signEd25519(key, data) };
  }

  /** Drop every unwrapped key (rotation, or Key Vault access revoked). */
  forget(): void {
    this.cache.clear();
  }

  private async unwrap(tenantId: string): Promise<{ key: KeyObject; pub: Buffer; until: number }> {
    if (!this.unwrapKeyName || !this.blobTemplate) throw new Error('AGENT_AZURE_KV_COMMAND_UNWRAP_KEY and AGENT_AZURE_KV_COMMAND_KEY_BLOB are required');
    if (!/\{tenant\}/.test(this.blobTemplate)) throw new Error('AGENT_AZURE_KV_COMMAND_KEY_BLOB must contain {tenant}: one key per tenant');
    const blob = JSON.parse(this.readBlob(this.blobTemplate.split('{tenant}').join(tenantId))) as WrappedCommandKey;
    if (blob?.format !== WRAPPED_KEY_FORMAT || blob.alg !== 'RSA-OAEP-256') throw new Error('unknown wrapped key format');
    if (blob.tenant_id !== tenantId) throw new Error('wrapped key belongs to another tenant');
    this.client.checkKid(blob.kid);
    const kidName = blob.kid.slice(this.client.vaultUrl.length).split('/')[2];
    if (kidName !== this.unwrapKeyName) throw new Error(`wrapped key names '${kidName}', not the configured unwrap key`);
    if (!this.checkedKids.has(blob.kid)) {
      const meta = await this.client.getKey(kidName, blob.kid.split('/').pop());
      if (!meta.enabled) throw new Error('the unwrap key is disabled');
      if (meta.kty !== 'RSA-HSM' && (this.requireHsm || meta.kty !== 'RSA')) throw new Error(`the unwrap key must be RSA-HSM (got ${meta.kty || 'unknown'})`);
      this.checkedKids.add(blob.kid);
    }
    const expectedPub = Buffer.from(blob.public_key ?? '', 'base64');
    const seed = await this.client.unwrapKey(blob.kid, 'RSA-OAEP-256', fromB64url(blob.wrapped_seed));
    try {
      if (seed.length !== 32) throw new Error('unwrapped seed is not 32 bytes');
      const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
      const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
      der.fill(0);
      const pub = rawPublicKey(createPublicKey(key));
      if (expectedPub.length !== 32 || !pub.equals(expectedPub)) throw new Error('unwrapped key does not match the recorded public key');
      return { key, pub, until: Date.now() + this.cacheMs };
    } finally {
      seed.fill(0);
    }
  }
}
