/**
 * Pluggable signing backends for the control plane's two keys
 * (docs/agent/WIRE.md "Keys", docs/agent/proposals/control-plane-kms.md):
 *
 * - the COMMAND key (per tenant) signs commands, policy and artefacts —
 *   `CommandKeyProvider`. Ed25519 or ECDSA P-256 / ES256 (decision 8): in
 *   production a non-exportable P-256 key in an Azure Key Vault Managed HSM;
 * - the DEVICE CA (per tenant) issues the agents' mTLS client certificates —
 *   `DeviceCaProvider`.
 *
 * Plain TypeScript (no Nest decorators, no parameter properties) so the
 * self-check and the Go interop check can load it with
 * `node --experimental-strip-types`. The Nest services in this folder only
 * choose a provider from configuration.
 *
 * Every provider FAILS CLOSED: a missing, unreadable, mismatched or
 * production-refused key is an error, never a fallback to another key.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { commandKeyAlgorithm, commandPublicKeyBytes, signWithKey } from '../wire/sigkey';
import type { CommandKeyAlgorithm } from '../wire/sigkey';
import {
  issueClientCertificateWith, localCaSigner, parseCaCertificate,
} from '../wire/x509';
import type { CaSigner, IssuedCertificate, ParsedCaCert } from '../wire/x509';

/**
 * The tenant's command key: signs commands, policy and artefacts. Every
 * signature the control plane makes for an agent goes through one of these.
 */
export interface CommandSigner {
  readonly algorithm: CommandKeyAlgorithm;
  /**
   * EnrolResponse.command_public_key: 32 raw bytes (Ed25519) or DER SPKI
   * (P-256). What the agent pins at enrolment (Go sigkey.Parse).
   */
  publicKeyBytes(): Buffer;
  /** Ed25519 (64 bytes) or ES256 as 64-byte r||s, over `data` itself. */
  sign(data: Buffer): Promise<Buffer>;
}

export type { CommandKeyAlgorithm };

/** Thrown whenever no command key can be used. Callers refuse; they never fall back. */
export class CommandKeyUnavailableError extends Error {}

export interface CommandKeyProvider {
  readonly name: string;
  signerFor(tenantId: string): Promise<CommandSigner>;
}

/**
 * A provider that can rotate a tenant's command key (SR-22). A key REF is an
 * opaque, provider-specific string stored with the rotation (never key
 * material): `file:default` / `file:<tenant>/<uuid>` for the file provider,
 * the full versioned Key Vault key id for Key Vault.
 */
export interface RotatableCommandKeyProvider extends CommandKeyProvider {
  /** The ref of the key `signerFor(tenantId)` signs with today (the first rotation's OLD key). */
  currentKeyRef(tenantId: string): Promise<string>;
  /** Make a NEW key for the tenant and return its ref. Never changes what `signerFor` or any existing ref signs with. */
  createRotationKey(tenantId: string): Promise<string>;
  /** The signer of exactly this ref; fails closed for a ref of another tenant or provider. */
  signerForRef(tenantId: string, ref: string): Promise<CommandSigner>;
}

export function isRotatable(p: CommandKeyProvider | null | undefined): p is RotatableCommandKeyProvider {
  return !!p && typeof (p as any).currentKeyRef === 'function' && typeof (p as any).createRotationKey === 'function'
    && typeof (p as any).signerForRef === 'function';
}

const TENANT_REF_RE = /^[0-9A-Za-z-]{1,64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface DeviceCa {
  /** The issuing CA certificate. */
  readonly ca: ParsedCaCert;
  issue(spki: Buffer, deviceId: string, tenantId: string, now: Date): Promise<IssuedCertificate & { chainPem: string }>;
}

export interface DeviceCaProvider {
  readonly name: string;
  /** The tenant's CA, or NULL when none can be used (the caller keeps the CSR pending). */
  caFor(tenantId: string): Promise<DeviceCa | null>;
}

/** Thrown by a CA provider that is misconfigured; DeviceCaService logs it and returns NULL. */
export class DeviceCaUnavailableError extends Error {}

/**
 * True when either the loaded configuration OR the live process environment
 * says production. Development key files are refused if either does, so a
 * config object built with the wrong env cannot smuggle one into production.
 */
export function isProduction(configProduction: boolean, env: Record<string, string | undefined> = process.env): boolean {
  return configProduction || env.NODE_ENV === 'production';
}

/** Build a DeviceCa from the parsed CA certificate and any CaSigner. */
export function deviceCaFrom(ca: ParsedCaCert, signer: CaSigner, lifetimeSeconds: number): DeviceCa {
  const caPem = ca.x509.toString();
  return {
    ca,
    issue: async (spki, deviceId, tenantId, now) => {
      const cert = await issueClientCertificateWith({ ca, signer, spki, deviceId, tenantId, now, lifetimeSeconds });
      // PEM chain: leaf then issuing CA, so the proxy can build the path.
      return { ...cert, chainPem: cert.pem + (caPem.endsWith('\n') ? caPem : `${caPem}\n`) };
    },
  };
}

// ── File-backed providers: DEVELOPMENT AND TEST ONLY ────────────────────────

/** A CommandSigner over a local private key (file provider, tests). */
export function localCommandSigner(key: KeyObject): CommandSigner {
  const algorithm = commandKeyAlgorithm(key);
  const pub = commandPublicKeyBytes(key);
  return { algorithm, publicKeyBytes: () => Buffer.from(pub), sign: async (data: Buffer) => signWithKey(key, data) };
}

/**
 * Generate a DEVELOPMENT command key as PKCS#8 PEM: Ed25519, or P-256 to
 * exercise the same ES256 path as the Key Vault HSM key. Written with mode
 * 0600 when `file` is given; never use the result in production.
 */
export function generateDevCommandKeyPem(algorithm: CommandKeyAlgorithm, file?: string): string {
  const { privateKey } = algorithm === 'Ed25519'
    ? generateKeyPairSync('ed25519')
    : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
  if (file) writeFileSync(file, pem, { mode: 0o600, flag: 'wx' });
  return pem;
}

/**
 * One command key (Ed25519 or P-256 PKCS#8 PEM) from AGENT_COMMAND_KEY_FILE,
 * shared by every tenant. DEVELOPMENT AND TEST ONLY: REFUSED when
 * NODE_ENV=production — a key file on disk is exactly what the HSM exists to
 * avoid.
 */
export class FileCommandKeyProvider implements RotatableCommandKeyProvider {
  readonly name = 'file';
  private readonly file: string;
  private readonly production: boolean;
  private readonly rotationDir: string;
  private signer: CommandSigner | null = null;
  private readonly rotated = new Map<string, CommandSigner>();
  private readonly onFirstUse: (msg: string) => void;

  constructor(opts: { file: string; production: boolean; rotationDir?: string; warn?: (msg: string) => void }) {
    this.file = opts.file;
    this.production = opts.production;
    this.rotationDir = opts.rotationDir ?? '';
    this.onFirstUse = opts.warn ?? (() => undefined);
  }

  async currentKeyRef(tenantId: string): Promise<string> {
    await this.signerFor(tenantId);
    return 'file:default';
  }

  /**
   * SR-22, DEVELOPMENT AND TEST ONLY: a newly generated key of the same
   * algorithm as AGENT_COMMAND_KEY_FILE, written 0600 (never overwritten)
   * under `<rotationDir>/<tenant>/<uuid>.pem`.
   */
  async createRotationKey(tenantId: string): Promise<string> {
    const current = await this.signerFor(tenantId);
    if (!TENANT_REF_RE.test(tenantId)) throw new CommandKeyUnavailableError('invalid tenant id for a rotated key');
    if (!this.rotationDir) throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_ROTATION_DIR is not set; cannot rotate the file command key.');
    const id = randomUUID();
    try {
      const dir = join(this.rotationDir, tenantId);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      generateDevCommandKeyPem(current.algorithm, join(dir, `${id}.pem`));
    } catch (err) {
      throw new CommandKeyUnavailableError(`cannot write the rotated command key: ${(err as Error).message}`);
    }
    return `file:${tenantId}/${id}`;
  }

  async signerForRef(tenantId: string, ref: string): Promise<CommandSigner> {
    if (ref === 'file:default') return this.signerFor(tenantId);
    if (isProduction(this.production)) {
      throw new CommandKeyUnavailableError('command key files are refused when NODE_ENV=production; use the azure-keyvault provider.');
    }
    const m = /^file:([0-9A-Za-z-]{1,64})\/([0-9a-f-]{36})$/.exec(ref);
    if (!m || m[1] !== tenantId || !UUID_RE.test(m[2])) throw new CommandKeyUnavailableError(`key ref is not a file key of tenant ${tenantId}`);
    let signer = this.rotated.get(ref);
    if (!signer) {
      if (!this.rotationDir) throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_ROTATION_DIR is not set; cannot load a rotated command key.');
      try {
        signer = localCommandSigner(createPrivateKey(readFileSync(join(this.rotationDir, m[1], `${m[2]}.pem`))));
      } catch (err) {
        throw new CommandKeyUnavailableError(`cannot load rotated command key ${ref}: ${(err as Error).message}`);
      }
      this.rotated.set(ref, signer);
    }
    return signer;
  }

  async signerFor(_tenantId: string): Promise<CommandSigner> {
    if (isProduction(this.production)) {
      throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_FILE is refused when NODE_ENV=production; use the azure-keyvault provider.');
    }
    if (!this.signer) {
      if (!this.file) throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_FILE is not set; refusing to sign.');
      try {
        this.signer = localCommandSigner(createPrivateKey(readFileSync(this.file)));
      } catch (err) {
        throw new CommandKeyUnavailableError(`cannot load AGENT_COMMAND_KEY_FILE: ${(err as Error).message}`);
      }
      this.onFirstUse(`Using the DEVELOPMENT ${this.signer.algorithm} command key file. Never use this outside development.`);
    }
    return this.signer;
  }
}

/**
 * Device CA key (Ed25519 or P-256 PKCS#8 PEM) and certificate from
 * AGENT_DEVICE_CA_KEY_FILE / AGENT_DEVICE_CA_CERT_FILE, shared by every
 * tenant. REFUSED when NODE_ENV=production.
 */
export class FileDeviceCaProvider implements DeviceCaProvider {
  readonly name = 'file';
  private readonly keyFile: string;
  private readonly certFile: string;
  private readonly production: boolean;
  private readonly lifetimeSeconds: number;
  private readonly onFirstUse: (msg: string) => void;
  private loaded: { ca: ParsedCaCert; signer: CaSigner } | null = null;

  constructor(opts: { keyFile: string; certFile: string; production: boolean; lifetimeSeconds: number; warn?: (msg: string) => void }) {
    this.keyFile = opts.keyFile;
    this.certFile = opts.certFile;
    this.production = opts.production;
    this.lifetimeSeconds = opts.lifetimeSeconds;
    this.onFirstUse = opts.warn ?? (() => undefined);
  }

  async caFor(_tenantId: string): Promise<DeviceCa | null> {
    if (isProduction(this.production)) {
      throw new DeviceCaUnavailableError('AGENT_DEVICE_CA_KEY_FILE is refused when NODE_ENV=production; use the azure-keyvault provider.');
    }
    if (!this.loaded) {
      try {
        const key = createPrivateKey(readFileSync(this.keyFile));
        const ca = parseCaCertificate(readFileSync(this.certFile));
        const signer = localCaSigner(key);
        const caPub = createPublicKey(key).export({ format: 'der', type: 'spki' }) as Buffer;
        if (!caPub.equals(ca.spki)) throw new Error('CA key does not match CA certificate');
        this.loaded = { ca, signer };
      } catch (err) {
        throw new DeviceCaUnavailableError(`device CA files unusable: ${(err as Error).message}`);
      }
      this.onFirstUse('Using the DEVELOPMENT device CA key file. Never use this outside development.');
    }
    return deviceCaFrom(this.loaded.ca, this.loaded.signer, this.lifetimeSeconds);
  }
}
