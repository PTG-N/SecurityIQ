/**
 * Pluggable signing backends for the control plane's two keys
 * (docs/agent/WIRE.md "Keys", docs/agent/proposals/control-plane-kms.md):
 *
 * - the COMMAND key (Ed25519, per tenant) signs commands, policy and
 *   artefacts — `CommandKeyProvider`;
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
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { loadPrivateKeyPem, rawPublicKey, signEd25519 } from '../wire/ed25519';
import {
  issueClientCertificateWith, localCaSigner, parseCaCertificate,
} from '../wire/x509';
import type { CaSigner, IssuedCertificate, ParsedCaCert } from '../wire/x509';

/** The tenant's command key: signs commands, policy and artefacts. */
export interface CommandSigner {
  /** Raw 32-byte Ed25519 public key, returned to agents at enrolment. */
  publicKeyRaw(): Buffer;
  sign(data: Buffer): Promise<Buffer>;
}

/** Thrown whenever no command key can be used. Callers refuse; they never fall back. */
export class CommandKeyUnavailableError extends Error {}

export interface CommandKeyProvider {
  readonly name: string;
  signerFor(tenantId: string): Promise<CommandSigner>;
}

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

/**
 * One Ed25519 PKCS#8 PEM command key from AGENT_COMMAND_KEY_FILE, shared by
 * every tenant. REFUSED when NODE_ENV=production: a key file on disk is
 * exactly what the KMS exists to avoid.
 */
export class FileCommandKeyProvider implements CommandKeyProvider {
  readonly name = 'file';
  private readonly file: string;
  private readonly production: boolean;
  private key: KeyObject | null = null;
  private readonly onFirstUse: (msg: string) => void;

  constructor(opts: { file: string; production: boolean; warn?: (msg: string) => void }) {
    this.file = opts.file;
    this.production = opts.production;
    this.onFirstUse = opts.warn ?? (() => undefined);
  }

  async signerFor(_tenantId: string): Promise<CommandSigner> {
    if (isProduction(this.production)) {
      throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_FILE is refused when NODE_ENV=production; use the azure-keyvault provider.');
    }
    if (!this.key) {
      if (!this.file) throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_FILE is not set; refusing to sign.');
      try {
        this.key = loadPrivateKeyPem(readFileSync(this.file));
      } catch (err) {
        throw new CommandKeyUnavailableError(`cannot load AGENT_COMMAND_KEY_FILE: ${(err as Error).message}`);
      }
      this.onFirstUse('Using the DEVELOPMENT command key file. Never use this outside development.');
    }
    const key = this.key;
    const pub = rawPublicKey(key);
    return { publicKeyRaw: () => Buffer.from(pub), sign: async (data: Buffer) => signEd25519(key, data) };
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
