import { Inject, Injectable, Logger } from '@nestjs/common';
import { KeyObject } from 'crypto';
import { readFileSync } from 'fs';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import { loadPrivateKeyPem, rawPublicKey, signEd25519 } from '../wire/ed25519';

/** The tenant's command key: signs commands, policy and artefacts. */
export interface CommandSigner {
  /** Raw 32-byte Ed25519 public key, returned to agents at enrolment. */
  publicKeyRaw(): Buffer;
  sign(data: Buffer): Promise<Buffer>;
}

/** Thrown whenever no key can be used. Callers refuse; they never fall back. */
export class CommandKeyUnavailableError extends Error {}

/**
 * Resolves the command key for a tenant.
 *
 * - `file` (development): one Ed25519 PKCS#8 PEM key from
 *   AGENT_COMMAND_KEY_FILE, shared by every tenant. REFUSED when
 *   NODE_ENV=production — a key file on disk is exactly what the KMS exists
 *   to avoid.
 * - `kms`: per-tenant key held in a KMS/HSM, which never releases it.
 *   TODO(control-plane): implement against the chosen KMS (AWS KMS and Azure
 *   Key Vault both support Ed25519 signing via `Sign` with no key export).
 *   Until then every call fails closed.
 * - `none`: nothing configured; every call fails closed.
 */
@Injectable()
export class CommandKeyService {
  private readonly logger = new Logger('agent-command-key');
  private fileKey: KeyObject | null = null;

  constructor(@Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig) {}

  async signerFor(tenantId: string): Promise<CommandSigner> {
    switch (this.config.commandKey.provider) {
      case 'file':
        return this.fileSigner();
      case 'kms':
        // TODO(control-plane): KmsCommandSigner(tenantId) — keyed by tenant.
        throw new CommandKeyUnavailableError(
          `KMS command signing is not implemented yet (tenant ${tenantId}); refusing to sign.`,
        );
      default:
        throw new CommandKeyUnavailableError('No command key is configured (AGENT_COMMAND_KEY_FILE / KMS); refusing to sign.');
    }
  }

  private fileSigner(): CommandSigner {
    if (this.config.production) {
      throw new CommandKeyUnavailableError('AGENT_COMMAND_KEY_FILE is refused when NODE_ENV=production; use the KMS provider.');
    }
    if (!this.fileKey) {
      try {
        this.fileKey = loadPrivateKeyPem(readFileSync(this.config.commandKey.file));
      } catch (err) {
        throw new CommandKeyUnavailableError(`cannot load AGENT_COMMAND_KEY_FILE: ${(err as Error).message}`);
      }
      this.logger.warn('Using the DEVELOPMENT command key file. Never use this outside development.');
    }
    const key = this.fileKey;
    return {
      publicKeyRaw: () => rawPublicKey(key),
      sign: async (data: Buffer) => signEd25519(key, data),
    };
  }
}
