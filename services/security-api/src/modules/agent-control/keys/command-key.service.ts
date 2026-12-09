import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { hasSigningDomain } from '../wire/canonical';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import {
  AzureCredential, KeyVaultClient, KeyVaultCommandKeyProvider, KeyVaultWrappedCommandKeyProvider,
} from './azure-key-vault';
import {
  CommandKeyProvider, CommandKeyUnavailableError, CommandSigner, FileCommandKeyProvider,
} from './providers';

// Re-exported: callers import these from here since round 1.
export { CommandKeyUnavailableError };
export type { CommandSigner, CommandKeyProvider };

/** Optional injection token: a CommandKeyProvider that overrides configuration (tests, HSM plug-ins). */
export const COMMAND_KEY_PROVIDER = 'AGENT_COMMAND_KEY_PROVIDER';

/** Key Vault resource for Entra ID tokens: Managed HSM has its own audience. */
export function keyVaultResource(vaultUrl: string): string {
  return /^https:\/\/[A-Za-z0-9.-]+\.managedhsm\.azure\.net$/i.test(vaultUrl) ? 'https://managedhsm.azure.net' : 'https://vault.azure.net';
}

/**
 * Resolves the command key for a tenant through a CommandKeyProvider
 * (keys/providers.ts) chosen by AGENT_COMMAND_KEY_PROVIDER:
 *
 * - `file` (development/test): one Ed25519 or P-256 PEM shared by every
 *   tenant. REFUSED when NODE_ENV=production.
 * - `azure-keyvault` (alias `kms`): per-tenant non-exportable EC-HSM P-256
 *   key, ES256 signatures made inside Key Vault / Managed HSM (decision 8).
 * - `azure-keyvault-wrapped`: DEPRECATED migration path — per-tenant Ed25519
 *   seed wrapped by an RSA-HSM key, for tenants whose agents pinned an
 *   Ed25519 key before decision 8.
 * - `none`: every call fails closed.
 *
 * Switching a tenant from an Ed25519 key to the HSM key changes the key its
 * agents pinned at enrolment: they reject everything signed afterwards until
 * they re-enrol. So `azure-keyvault` with a wrapped-key blob still configured
 * is refused as ambiguous rather than silently re-keying the fleet.
 */
@Injectable()
export class CommandKeyService {
  private readonly logger = new Logger('agent-command-key');
  private readonly provider: CommandKeyProvider | null;
  private unavailable: string;

  constructor(
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() @Inject(COMMAND_KEY_PROVIDER) provider?: CommandKeyProvider,
  ) {
    this.unavailable = 'No command key is configured (AGENT_COMMAND_KEY_PROVIDER); refusing to sign.';
    this.provider = provider ?? this.fromConfig();
  }

  /**
   * The tenant's signer, restricted to the signing encodings (SR-07): bytes
   * that do not start with a known length-prefixed domain are refused, so no
   * code path can turn the command key into a raw signing oracle.
   */
  async signerFor(tenantId: string): Promise<CommandSigner> {
    if (!this.provider) throw new CommandKeyUnavailableError(this.unavailable);
    return domainSeparated(await this.provider.signerFor(tenantId));
  }

  private fromConfig(): CommandKeyProvider | null {
    const c = this.config;
    switch (c.commandKey.provider) {
      case 'file':
        return new FileCommandKeyProvider({ file: c.commandKey.file, production: c.production, warn: (m) => this.logger.warn(m) });
      case 'azure-keyvault': {
        const kv = c.azureKeyVault;
        if (kv.commandKeyBlob) {
          this.unavailable = 'AGENT_COMMAND_KEY_PROVIDER=azure-keyvault (HSM ES256 key) but AGENT_AZURE_KV_COMMAND_KEY_BLOB '
            + '(deprecated wrapped Ed25519 key) is also set. Agents enrolled under the wrapped key would reject every HSM signature: '
            + 'keep AGENT_COMMAND_KEY_PROVIDER=azure-keyvault-wrapped until they are re-enrolled, then remove the blob setting.';
          this.logger.error(this.unavailable);
          return null;
        }
        try {
          const client = new KeyVaultClient({ vaultUrl: kv.url, credential: new AzureCredential({ resource: keyVaultResource(kv.url) }) });
          return new KeyVaultCommandKeyProvider({ client, keyTemplate: kv.commandKey, requireHsm: kv.requireHsm });
        } catch (err) {
          this.unavailable = `Key Vault command key is misconfigured: ${(err as Error).message}`;
          this.logger.error(this.unavailable);
          return null;
        }
      }
      case 'azure-keyvault-wrapped': {
        const kv = c.azureKeyVault;
        this.logger.warn('AGENT_COMMAND_KEY_PROVIDER=azure-keyvault-wrapped is DEPRECATED (decision 8): the Ed25519 key is unwrapped into API memory. Migrate to the EC-HSM key.');
        try {
          const client = new KeyVaultClient({ vaultUrl: kv.url, credential: new AzureCredential({ resource: keyVaultResource(kv.url) }) });
          return new KeyVaultWrappedCommandKeyProvider({
            client, unwrapKeyName: kv.commandUnwrapKey, blobTemplate: kv.commandKeyBlob,
            cacheSeconds: kv.cacheSeconds, requireHsm: kv.requireHsm,
          });
        } catch (err) {
          this.unavailable = `Key Vault command key is misconfigured: ${(err as Error).message}`;
          this.logger.error(this.unavailable);
          return null;
        }
      }
      default:
        return null;
    }
  }
}

/** A signer that signs only domain-separated signing bytes (SR-07). */
export function domainSeparated(signer: CommandSigner): CommandSigner {
  return {
    algorithm: signer.algorithm,
    publicKeyBytes: () => signer.publicKeyBytes(),
    sign: async (data: Buffer) => {
      if (!Buffer.isBuffer(data) || !hasSigningDomain(data)) {
        throw new Error('refusing to sign bytes without a securityiq signing domain (commands, policy, artefacts, manifests only)');
      }
      return signer.sign(data);
    },
  };
}
