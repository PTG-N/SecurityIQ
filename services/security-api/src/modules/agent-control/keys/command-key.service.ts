import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import { AzureCredential, KeyVaultClient, KeyVaultWrappedCommandKeyProvider } from './azure-key-vault';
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
 * - `file` (development/test): one Ed25519 PEM shared by every tenant.
 *   REFUSED when NODE_ENV=production.
 * - `azure-keyvault` (alias `kms`): per-tenant Ed25519 seed wrapped by an
 *   RSA-HSM key in Azure Key Vault (keys/azure-key-vault.ts). Key Vault cannot
 *   hold Ed25519 itself; see docs/agent/proposals/control-plane-kms.md.
 * - `none`: every call fails closed.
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

  async signerFor(tenantId: string): Promise<CommandSigner> {
    if (!this.provider) throw new CommandKeyUnavailableError(this.unavailable);
    return this.provider.signerFor(tenantId);
  }

  private fromConfig(): CommandKeyProvider | null {
    const c = this.config;
    switch (c.commandKey.provider) {
      case 'file':
        return new FileCommandKeyProvider({ file: c.commandKey.file, production: c.production, warn: (m) => this.logger.warn(m) });
      case 'azure-keyvault': {
        const kv = c.azureKeyVault;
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
