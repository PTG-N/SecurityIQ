import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import { AzureCredential, KeyVaultClient, KeyVaultDeviceCaProvider } from './azure-key-vault';
import { keyVaultResource } from './command-key.service';
import { DeviceCa, DeviceCaProvider, FileDeviceCaProvider } from './providers';

export type { DeviceCa, DeviceCaProvider };

/** Optional injection token: a DeviceCaProvider that overrides configuration. */
export const DEVICE_CA_PROVIDER = 'AGENT_DEVICE_CA_PROVIDER';

/**
 * The tenant's device CA, which issues mTLS client certificates, through a
 * DeviceCaProvider (keys/providers.ts) chosen by AGENT_DEVICE_CA_PROVIDER:
 *
 * - `file` (development/test): Ed25519 or P-256 key + certificate files,
 *   shared by every tenant. Refused when NODE_ENV=production.
 * - `azure-keyvault` (alias `kms`): per-tenant non-exportable EC-HSM P-256 key
 *   signing with ES256, CA certificate PEM in a Key Vault secret.
 *
 * Returns NULL when no CA can be used. Enrolment then still binds the device
 * key and keeps the CSR `pending`, and renewal refuses — it never invents a
 * certificate. The reason goes to the log.
 */
@Injectable()
export class DeviceCaService {
  private readonly logger = new Logger('agent-device-ca');
  private readonly provider: DeviceCaProvider | null;

  constructor(
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() @Inject(DEVICE_CA_PROVIDER) provider?: DeviceCaProvider,
  ) {
    this.provider = provider ?? this.fromConfig();
  }

  async caFor(tenantId: string): Promise<DeviceCa | null> {
    if (!this.provider) return null;
    try {
      return await this.provider.caFor(tenantId);
    } catch (err) {
      this.logger.error(`device CA (${this.provider.name}) unavailable for tenant ${tenantId}: ${(err as Error).message}`);
      return null;
    }
  }

  private fromConfig(): DeviceCaProvider | null {
    const c = this.config;
    const warn = (m: string) => this.logger.warn(m);
    switch (c.deviceCa.provider) {
      case 'file':
        return new FileDeviceCaProvider({
          keyFile: c.deviceCa.keyFile, certFile: c.deviceCa.certFile, production: c.production,
          lifetimeSeconds: c.certificateLifetimeSeconds, warn,
        });
      case 'azure-keyvault': {
        const kv = c.azureKeyVault;
        try {
          const client = new KeyVaultClient({ vaultUrl: kv.url, credential: new AzureCredential({ resource: keyVaultResource(kv.url) }) });
          // A Managed HSM holds keys only: the CA certificate secret may live in another vault.
          const secretClient = kv.secretUrl && kv.secretUrl !== kv.url
            ? new KeyVaultClient({ vaultUrl: kv.secretUrl, credential: new AzureCredential({ resource: keyVaultResource(kv.secretUrl) }) })
            : client;
          return new KeyVaultDeviceCaProvider({
            client, secretClient, keyTemplate: kv.deviceCaKey, certSecretTemplate: kv.deviceCaCertSecret,
            lifetimeSeconds: c.certificateLifetimeSeconds, cacheSeconds: kv.cacheSeconds, requireHsm: kv.requireHsm,
          });
        } catch (err) {
          this.logger.error(`Key Vault device CA is misconfigured: ${(err as Error).message}`);
          return null;
        }
      }
      default:
        return null;
    }
  }
}
