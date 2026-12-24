import { AzureCredential, KeyVaultClient } from '../keys/azure-key-vault';
import { EscrowKeyProvider, EscrowKeysUnavailableError, KeyVaultEscrowKeyProvider, LocalEscrowKeyProvider } from './escrow-crypto';

/**
 * The escrow key provider from configuration (BITLOCKER-RANSOMWARE.md 2.4):
 *   SIQ_BITLOCKER_KEYS=local     SIQ_BITLOCKER_KEY_DIR=<folder>   (pilot; refused in production)
 *   SIQ_BITLOCKER_KEYS=keyvault  SIQ_BITLOCKER_KEY_VAULT_URL=https://<vault host>
 * Unset: no provider; escrow and key retrieval are refused (fail closed).
 */
export function escrowKeyProviderFromEnv(env: Record<string, string | undefined> = process.env): EscrowKeyProvider | { error: string } {
  try {
    switch (env.SIQ_BITLOCKER_KEYS ?? '') {
      case 'local':
        return new LocalEscrowKeyProvider(env.SIQ_BITLOCKER_KEY_DIR ?? '', env.NODE_ENV ?? '');
      case 'keyvault': {
        const client = new KeyVaultClient({ vaultUrl: env.SIQ_BITLOCKER_KEY_VAULT_URL ?? '', credential: new AzureCredential({ env }) });
        return new KeyVaultEscrowKeyProvider(() => client);
      }
      case '':
        return { error: 'BitLocker escrow keys are not configured (SIQ_BITLOCKER_KEYS=local|keyvault)' };
      default:
        return { error: `unknown SIQ_BITLOCKER_KEYS ${env.SIQ_BITLOCKER_KEYS}` };
    }
  } catch (err) {
    return { error: err instanceof EscrowKeysUnavailableError || err instanceof Error ? err.message : String(err) };
  }
}
