import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import type { DataSource, EntityManager } from 'typeorm';
import { withTenant } from '../agent-tenancy';
import { hasSigningDomain } from '../wire/canonical';
import {
  KeyChoice, KeyRotationRow, chooseDeviceKey, commandKeySha256, keyRotationFromRow, tenantKeyChoice,
} from '../wire/key-rotation';
import { DEVICE_KEY_ENROLLED_SQL, DEVICE_KEY_STATE_SQL, KEY_ROTATION_CURRENT_SQL } from '../wire/key-rotation-sql';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import {
  AzureCredential, KeyVaultClient, KeyVaultCommandKeyProvider, KeyVaultWrappedCommandKeyProvider,
} from './azure-key-vault';
import {
  CommandKeyProvider, CommandKeyUnavailableError, CommandSigner, FileCommandKeyProvider, RotatableCommandKeyProvider, isRotatable,
} from './providers';

// Re-exported: callers import these from here since round 1.
export { CommandKeyUnavailableError };
export type { CommandSigner, CommandKeyProvider };

/**
 * SR-22: nothing may be signed for this device (it never reported the
 * rotated key, or it is flagged for re-enrolment). A CommandKeyUnavailableError,
 * so every caller already fails closed on it.
 */
export class DeviceKeyRefusedError extends CommandKeyUnavailableError {}

/** The signer for one device, and until when the agent accepts its signatures (old key only). */
export interface DeviceSigner {
  signer: CommandSigner;
  /** SHA-256 of the signing key (what `command_key_sha256` reports). */
  keySha256: string;
  /** The agent stops accepting this key at this time (the old key during a rotation); NULL = no limit. */
  validUntil: Date | null;
  choice: KeyChoice;
  rotation: KeyRotationRow | null;
}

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
    @Optional() @InjectDataSource() private readonly dataSource?: DataSource,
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

  // ── SR-22: rotation-aware key choice ────────────────────────────────────
  //
  // EVERY signature for an agent (commands, policy, artefacts, manifests,
  // key_rotation notices) goes through signerForDevice or tenantSigner, never
  // signerFor directly: the tenant's latest rotation (agent_command_key_rotation)
  // decides which key signs, per device (wire/key-rotation.ts chooseDeviceKey).

  /** The provider, when it can rotate keys; NULL otherwise. */
  rotatable(): RotatableCommandKeyProvider | null {
    return isRotatable(this.provider) ? this.provider : null;
  }

  providerName(): string {
    return this.provider?.name ?? 'none';
  }

  /** The tenant's active rotation, else its latest completed one; NULL if it never rotated. */
  async rotationFor(manager: EntityManager, tenantId: string): Promise<KeyRotationRow | null> {
    const rows = await manager.query(KEY_ROTATION_CURRENT_SQL, [tenantId]);
    return keyRotationFromRow(Array.isArray(rows) ? rows[0] : null);
  }

  /**
   * The signer of one rotation key, checked against the SHA-256 recorded
   * with the rotation: a provider answering with any other key is refused.
   */
  async signerForRotationKey(tenantId: string, rotation: KeyRotationRow, which: 'old' | 'new'): Promise<CommandSigner> {
    const p = this.rotatable();
    if (!p) throw new CommandKeyUnavailableError(`The tenant's command key was rotated, but provider '${this.providerName()}' cannot load rotated keys; refusing to sign.`);
    const ref = which === 'old' ? rotation.oldKeyRef : rotation.newKeyRef;
    const expected = which === 'old' ? rotation.oldKeySha256 : rotation.newKeySha256;
    const signer = domainSeparated(await p.signerForRef(tenantId, ref));
    if (commandKeySha256(signer.publicKeyBytes()) !== expected) {
      throw new CommandKeyUnavailableError(`The ${which} command key of rotation ${rotation.id} does not match its recorded SHA-256; refusing to sign.`);
    }
    return signer;
  }

  /**
   * The tenant-wide key: what a new enrolment pins (command_public_key) and
   * what signs a policy at publish time. Old key before not_before, new from
   * then on; the provider's key when the tenant never rotated.
   */
  async tenantSigner(manager: EntityManager, tenantId: string, now = new Date()): Promise<CommandSigner> {
    const rotation = await this.rotationFor(manager, tenantId);
    const which = tenantKeyChoice(rotation, now);
    return which === 'tenant' ? this.signerFor(tenantId) : this.signerForRotationKey(tenantId, rotation!, which);
  }

  /**
   * An enrolment pinned `commandPublicKey` (from tenantSigner): that is the
   * device's key from now on, and a re-enrolment clears its SR-22 flag.
   */
  async recordEnrolledKey(manager: EntityManager, tenantId: string, deviceId: string, commandPublicKey: Buffer, now = new Date()): Promise<void> {
    await manager.query(DEVICE_KEY_ENROLLED_SQL, [tenantId, deviceId, commandKeySha256(commandPublicKey), now.toISOString()]);
  }

  /** signerForDevice in its own tenant transaction (artefact serving). Fails closed without a database. */
  async signerForDeviceTx(tenantId: string, deviceId: string, now = new Date()): Promise<DeviceSigner> {
    if (!this.dataSource) throw new CommandKeyUnavailableError('No database: the device key cannot be chosen; refusing to sign.');
    return withTenant(this.dataSource, tenantId, (m) => this.signerForDevice(m, tenantId, deviceId, now));
  }

  /**
   * The key that signs everything for ONE device (chooseDeviceKey).
   * Throws DeviceKeyRefusedError when nothing may be signed for it.
   */
  async signerForDevice(manager: EntityManager, tenantId: string, deviceId: string, now = new Date()): Promise<DeviceSigner> {
    const rotation = await this.rotationFor(manager, tenantId);
    const rows = await manager.query(DEVICE_KEY_STATE_SQL, [tenantId, deviceId]);
    const row = Array.isArray(rows) ? rows[0] : null;
    const state = row ? { reportedSha256: row.reported_sha256 ?? null, needsReenrolment: row.needs_reenrolment === true } : null;
    const choice = chooseDeviceKey(rotation, state, now);
    if (choice.key === 'refuse') throw new DeviceKeyRefusedError(`Nothing is signed for device ${deviceId}: ${choice.reason}.`);
    const signer = choice.key === 'tenant' ? await this.signerFor(tenantId) : await this.signerForRotationKey(tenantId, rotation!, choice.key);
    return {
      signer, keySha256: commandKeySha256(signer.publicKeyBytes()),
      validUntil: choice.key === 'tenant' ? null : choice.validUntil, choice, rotation,
    };
  }

  private fromConfig(): CommandKeyProvider | null {
    const c = this.config;
    switch (c.commandKey.provider) {
      case 'file':
        return new FileCommandKeyProvider({
          file: c.commandKey.file, rotationDir: c.commandKey.rotationDir, production: c.production, warn: (m) => this.logger.warn(m),
        });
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
