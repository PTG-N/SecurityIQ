/**
 * agent-control configuration, read from the environment (see .env.example).
 *
 * A pure function of `env` so specs can exercise the production rules without
 * touching process.env. Defaults are chosen to FAIL CLOSED: no key file means
 * no command signing, and production requires client certificates.
 */
import { DEFAULT_ARTEFACT_RETENTION_DAYS, DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES } from './wire/artefact-upload';

export type KeyProviderName = 'file' | 'azure-keyvault' | 'azure-keyvault-wrapped' | 'none';

/**
 * Azure Key Vault (docs/agent/proposals/control-plane-kms.md). `{tenant}` in a
 * template is replaced by the tenant id, so every tenant has its own keys.
 */
export interface AzureKeyVaultConfig {
  /** https://<vault>.vault.azure.net (or a Managed HSM URL). */
  url: string;
  /** EC-HSM P-256 key that signs commands, policy and artefacts (ES256), per tenant. Decision 8. */
  commandKey: string;
  /** DEPRECATED (azure-keyvault-wrapped only): RSA-HSM key that unwraps each tenant's Ed25519 command key. */
  commandUnwrapKey: string;
  /** DEPRECATED (azure-keyvault-wrapped only): path template of the wrapped command key blob. */
  commandKeyBlob: string;
  /** EC-HSM P-256 key that signs device certificates (ES256), per tenant. */
  deviceCaKey: string;
  /** Key Vault secret holding the device CA certificate PEM, per tenant. */
  deviceCaCertSecret: string;
  /** Unwrapped command keys and CA certificates are re-fetched after this. */
  cacheSeconds: number;
  /** Refuse software-protected keys (kty without -HSM). Always true in production. */
  requireHsm: boolean;
}

export type StorageBackendName = 'filesystem' | 'azure-blob';

/**
 * Azure Blob storage for artefact uploads and software packages
 * (AGENT_STORAGE_BACKEND=azure-blob). Two containers, so each can carry its
 * own access, immutability and lifecycle policy: per-tenant uploads under
 * `<prefix>tenants/<tenant>/`, release artefacts under `<prefix>artifacts/`.
 */
export interface AzureBlobStorageConfig {
  accountUrl: string;
  uploadContainer: string;
  artifactContainer: string;
  prefix: string;
  /** managed-identity (default; Entra ID token) or shared-key (never in production). */
  auth: 'managed-identity' | 'shared-key';
  /** User-assigned managed identity client id; empty for system-assigned. */
  clientId: string;
  accountName: string;
  accountKey: string;
}

export interface AgentControlConfig {
  production: boolean;
  /** Where artefact uploads and release artefacts are stored (default: local disk). */
  storageBackend: StorageBackendName;
  azureBlob: AzureBlobStorageConfig;
  commandKey: { provider: KeyProviderName; file: string };
  deviceCa: { provider: KeyProviderName; keyFile: string; certFile: string };
  azureKeyVault: AzureKeyVaultConfig;
  certificateLifetimeSeconds: number;
  /** A certificate superseded by renewal stays valid this long, then is revoked. */
  certificateSupersedeGraceSeconds: number;
  trustedProxies: string[];
  requireClientCert: boolean;
  sessionHoldSeconds: number;
  sessionPollIntervalMs: number;
  commandLifetimeSeconds: number;
  respondHeartbeatMaxAgeSeconds: number;
  enrolmentTokenMaxTtlHours: number;
  /**
   * SR-02: a decision-gate approval authorises a command only if it passed
   * within this many minutes (default 60), once, for exactly the approved
   * parameters.
   */
  approvalMaxAgeMinutes: number;
  artifactDir: string;
  /**
   * Software package cap (WIRE.md "Software packages"): served packages and
   * uploads larger than this are refused. Default 2 GB, the agent's default
   * `max_software_package_bytes`; a higher value also needs agents configured
   * with a higher cap, or they refuse the manifest.
   */
  softwarePackageMaxBytes: number;
  /**
   * Tenants whose operators may upload software packages. The artefact store
   * is shared by every tenant, so uploads are refused unless the uploader's
   * tenant is listed here (empty: uploads disabled; fail closed).
   */
  softwarePublishTenants: string[];
  /**
   * Artefact uploads (WIRE.md "Artefact upload"): bundles are stored under
   * this directory, per tenant. Empty: uploads are refused (503).
   */
  artefactUploadDir: string;
  /**
   * Largest bundle accepted, default 200 MiB. Server-wide cap; a tenant may
   * lower it for itself (agent_tenant_settings), never raise it.
   */
  artefactUploadMaxBytes: number;
  /** Stored bundles are deleted this many days after upload (default 30); a tenant may shorten it. */
  artefactRetentionDays: number;
  rate: {
    session: { ratePerSecond: number; burst: number };
    events: { ratePerSecond: number; burst: number };
    enrol: { ratePerSecond: number; burst: number };
    other: { ratePerSecond: number; burst: number };
    artefact: { ratePerSecond: number; burst: number };
    /**
     * Before authentication, per client address, for requests without a
     * verified client certificate (development, or a proxy that does not
     * forward one): bounds the database work unauthenticated callers cause.
     */
    preauth: { ratePerSecond: number; burst: number };
  };
}

function num(env: Record<string, string | undefined>, key: string, fallback: number, min: number, max: number): number {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`${key}=${raw} is out of range [${min}, ${max}]`);
  }
  return n;
}

function provider(raw: string | undefined, hasFile: boolean, allowWrapped = false): KeyProviderName {
  const v = (raw ?? '').trim().toLowerCase();
  // 'kms' was the round-1 placeholder name; Quest Global's KMS is Azure Key Vault.
  if (v === 'kms' || v === 'azure-keyvault' || v === 'azure-key-vault' || v === 'keyvault') return 'azure-keyvault';
  if (v === 'azure-keyvault-wrapped' && allowWrapped) return 'azure-keyvault-wrapped';
  if (v === 'file') return 'file';
  if (v === '' || v === 'auto') return hasFile ? 'file' : 'none';
  throw new Error(`unknown key provider '${raw}'`);
}

function storageBackend(raw: string | undefined): StorageBackendName {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === '' || v === 'filesystem' || v === 'fs' || v === 'local') return 'filesystem';
  if (v === 'azure-blob' || v === 'azureblob' || v === 'blob') return 'azure-blob';
  throw new Error(`unknown AGENT_STORAGE_BACKEND '${raw}' (filesystem | azure-blob)`);
}

function azureBlobConfig(env: Record<string, string | undefined>, backend: StorageBackendName, production: boolean): AzureBlobStorageConfig {
  const authRaw = (env.AGENT_AZURE_BLOB_AUTH ?? '').trim().toLowerCase();
  const auth = authRaw === '' || authRaw === 'managed-identity' || authRaw === 'msi' ? 'managed-identity'
    : authRaw === 'shared-key' ? 'shared-key' : null;
  if (!auth) throw new Error(`unknown AGENT_AZURE_BLOB_AUTH '${env.AGENT_AZURE_BLOB_AUTH}' (managed-identity | shared-key)`);
  const cfg: AzureBlobStorageConfig = {
    accountUrl: (env.AGENT_AZURE_BLOB_ACCOUNT_URL ?? '').trim().replace(/\/+$/, ''),
    uploadContainer: (env.AGENT_AZURE_BLOB_UPLOAD_CONTAINER ?? 'agent-artefact-uploads').trim(),
    artifactContainer: (env.AGENT_AZURE_BLOB_ARTIFACT_CONTAINER ?? 'agent-artifacts').trim(),
    prefix: (env.AGENT_AZURE_BLOB_PREFIX ?? '').trim(),
    auth,
    clientId: (env.AGENT_AZURE_BLOB_CLIENT_ID ?? '').trim(),
    accountName: (env.AGENT_AZURE_BLOB_ACCOUNT_NAME ?? '').trim(),
    accountKey: (env.AGENT_AZURE_BLOB_ACCOUNT_KEY ?? '').trim(),
  };
  if (production && (auth === 'shared-key' || cfg.accountKey)) {
    // A storage account key is a standing credential to the whole account.
    throw new Error('AGENT_AZURE_BLOB_AUTH=shared-key / AGENT_AZURE_BLOB_ACCOUNT_KEY are refused when NODE_ENV=production; use managed identity');
  }
  if (backend === 'azure-blob') {
    if (!cfg.accountUrl) throw new Error('AGENT_STORAGE_BACKEND=azure-blob needs AGENT_AZURE_BLOB_ACCOUNT_URL');
    if (production && !cfg.accountUrl.startsWith('https://')) throw new Error('AGENT_AZURE_BLOB_ACCOUNT_URL must be https:// in production');
  }
  return cfg;
}

export function loadAgentControlConfig(env: Record<string, string | undefined> = process.env): AgentControlConfig {
  const production = env.NODE_ENV === 'production';
  const commandKeyFile = env.AGENT_COMMAND_KEY_FILE ?? '';
  const caKeyFile = env.AGENT_DEVICE_CA_KEY_FILE ?? '';
  const caCertFile = env.AGENT_DEVICE_CA_CERT_FILE ?? '';
  const requireRaw = (env.AGENT_REQUIRE_CLIENT_CERT ?? '').trim().toLowerCase();
  if (production && requireRaw === 'false') {
    // A production control plane that accepts requests without a client
    // certificate has quietly dropped half of its authentication.
    throw new Error('AGENT_REQUIRE_CLIENT_CERT=false is refused when NODE_ENV=production');
  }
  const backend = storageBackend(env.AGENT_STORAGE_BACKEND);
  return {
    production,
    storageBackend: backend,
    azureBlob: azureBlobConfig(env, backend, production),
    commandKey: { provider: provider(env.AGENT_COMMAND_KEY_PROVIDER, !!commandKeyFile, true), file: commandKeyFile },
    deviceCa: {
      provider: provider(env.AGENT_DEVICE_CA_PROVIDER, !!(caKeyFile && caCertFile)),
      keyFile: caKeyFile,
      certFile: caCertFile,
    },
    azureKeyVault: {
      url: (env.AGENT_AZURE_KEYVAULT_URL ?? '').trim().replace(/\/+$/, ''),
      commandKey: (env.AGENT_AZURE_KV_COMMAND_KEY ?? 'siq-command-key-{tenant}').trim(),
      commandUnwrapKey: (env.AGENT_AZURE_KV_COMMAND_UNWRAP_KEY ?? '').trim(),
      commandKeyBlob: (env.AGENT_AZURE_KV_COMMAND_KEY_BLOB ?? '').trim(),
      deviceCaKey: (env.AGENT_AZURE_KV_DEVICE_CA_KEY ?? 'siq-device-ca-{tenant}').trim(),
      deviceCaCertSecret: (env.AGENT_AZURE_KV_DEVICE_CA_CERT_SECRET ?? 'siq-device-ca-cert-{tenant}').trim(),
      cacheSeconds: num(env, 'AGENT_AZURE_KV_CACHE_SECONDS', 3600, 0, 86400),
      requireHsm: production || (env.AGENT_AZURE_KV_REQUIRE_HSM ?? 'true').trim().toLowerCase() !== 'false',
    },
    certificateLifetimeSeconds: num(env, 'AGENT_CERT_LIFETIME_DAYS', 30, 1, 397) * 86400,
    certificateSupersedeGraceSeconds: num(env, 'AGENT_CERT_SUPERSEDE_GRACE_HOURS', 24, 0, 24 * 30) * 3600,
    trustedProxies: (env.AGENT_TRUSTED_PROXY_ADDRESSES ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    requireClientCert: requireRaw === 'true' || (requireRaw === '' && production),
    sessionHoldSeconds: num(env, 'AGENT_SESSION_HOLD_SECONDS', 25, 0, 25),
    sessionPollIntervalMs: num(env, 'AGENT_SESSION_POLL_INTERVAL_MS', 2000, 100, 25_000),
    commandLifetimeSeconds: num(env, 'AGENT_COMMAND_LIFETIME_SECONDS', 300, 30, 900),
    respondHeartbeatMaxAgeSeconds: num(env, 'AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS', 300, 30, 86400),
    // Decision 9: enrolment tokens expire within 90 days; this may lower that, never raise it.
    enrolmentTokenMaxTtlHours: num(env, 'AGENT_ENROLMENT_TOKEN_MAX_TTL_HOURS', 2160, 1, 2160),
    approvalMaxAgeMinutes: num(env, 'AGENT_APPROVAL_MAX_AGE_MINUTES', 60, 1, 1440),
    artifactDir: env.AGENT_ARTIFACT_DIR ?? '',
    softwarePackageMaxBytes: num(env, 'AGENT_SOFTWARE_PACKAGE_MAX_BYTES', 2 * 1024 ** 3, 1024 * 1024, 16 * 1024 ** 3),
    softwarePublishTenants: (env.AGENT_SOFTWARE_PUBLISH_TENANTS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    artefactUploadDir: (env.AGENT_ARTEFACT_UPLOAD_DIR ?? '').trim(),
    artefactUploadMaxBytes: num(env, 'AGENT_ARTEFACT_UPLOAD_MAX_BYTES', DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES, 1, 2 * 1024 ** 3),
    artefactRetentionDays: num(env, 'AGENT_ARTEFACT_RETENTION_DAYS', DEFAULT_ARTEFACT_RETENTION_DAYS, 1, 3650),
    rate: {
      session: { ratePerSecond: num(env, 'AGENT_RATE_SESSION_PER_SEC', 2, 0.01, 1000), burst: num(env, 'AGENT_RATE_SESSION_BURST', 20, 1, 10000) },
      events: { ratePerSecond: num(env, 'AGENT_RATE_EVENTS_PER_SEC', 2, 0.01, 1000), burst: num(env, 'AGENT_RATE_EVENTS_BURST', 30, 1, 10000) },
      enrol: { ratePerSecond: num(env, 'AGENT_RATE_ENROL_PER_SEC', 0.2, 0.001, 1000), burst: num(env, 'AGENT_RATE_ENROL_BURST', 10, 1, 10000) },
      other: { ratePerSecond: num(env, 'AGENT_RATE_OTHER_PER_SEC', 0.5, 0.001, 1000), burst: num(env, 'AGENT_RATE_OTHER_BURST', 10, 1, 10000) },
      // Chunk, status and complete calls: a 200 MiB bundle is 50 chunks.
      artefact: { ratePerSecond: num(env, 'AGENT_RATE_ARTEFACT_PER_SEC', 2, 0.01, 1000), burst: num(env, 'AGENT_RATE_ARTEFACT_BURST', 60, 1, 10000) },
      preauth: { ratePerSecond: num(env, 'AGENT_RATE_PREAUTH_PER_SEC', 20, 0.01, 100000), burst: num(env, 'AGENT_RATE_PREAUTH_BURST', 200, 1, 1000000) },
    },
  };
}

/** Injection token for the loaded config. */
export const AGENT_CONTROL_CONFIG = 'AGENT_CONTROL_CONFIG';
