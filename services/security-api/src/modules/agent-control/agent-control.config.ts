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

export interface AgentControlConfig {
  production: boolean;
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
   * Largest bundle accepted, default 200 MiB. A server-wide value: there is
   * no tenant-settings mechanism yet, so a tenant cannot lower it on its own.
   */
  artefactUploadMaxBytes: number;
  /** Stored bundles are deleted this many days after upload (default 30). */
  artefactRetentionDays: number;
  rate: {
    session: { ratePerSecond: number; burst: number };
    events: { ratePerSecond: number; burst: number };
    enrol: { ratePerSecond: number; burst: number };
    other: { ratePerSecond: number; burst: number };
    artefact: { ratePerSecond: number; burst: number };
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
  return {
    production,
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
    },
  };
}

/** Injection token for the loaded config. */
export const AGENT_CONTROL_CONFIG = 'AGENT_CONTROL_CONFIG';
