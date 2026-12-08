/**
 * agent-control configuration, read from the environment (see .env.example).
 *
 * A pure function of `env` so specs can exercise the production rules without
 * touching process.env. Defaults are chosen to FAIL CLOSED: no key file means
 * no command signing, and production requires client certificates.
 */
export interface AgentControlConfig {
  production: boolean;
  commandKey: { provider: 'file' | 'kms' | 'none'; file: string };
  deviceCa: { provider: 'file' | 'kms' | 'none'; keyFile: string; certFile: string };
  certificateLifetimeSeconds: number;
  trustedProxies: string[];
  requireClientCert: boolean;
  sessionHoldSeconds: number;
  sessionPollIntervalMs: number;
  commandLifetimeSeconds: number;
  respondHeartbeatMaxAgeSeconds: number;
  enrolmentTokenMaxTtlHours: number;
  artifactDir: string;
  rate: {
    session: { ratePerSecond: number; burst: number };
    events: { ratePerSecond: number; burst: number };
    enrol: { ratePerSecond: number; burst: number };
    other: { ratePerSecond: number; burst: number };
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

function provider(raw: string | undefined, hasFile: boolean): 'file' | 'kms' | 'none' {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === 'kms') return 'kms';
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
    commandKey: { provider: provider(env.AGENT_COMMAND_KEY_PROVIDER, !!commandKeyFile), file: commandKeyFile },
    deviceCa: {
      provider: provider(env.AGENT_DEVICE_CA_PROVIDER, !!(caKeyFile && caCertFile)),
      keyFile: caKeyFile,
      certFile: caCertFile,
    },
    certificateLifetimeSeconds: num(env, 'AGENT_CERT_LIFETIME_DAYS', 30, 1, 397) * 86400,
    trustedProxies: (env.AGENT_TRUSTED_PROXY_ADDRESSES ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    requireClientCert: requireRaw === 'true' || (requireRaw === '' && production),
    sessionHoldSeconds: num(env, 'AGENT_SESSION_HOLD_SECONDS', 25, 0, 25),
    sessionPollIntervalMs: num(env, 'AGENT_SESSION_POLL_INTERVAL_MS', 2000, 100, 25_000),
    commandLifetimeSeconds: num(env, 'AGENT_COMMAND_LIFETIME_SECONDS', 300, 30, 900),
    respondHeartbeatMaxAgeSeconds: num(env, 'AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS', 300, 30, 86400),
    enrolmentTokenMaxTtlHours: num(env, 'AGENT_ENROLMENT_TOKEN_MAX_TTL_HOURS', 168, 1, 720),
    artifactDir: env.AGENT_ARTIFACT_DIR ?? '',
    rate: {
      session: { ratePerSecond: num(env, 'AGENT_RATE_SESSION_PER_SEC', 2, 0.01, 1000), burst: num(env, 'AGENT_RATE_SESSION_BURST', 20, 1, 10000) },
      events: { ratePerSecond: num(env, 'AGENT_RATE_EVENTS_PER_SEC', 2, 0.01, 1000), burst: num(env, 'AGENT_RATE_EVENTS_BURST', 30, 1, 10000) },
      enrol: { ratePerSecond: num(env, 'AGENT_RATE_ENROL_PER_SEC', 0.2, 0.001, 1000), burst: num(env, 'AGENT_RATE_ENROL_BURST', 10, 1, 10000) },
      other: { ratePerSecond: num(env, 'AGENT_RATE_OTHER_PER_SEC', 0.5, 0.001, 1000), burst: num(env, 'AGENT_RATE_OTHER_BURST', 10, 1, 10000) },
    },
  };
}

/** Injection token for the loaded config. */
export const AGENT_CONTROL_CONFIG = 'AGENT_CONTROL_CONFIG';
