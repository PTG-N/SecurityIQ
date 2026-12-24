import { registerAs } from '@nestjs/config';

/**
 * Development defaults that MUST NOT survive into production.
 *
 * These values are committed to source control, so they are public. A
 * production deployment that forgets an environment variable would otherwise
 * fall back to a credential anyone can read — silently, and with no error.
 * `requireInProduction` turns that silent fallback into a startup failure.
 */
const DEV_DEFAULTS = {
  NEO4J_PASSWORD: 'securityiq123',
  JWT_DEV_SECRET: 'dev-only-not-for-any-shared-environment',
  AGENT_ENROLMENT_SECRET: 'dev-enrolment-secret',
  DATABASE_URL: 'postgres://securityiq_app:securityiq_app@localhost:5442/securityiq',
} as const;

function requireInProduction(key: keyof typeof DEV_DEFAULTS): string {
  const value = process.env[key];
  const isProduction = process.env.NODE_ENV === 'production';

  if (isProduction) {
    if (!value) {
      throw new Error(
        `${key} is not set. It has a development default which is committed to source control and therefore public. Refusing to start in production.`,
      );
    }
    if (value === DEV_DEFAULTS[key]) {
      throw new Error(
        `${key} is still set to its development default, which is public. Refusing to start in production.`,
      );
    }
  }
  return value ?? DEV_DEFAULTS[key];
}

/**
 * Lane idp (docs/agent/IDENTITY.md 2): AUTH_MODE=dev only when set
 * explicitly, and never in production. Unset means oidc.
 */
function authMode(): 'dev' | 'oidc' {
  const mode = (process.env.AUTH_MODE ?? '').trim().toLowerCase() === 'dev' ? 'dev' : 'oidc';
  if (mode === 'dev' && process.env.NODE_ENV === 'production') {
    throw new Error('AUTH_MODE=dev (development sign-in) is refused when NODE_ENV=production. Use AUTH_MODE=oidc.');
  }
  return mode;
}

export default registerAs('app', () => ({
  env: process.env.NODE_ENV ?? 'development',
  port: parseInt(process.env.PORT ?? '8000', 10),
  databaseUrl: requireInProduction('DATABASE_URL'),
  neo4j: {
    uri: process.env.NEO4J_URI ?? 'bolt://localhost:7687',
    user: process.env.NEO4J_USER ?? 'neo4j',
    password: requireInProduction('NEO4J_PASSWORD'),
    enabled: (process.env.GRAPH_PROJECTION_ENABLED ?? 'true') === 'true',
  },
  auth: {
    mode: authMode(),
    devSecret: requireInProduction('JWT_DEV_SECRET'),
  },
  agent: {
    enrolmentSecret: requireInProduction('AGENT_ENROLMENT_SECRET'),
    /** A device that has not reported within this window is flagged silent —
     *  the strongest tamper signal available without OS-enforced anti-tamper. */
    heartbeatTimeoutMinutes: parseInt(process.env.AGENT_HEARTBEAT_TIMEOUT_MIN ?? '180', 10),
  },
  ai: {
    serviceUrl: process.env.AI_SERVICE_URL ?? 'http://localhost:8100',
    mode: process.env.AI_MODE ?? 'rules',
  },
  velociraptor: {
    apiUrl: process.env.VELOCIRAPTOR_API_URL ?? '',
    apiKey: process.env.VELOCIRAPTOR_API_KEY ?? '',
    apiConfig: process.env.VELOCIRAPTOR_API_CONFIG ?? '',
    caCert: process.env.VELOCIRAPTOR_CA_CERT ?? '',
    clientCert: process.env.VELOCIRAPTOR_CLIENT_CERT ?? '',
    clientKey: process.env.VELOCIRAPTOR_CLIENT_KEY ?? '',
    region: process.env.VELOCIRAPTOR_REGION ?? 'on-premise',
  },
}));
