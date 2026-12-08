import { OpenzitiConnector } from './openziti.connector';

const BASE = {
  OPENZITI_API_URL: 'https://ziti.corp.internal',
  OPENZITI_USERNAME: 'ro',
  OPENZITI_PASSWORD: 'pw',
};

/** The policy the constructor applies to its HTTP agent. */
const rejectsUnauthorized = (config: Record<string, any>): boolean =>
  OpenzitiConnector.resolveTlsPolicy(config).rejectUnauthorized;

/**
 * TLS verification must be ON by default.
 *
 * This connector sends an admin username and password to the OpenZiti Edge
 * Management API. The original expression treated an UNSET
 * OPENZITI_ALLOW_INSECURE_TLS as permission to disable verification, so it
 * shipped insecure — in production too — and read as a double negative: you set
 * "allow insecure = false" to become secure.
 */
describe('OpenZiti TLS verification is secure by default', () => {
  it('verifies certificates when nothing is configured', () => {
    expect(rejectsUnauthorized(BASE)).toBe(true);
  });

  it('verifies certificates in production', () => {
    expect(rejectsUnauthorized({ ...BASE, NODE_ENV: 'production' })).toBe(true);
  });

  it('does NOT weaken verification just because the deployment is self-hosted', () => {
    // The previous logic treated 'self-hosted' as a reason to skip verification.
    // A private CA is the answer to that, not an unverified connection.
    expect(rejectsUnauthorized({ ...BASE, OPENZITI_REGION: 'self-hosted' })).toBe(true);
  });

  it('does NOT weaken verification just because NODE_ENV is development', () => {
    expect(rejectsUnauthorized({ ...BASE, NODE_ENV: 'development' })).toBe(true);
  });

  it('treats any value other than the exact string "true" as secure', () => {
    for (const v of ['false', 'FALSE', 'no', '0', '', 'yes', 'TRUE', undefined]) {
      expect(rejectsUnauthorized({ ...BASE, OPENZITI_ALLOW_INSECURE_TLS: v })).toBe(true);
    }
  });

  it('allows an explicit opt-out outside production', () => {
    expect(rejectsUnauthorized({
      ...BASE, OPENZITI_ALLOW_INSECURE_TLS: 'true', NODE_ENV: 'development',
    })).toBe(false);
  });

  it('REFUSES to construct when the opt-out is used in production', () => {
    expect(() => OpenzitiConnector.resolveTlsPolicy({
      ...BASE, OPENZITI_ALLOW_INSECURE_TLS: 'true', NODE_ENV: 'production',
    })).toThrow(/refused when NODE_ENV=production/);
    // …and the constructor must surface that too, not swallow it.
    expect(() => new OpenzitiConnector({
      ...BASE, OPENZITI_ALLOW_INSECURE_TLS: 'true', NODE_ENV: 'production',
    })).toThrow(/refused when NODE_ENV=production/);
  });

  it('carries a private CA through instead of disabling verification', () => {
    const policy = OpenzitiConnector.resolveTlsPolicy({ ...BASE, OPENZITI_CA_CERT: '---CA---' });
    expect(policy.rejectUnauthorized).toBe(true);
    expect(policy.ca).toBe('---CA---');
  });
});