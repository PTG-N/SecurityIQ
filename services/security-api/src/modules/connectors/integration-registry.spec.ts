import { isMockEndpoint } from './integration-registry.service';

/**
 * The mock check is the mechanism that keeps §40 honest — "do not present demo
 * data as production/live data". If it ever stops recognising the contract
 * mocks, the integrations page starts reporting FUNCTIONAL against :8011 and
 * every downstream claim inherits that lie. Hence the coverage.
 */
describe('mock endpoint detection (§40)', () => {
  it('recognises the contract mock ports', () => {
    expect(isMockEndpoint('http://localhost:8010')).toBe(true);
    expect(isMockEndpoint('http://localhost:8011/reports')).toBe(true);
    expect(isMockEndpoint('http://127.0.0.1:8012/api/v2')).toBe(true);
  });

  it('recognises loopback without a port', () => {
    expect(isMockEndpoint('http://localhost')).toBe(true);
    expect(isMockEndpoint('http://127.0.0.1/')).toBe(true);
  });

  it('does not flag a real remote endpoint', () => {
    expect(isMockEndpoint('https://wazuh.corp.internal:55000')).toBe(false);
    expect(isMockEndpoint('https://gvm.ptg.example.com')).toBe(false);
    expect(isMockEndpoint('https://awx.corp.internal/api/v2')).toBe(false);
  });

  it('does not flag a host that merely contains "localhost"', () => {
    expect(isMockEndpoint('https://localhost.attacker.example.com')).toBe(false);
    expect(isMockEndpoint('https://not-localhost.internal')).toBe(false);
  });

  it('treats absent configuration as not-a-mock', () => {
    expect(isMockEndpoint(null)).toBe(false);
    expect(isMockEndpoint(undefined)).toBe(false);
    expect(isMockEndpoint('')).toBe(false);
  });
});
