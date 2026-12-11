import { loadAgentControlConfig } from '../agent-control.config';
import { configProblems } from './readiness';
import { devAssumedIdentityLabel, withAssumedIdentity } from './dev-identity';
import { deriveIdentityConfidenceInput } from '../../identity/confidence-inputs';
import { scoreIdentityConfidence } from '../../scoring/identity-confidence';

const observed = { hostname: 'vm1', platform: 'linux', osVersion: '24.04', serial: null, managementSystem: null,
  mdmEnrolled: false, primaryOwner: null, businessUnit: null, networkZone: null };

describe('AGENT_DEV_ASSUMED_IDENTITY (local pilot only)', () => {
  it('is off unless set, and never on in production', () => {
    expect(devAssumedIdentityLabel({ NODE_ENV: 'development' })).toBeNull();
    expect(devAssumedIdentityLabel({ NODE_ENV: 'development', AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' })).toBe('local pilot');
    expect(devAssumedIdentityLabel({ NODE_ENV: 'production', AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' })).toBeNull();
    const r = withAssumedIdentity(observed, { NODE_ENV: 'production', AGENT_DEV_ASSUMED_IDENTITY: 'x' });
    expect(r.assumed).toEqual([]);
    expect(r.attributes).toBe(observed);
  });

  it('the API refuses to start with it in production, and readiness reports it as an error', () => {
    expect(() => loadAgentControlConfig({ NODE_ENV: 'production', AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' })).toThrow(/refused/);
    const env = { NODE_ENV: 'development', AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' };
    expect(configProblems(loadAgentControlConfig(env), env)
      .some((p) => p.check === 'dev_flags' && p.severity === 'error' && /AGENT_DEV_ASSUMED_IDENTITY/.test(p.detail))).toBe(true);
  });

  it('fills only the three attributes the agent cannot observe, only where empty, labelled as assumed', () => {
    const env = { NODE_ENV: 'development', AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' };
    const r = withAssumedIdentity({ ...observed, businessUnit: 'Finance' }, env);
    expect(r.assumed).toEqual(['primaryOwner', 'networkZone']);
    expect(r.attributes.primaryOwner).toBe('local pilot (assumed)');
    expect(r.attributes.businessUnit).toBe('Finance');
    expect(r.attributes.serial).toBeNull();
    expect(r.attributes.hostname).toBe('vm1');
  });

  it('lifts a test VM without MDM or serial over the identity gate threshold (75)', () => {
    const score = (attributes: Record<string, unknown>) => scoreIdentityConfidence(deriveIdentityConfidenceInput({
      attributes, keyBackend: 'software', mdmEnrolled: false, signedDeviceCertificate: true,
      sources: [{ system: 'securityiq-agent', authority: 'authoritative', observedAt: new Date(), claims: { hostname: 'vm1' } }],
    })).score;
    expect(score(observed)).toBeLessThan(75);
    expect(score(withAssumedIdentity(observed, { AGENT_DEV_ASSUMED_IDENTITY: 'local pilot' }).attributes)).toBeGreaterThanOrEqual(75);
  });
});
