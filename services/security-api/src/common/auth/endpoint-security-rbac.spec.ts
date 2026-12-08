import { ROLE_CAPABILITIES, allCapabilities, can, capabilitiesFor } from './capabilities';
import { APPROVED_QUERIES } from '../../modules/endpoint-security/approved-queries';

/**
 * Guards the endpoint-security RBAC additions.
 *
 * The risk with adding capabilities to a live catalogue is not that the new
 * ones are wrong — it is that an existing role quietly gains something it did
 * not have. These tests pin both directions.
 */
describe('the endpoint-security capabilities exist and are granted deliberately', () => {
  it('registers all three new capabilities', () => {
    const all = allCapabilities();
    expect(all).toContain('endpoint:live_query');
    expect(all).toContain('endpoint:forensics');
    expect(all).toContain('malware:scan');
  });

  it('grants live query only to roles that investigate', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('endpoint:live_query'))
      .map(([role]) => role)
      .sort();
    expect(granted).toEqual(['DETECTION_ENGINEER', 'ENDPOINT_SECURITY', 'SOC_ANALYST']);
  });

  it('restricts forensic acquisition to the incident-response function alone', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('endpoint:forensics'))
      .map(([role]) => role);
    expect(granted).toEqual(['ENDPOINT_SECURITY']);
  });

  it('does not give an analyst forensic acquisition alongside live query', () => {
    const analyst = capabilitiesFor(['SOC_ANALYST']);
    expect(can(analyst, 'endpoint:live_query')).toBe(true);
    expect(can(analyst, 'endpoint:forensics')).toBe(false);
  });

  it('gives the auditor read access without any endpoint query power', () => {
    const auditor = capabilitiesFor(['COMPLIANCE_AUDIT']);
    expect(can(auditor, 'endpoint:read')).toBe(true);
    expect(can(auditor, 'endpoint:live_query')).toBe(false);
    expect(can(auditor, 'endpoint:forensics')).toBe(false);
  });

  it('leaves the device agent service principal with exactly one capability', () => {
    // The agent must never gain a query or response capability by accident.
    expect(ROLE_CAPABILITIES.DEVICE_AGENT).toEqual(['agent_ingest:write']);
  });
});

describe('existing grants are unchanged', () => {
  it('does not give any new role response:execute', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('response:execute'))
      .map(([role]) => role)
      .sort();
    expect(granted).toEqual(['ENDPOINT_SECURITY', 'IT_OPERATIONS']);
  });

  it('keeps approval separated from execution', () => {
    for (const [, caps] of Object.entries(ROLE_CAPABILITIES)) {
      // No role may both approve and execute — the separation the response
      // module enforces at runtime is also a property of the catalogue.
      expect(caps.includes('response:approve') && caps.includes('response:execute')).toBe(false);
    }
  });

  it('grants no role the wildcard', () => {
    for (const caps of Object.values(ROLE_CAPABILITIES)) {
      expect(caps as string[]).not.toContain('*');
    }
  });
});

describe('every approved query is reachable by some role', () => {
  it('maps each query capability onto at least one granted role', () => {
    for (const q of APPROVED_QUERIES) {
      const holders = Object.values(ROLE_CAPABILITIES)
        .filter((caps) => (caps as string[]).includes(q.capability));
      expect(holders.length).toBeGreaterThan(0);
    }
  });

  it('uses only capabilities that exist in the catalogue', () => {
    const all = allCapabilities() as string[];
    for (const q of APPROVED_QUERIES) {
      expect(all).toContain(q.capability);
    }
  });
});
