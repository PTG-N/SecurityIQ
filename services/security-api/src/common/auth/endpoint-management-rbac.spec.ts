import { ROLE_CAPABILITIES, allCapabilities, can, capabilitiesFor } from './capabilities';

/**
 * §11 — reuse the existing RBAC.
 *
 * The risk in adding a capability to a live catalogue is not the new capability
 * — it is an existing role quietly gaining something. These pin both directions.
 */
describe('endpoint management reuses existing capabilities', () => {
  it('registers exactly one new capability, not five', () => {
    const all = allCapabilities();
    expect(all).toContain('endpoint:agent_manage');
    // The other four suggested permissions map onto capabilities that exist.
    expect(all).toContain('endpoint:read');
    expect(all).toContain('endpoint:write');
    // No parallel dotted-naming scheme was introduced.
    expect(all.filter((c) => c.includes('endpoint.'))).toEqual([]);
  });

  it('mints no capability for endpoint policy management, which does not exist', () => {
    // Agent policy is published through agent-control's own capabilities (§7).
    // A capability guarding an action that cannot happen is a promise the product does not keep.
    expect(allCapabilities().some((c) => /policy.*manage|manage.*policy/i.test(c))).toBe(false);
  });

  it('grants agent management only to the functions that deploy endpoints', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('endpoint:agent_manage'))
      .map(([role]) => role).sort();
    // Lane idp: the SME administrator issues enrolment tokens and revokes devices.
    expect(granted).toEqual(['ADMINISTRATOR', 'ENDPOINT_SECURITY', 'IT_OPERATIONS', 'PLATFORM_ADMIN']);
  });

  it('lets an analyst read the fleet without being able to deploy to it', () => {
    const analyst = capabilitiesFor(['SOC_ANALYST']);
    expect(can(analyst, 'endpoint:read')).toBe(true);
    expect(can(analyst, 'endpoint:agent_manage')).toBe(false);
    expect(can(analyst, 'endpoint:write')).toBe(false);
  });

  it('lets an auditor read the fleet and its reports, and change nothing', () => {
    const auditor = capabilitiesFor(['COMPLIANCE_AUDIT']);
    expect(can(auditor, 'endpoint:read')).toBe(true);
    expect(can(auditor, 'report:read')).toBe(true);
    expect(can(auditor, 'endpoint:agent_manage')).toBe(false);
    expect(can(auditor, 'endpoint:write')).toBe(false);
  });

  it('leaves the device agent service principal with exactly one capability', () => {
    expect(ROLE_CAPABILITIES.DEVICE_AGENT).toEqual(['agent_ingest:write']);
  });
});

describe('existing grants are unchanged by this work', () => {
  it('does not widen response:execute', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('response:execute'))
      .map(([role]) => role).sort();
    // Lane idp: the SME analyst issues response actions (B.2).
    expect(granted).toEqual(['ANALYST', 'ENDPOINT_SECURITY', 'IT_OPERATIONS']);
  });

  it('does not widen endpoint:write', () => {
    const granted = Object.entries(ROLE_CAPABILITIES)
      .filter(([, caps]) => caps.includes('endpoint:write'))
      .map(([role]) => role).sort();
    expect(granted).toEqual(['ENDPOINT_SECURITY', 'IT_OPERATIONS']);
  });

  it('keeps approval separated from execution', () => {
    for (const caps of Object.values(ROLE_CAPABILITIES)) {
      expect(caps.includes('response:approve') && caps.includes('response:execute')).toBe(false);
    }
  });
});
