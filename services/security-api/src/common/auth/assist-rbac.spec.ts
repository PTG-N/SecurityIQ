import { ROLE_CAPABILITIES, allCapabilities } from './capabilities';

/** Decision 14, batch D2: view-only remote assistance (docs/agent/REMOTE-ASSISTANCE.md). */
describe('assist:request', () => {
  it('exists and is held by the help desk and endpoint security only', () => {
    expect(allCapabilities()).toContain('assist:request');
    const holders = Object.entries(ROLE_CAPABILITIES).filter(([, caps]) => caps.includes('assist:request')).map(([r]) => r).sort();
    expect(holders).toEqual(['ENDPOINT_SECURITY', 'IT_OPERATIONS']);
  });

  it('is never held together with the approval it may need (separation of duties)', () => {
    for (const [role, caps] of Object.entries(ROLE_CAPABILITIES)) {
      if (caps.includes('assist:request')) expect([role, caps.includes('response:approve')]).toEqual([role, false]);
    }
  });

  it('is not given to the device agent service principal', () => {
    expect(ROLE_CAPABILITIES.DEVICE_AGENT).toEqual(['agent_ingest:write']);
  });
});
