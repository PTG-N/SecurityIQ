import { ROLE_CAPABILITIES, allCapabilities } from './capabilities';

/** Decision 17, SME MGT-02.1: BitLocker recovery (docs/agent/BITLOCKER-RANSOMWARE.md 2.5). */
describe('bitlocker:recover', () => {
  it('exists and is held by the help desk and endpoint security only', () => {
    expect(allCapabilities()).toContain('bitlocker:recover');
    const holders = Object.entries(ROLE_CAPABILITIES).filter(([, caps]) => caps.includes('bitlocker:recover')).map(([r]) => r).sort();
    expect(holders).toEqual(['ENDPOINT_SECURITY', 'IT_OPERATIONS']);
  });

  it('is never held together with the approval it needs (separation of duties)', () => {
    for (const [role, caps] of Object.entries(ROLE_CAPABILITIES)) {
      if (caps.includes('bitlocker:recover')) expect([role, caps.includes('response:approve')]).toEqual([role, false]);
    }
  });

  it('is not given to the device agent service principal or viewers', () => {
    expect(ROLE_CAPABILITIES.DEVICE_AGENT).toEqual(['agent_ingest:write']);
    expect(ROLE_CAPABILITIES.VIEWER).not.toContain('bitlocker:recover');
  });
});
