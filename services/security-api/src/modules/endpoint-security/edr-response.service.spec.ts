import { EdrResponseService } from './edr-response.service';
import { ResponseAction } from '../../entities';

function action(overrides: Partial<ResponseAction> = {}): ResponseAction {
  return {
    actionKey: 'RESP-1', actionType: 'ISOLATE_ENDPOINT',
    targetType: 'endpoint', targetId: 'DEV-1',
    status: 'approved', requestedBy: 'u1', approvedBy: ['u2'], parameters: {},
    ...overrides,
  } as any as ResponseAction;
}

describe('the EDR fallback never claims enforcement', () => {
  it('reports approved but NOT enforced when the agent path declined', async () => {
    const result = await new EdrResponseService().dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.target).toBe('securityiq-agent');
    expect(result.reference).toBeNull();
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('has no execution path of its own', () => {
    expect(new EdrResponseService().available()).toBe(false);
  });
});

describe('capability report', () => {
  const report = new EdrResponseService().capabilityReport();

  it('lists every edr_delegate action with the agent command that performs it', () => {
    const types = report.actions.map((a) => a.actionType).sort();
    expect(types).toEqual(['BLOCK_HASH', 'BLOCK_PROCESS', 'ISOLATE_ENDPOINT', 'QUARANTINE_FILE', 'TERMINATE_PROCESS']);
    for (const a of report.actions) {
      expect(a.module).toBe('respond');
      expect(a.command).toBe(a.actionType);
      expect(a.enforceable).toBe(true);
    }
  });

  it('states the macOS limitation for blocking', () => {
    const block = report.actions.find((a) => a.actionType === 'BLOCK_PROCESS')!;
    expect(block.support!.macos).toMatch(/killed after start/);
  });

  it('names no other executor', () => {
    expect(JSON.stringify(report)).not.toMatch(/wazuh|awx|velociraptor|osquery|clamav/i);
  });
});
