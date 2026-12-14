import { DispatcherService } from './dispatcher.service';
import { ResponseAction } from '../../entities';

function action(overrides: Partial<ResponseAction> = {}): ResponseAction {
  return {
    actionKey: 'RESP-1', actionType: 'ENABLE_FIREWALL',
    targetType: 'endpoint', targetId: 'DEV-1',
    mode: 'mdm_delegate', automationLevel: 'one_click_approve',
    reversible: true, blastRadius: 'device', status: 'approved',
    requestedBy: 'u1', approvedBy: ['u2'], parameters: {},
    ...overrides,
  } as any as ResponseAction;
}

function build(edr?: any, agentCommands?: any) {
  return new DispatcherService(undefined, { get: () => undefined } as any, undefined, edr, agentCommands);
}

describe('dispatch honesty', () => {
  it('does NOT report success for a device-configuration action: no executor exists', async () => {
    for (const type of ['ENABLE_FIREWALL', 'ENABLE_ENCRYPTION', 'RESTORE_CONFIGURATION']) {
      const result = await build().dispatch(action({ actionType: type } as any));
      expect(result.dispatched).toBe(false);
      expect(result.reference).toBeNull();
      expect(result.detail).toMatch(/has NOT been enforced/);
      expect(result.detail).not.toMatch(/awx|ansible|playbook/i);
    }
  });

  it('says plainly when no edr_delegate path is wired rather than claiming enforcement', async () => {
    const result = await build().dispatch(action({ actionType: 'ISOLATE_ENDPOINT', mode: 'edr_delegate' } as any));
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('treats an internal action as dispatched: there is nothing external to call', async () => {
    const result = await build().dispatch(action({ actionType: 'CREATE_INCIDENT', mode: 'internal' } as any));
    expect(result.dispatched).toBe(true);
    expect(result.target).toBe('securityiq');
  });

  it('refuses an unknown action type', async () => {
    const result = await build().dispatch(action({ actionType: 'RUN_COMMAND' } as any));
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/Unknown action type/);
  });
});

describe('edr_delegate', () => {
  it('offers the action to the SecurityIQ agent first', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue({ dispatched: true, target: 'securityiq-agent', reference: 'c1', detail: 'sent' }) };
    const edr = { dispatch: jest.fn() };
    const result = await build(edr, agent).dispatch(action({ actionType: 'ISOLATE_ENDPOINT' }));
    expect(agent.dispatchResponseAction).toHaveBeenCalled();
    expect(edr.dispatch).not.toHaveBeenCalled();
    expect(result.reference).toBe('c1');
  });

  it('falls back to the endpoint-security service when the agent declines', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue(null) };
    const edr = { dispatch: jest.fn().mockResolvedValue({ dispatched: false, target: 'securityiq-agent', reference: null, detail: 'has NOT been enforced' }) };
    const result = await build(edr, agent).dispatch(action({ actionType: 'ISOLATE_ENDPOINT' }));
    expect(edr.dispatch).toHaveBeenCalled();
    expect(result.dispatched).toBe(false);
  });

  it('leaves network_delegate and policy_enforce unenforced, without reaching the EDR path', async () => {
    const edr = { dispatch: jest.fn() };
    for (const type of ['BLOCK_IP', 'REVOKE_SESSION']) {
      const result = await build(edr).dispatch(action({ actionType: type }));
      expect(result.dispatched).toBe(false);
      expect(result.detail).toMatch(/has NOT been enforced/);
    }
    expect(edr.dispatch).not.toHaveBeenCalled();
  });
});
