import { DispatcherService } from '../response/dispatcher.service';

/**
 * The edr_delegate branch with the SecurityIQ agent wired in. Lives here
 * (not in dispatcher.service.spec.ts) because that spec belongs to the
 * response layer; this lane owns only the edr_delegate branch.
 */
function action(overrides: Record<string, unknown> = {}) {
  return {
    id: 'act-1', tenantId: 't', actionKey: 'RESP-1', actionType: 'ISOLATE_ENDPOINT',
    targetType: 'endpoint', targetId: 'DEV-0123456789ABCDEF', mode: 'edr_delegate',
    automationLevel: 'one_click_approve', status: 'approved', parameters: {}, ...overrides,
  } as any;
}

function build(agent?: any, edr?: any) {
  return new (DispatcherService as any)({ get: () => undefined }, { get: () => undefined }, undefined, edr, agent) as DispatcherService;
}

describe('edr_delegate with the SecurityIQ agent', () => {
  it('issues through the agent when it can take the action', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue({
      dispatched: true, target: 'securityiq-agent', reference: 'cmd-1', detail: 'queued' }) };
    const edr = { dispatch: jest.fn() };
    const result = await build(agent, edr).dispatch(action());
    expect(agent.dispatchResponseAction).toHaveBeenCalledWith(expect.objectContaining({ actionKey: 'RESP-1' }), undefined);
    expect(result).toMatchObject({ dispatched: true, target: 'securityiq-agent', reference: 'cmd-1' });
    expect(edr.dispatch).not.toHaveBeenCalled();
  });

  it('passes the approval reference and transaction from the gates through unchanged (decision 7)', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue({
      dispatched: true, target: 'securityiq-agent', reference: 'cmd-1', detail: 'queued' }) };
    const manager = { marker: 'tx' };
    const ctx = { approvalRef: '22222222-2222-4222-8222-222222222222', manager } as any;
    await build(agent).dispatch(action(), ctx);
    expect(agent.dispatchResponseAction).toHaveBeenCalledTimes(1);
    expect(agent.dispatchResponseAction.mock.calls[0][1]).toBe(ctx);
  });

  it('falls back to the EDR connector when no agent can take it', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue(null) };
    const edr = { dispatch: jest.fn().mockResolvedValue({ dispatched: true, target: 'wazuh', reference: 'w', detail: 'sent' }) };
    const result = await build(agent, edr).dispatch(action());
    expect(result.target).toBe('wazuh');
  });

  it('keeps the honest "NOT been enforced" default when nothing can take it', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue(null) };
    const result = await build(agent).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('surfaces an agent refusal instead of silently re-routing', async () => {
    const agent = { dispatchResponseAction: jest.fn().mockResolvedValue({
      dispatched: false, target: 'securityiq-agent', reference: null, detail: 'Invalid parameters. has NOT been enforced.' }) };
    const edr = { dispatch: jest.fn() };
    const result = await build(agent, edr).dispatch(action());
    expect(result).toMatchObject({ dispatched: false, target: 'securityiq-agent' });
    expect(edr.dispatch).not.toHaveBeenCalled();
  });

  it('is never consulted for other modes', async () => {
    const agent = { dispatchResponseAction: jest.fn() };
    for (const type of ['BLOCK_IP', 'REVOKE_SESSION', 'CREATE_INCIDENT', 'ENABLE_FIREWALL']) {
      await build(agent).dispatch(action({ actionType: type }));
    }
    expect(agent.dispatchResponseAction).not.toHaveBeenCalled();
  });
});
