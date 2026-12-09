import { DispatcherService } from '../response/dispatcher.service';

/**
 * The edr_delegate and agent_operation branches with the SecurityIQ agent
 * wired in. Lives here (not in dispatcher.service.spec.ts) because that spec
 * belongs to the response layer; this lane owns only these two branches.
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

describe('agent_operation (software, patches, artefact collection)', () => {
  const op = (over: Record<string, unknown> = {}) => action({
    actionType: 'INSTALL_PATCHES', mode: 'agent_operation', parameters: { patchIds: 'kb1' }, approvedBy: ['ciso'], ...over });

  it('goes to dispatchGatedOperation with the gates\' approval reference and transaction, never to EDR', async () => {
    const agent = { dispatchGatedOperation: jest.fn().mockResolvedValue({
      dispatched: true, target: 'securityiq-agent', reference: 'cmd-9', detail: 'queued' }), dispatchResponseAction: jest.fn() };
    const edr = { dispatch: jest.fn() };
    const ctx = { approvalRef: '22222222-2222-4222-8222-222222222222', manager: { marker: 'tx' } } as any;
    for (const type of ['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT']) {
      const result = await build(agent, edr).dispatch(op({ actionType: type }), ctx);
      expect(result).toMatchObject({ dispatched: true, target: 'securityiq-agent', reference: 'cmd-9' });
    }
    expect(agent.dispatchGatedOperation).toHaveBeenCalledTimes(4);
    expect(agent.dispatchGatedOperation.mock.calls[0][1]).toBe(ctx);
    expect(agent.dispatchResponseAction).not.toHaveBeenCalled();
    expect(edr.dispatch).not.toHaveBeenCalled();
  });

  it('returns the agent path\'s "NOT enforced" outcome as is', async () => {
    const agent = { dispatchGatedOperation: jest.fn().mockResolvedValue({
      dispatched: false, target: 'securityiq-agent', reference: null, detail: "the agent's 'patch' module is degraded. The action is approved and recorded but has NOT been enforced." }) };
    const result = await build(agent).dispatch(op());
    expect(result).toMatchObject({ dispatched: false, reference: null });
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('with no agent-control wired: approved but NOT enforced, even when an EDR connector exists', async () => {
    const edr = { dispatch: jest.fn() };
    const result = await build(undefined, edr).dispatch(op({ actionType: 'INSTALL_SOFTWARE', parameters: { softwareId: 'vlc' } }));
    expect(result).toMatchObject({ dispatched: false, target: 'agent_operation', reference: null });
    expect(result.detail).toMatch(/requires the SecurityIQ agent.*has NOT been enforced/);
    expect(edr.dispatch).not.toHaveBeenCalled();
  });
});
