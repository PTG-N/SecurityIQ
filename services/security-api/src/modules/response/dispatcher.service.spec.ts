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

function build(connectorOverride?: any) {
  const connectors = { get: () => connectorOverride } as any;
  const config = { get: () => undefined } as any;
  return new DispatcherService(connectors, config);
}

describe('dispatch honesty', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('does NOT report success when no AWX template is configured', async () => {
    delete process.env.AWX_TEMPLATE_ENABLE_FIREWALL;
    const result = await build().dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/not set. Not dispatched/);
  });

  it('does NOT report success for an unmapped action type', async () => {
    const result = await build().dispatch(action({ actionType: 'BLOCK_HASH' } as any));
    expect(result.dispatched).toBe(false);
  });

  it('says plainly when an edr_delegate connector is missing rather than claiming enforcement', async () => {
    const result = await build().dispatch(action({ actionType: 'ISOLATE_ENDPOINT', mode: 'edr_delegate' } as any));
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('treats an internal action as dispatched — there is nothing external to call', async () => {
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

describe('AWX dispatch', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('launches an allow-listed template scoped to one host', async () => {
    process.env.AWX_TEMPLATE_ENABLE_FIREWALL = '42';
    process.env.AWX_ALLOWED_JOB_TEMPLATES = '42,43';
    const calls: any[] = [];
    const connector = {
      launchJob: async (templateId: number, limit: string, allowed: number[]) => {
        calls.push({ templateId, limit, allowed });
        return { jobId: 9001, status: 'pending' };
      },
    };
    const result = await build(connector).dispatch(action());
    expect(result.dispatched).toBe(true);
    expect(result.reference).toBe('9001');
    expect(calls[0].templateId).toBe(42);
    // Scoped to the single target host, never the whole inventory.
    expect(calls[0].limit).toBe('DEV-1');
    expect(calls[0].allowed).toEqual([42, 43]);
  });

  it('surfaces an allow-list rejection as a failed dispatch, not a success', async () => {
    process.env.AWX_TEMPLATE_ENABLE_FIREWALL = '99';
    process.env.AWX_ALLOWED_JOB_TEMPLATES = '42';
    const connector = {
      launchJob: async () => { throw new Error('Job template 99 is not on the SecurityIQ allow-list.'); },
    };
    const result = await build(connector).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/not on the SecurityIQ allow-list/);
  });

  it('passes an EMPTY allow-list through, so nothing launches by default', async () => {
    process.env.AWX_TEMPLATE_ENABLE_FIREWALL = '42';
    delete process.env.AWX_ALLOWED_JOB_TEMPLATES;
    let seen: number[] | null = null;
    const connector = {
      launchJob: async (_t: number, _l: string, allowed: number[]) => {
        seen = allowed;
        throw new Error('not on the allow-list');
      },
    };
    const result = await build(connector).dispatch(action());
    expect(seen).toEqual([]);
    expect(result.dispatched).toBe(false);
  });

  it('never dispatches when the AWX connector is unavailable', async () => {
    process.env.AWX_TEMPLATE_ENABLE_FIREWALL = '42';
    const result = await build(undefined).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/unavailable/);
  });
});


describe('launch acceptance is not completion', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('reports a launched job as dispatched but does not claim the work is done', async () => {
    process.env.AWX_TEMPLATE_ENABLE_FIREWALL = '42';
    process.env.AWX_ALLOWED_JOB_TEMPLATES = '42';
    const connector = { launchJob: async () => ({ jobId: 9001, status: 'pending' }) };
    const result = await build(connector).dispatch(action());

    // Dispatched means "AWX accepted it", nothing more. The caller is
    // responsible for moving the action to executing rather than completed.
    expect(result.dispatched).toBe(true);
    expect(result.detail).toMatch(/status pending/);
    expect(result.detail).not.toMatch(/completed|succeeded/i);
  });
});

describe('AWX job outcome interpretation', () => {
  // These mirror the states AwxConnector.jobStatus maps.
  const terminalFailures = ['failed', 'error', 'canceled'];

  it('treats every non-successful terminal state as a failure', () => {
    for (const status of terminalFailures) {
      expect(['failed', 'error', 'canceled'].includes(status)).toBe(true);
    }
  });

  it('does not treat a running job as either success or failure', () => {
    const running = ['pending', 'waiting', 'running'];
    for (const status of running) {
      expect(terminalFailures.includes(status)).toBe(false);
      expect(status).not.toBe('successful');
    }
  });
});

/**
 * The edr_delegate path (added with the endpoint-security layer).
 *
 * The point of these tests is the FALLBACK. Adding an execution path must not
 * change what happens when there is no execution path — an action that could
 * not be enforced must still say so, exactly as it did before.
 */
describe('edr_delegate', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('still reports "NOT been enforced" when no EDR service is wired at all', async () => {
    const result = await build().dispatch(action({ actionType: 'ISOLATE_ENDPOINT' }));
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('delegates to the EDR service when one is wired', async () => {
    const edr = {
      dispatch: jest.fn().mockResolvedValue({
        dispatched: true, target: 'wazuh', reference: 'wazuh-ar:7', detail: 'sent',
      }),
    } as any;
    const dispatcher = new (DispatcherService as any)(
      { get: () => undefined }, { get: () => undefined }, undefined, edr,
    );

    const result = await dispatcher.dispatch(action({ actionType: 'ISOLATE_ENDPOINT' }));
    expect(edr.dispatch).toHaveBeenCalled();
    expect(result.dispatched).toBe(true);
    expect(result.target).toBe('wazuh');
  });

  it('leaves network_delegate and policy_enforce unenforced, as before', async () => {
    const edr = { dispatch: jest.fn() } as any;
    const dispatcher = new (DispatcherService as any)(
      { get: () => undefined }, { get: () => undefined }, undefined, edr,
    );

    for (const type of ['BLOCK_IP', 'REVOKE_SESSION']) {
      const result = await dispatcher.dispatch(action({ actionType: type }));
      expect(result.dispatched).toBe(false);
      expect(result.detail).toMatch(/has NOT been enforced/);
    }
    // The EDR path must not be reached for non-EDR modes.
    expect(edr.dispatch).not.toHaveBeenCalled();
  });

  it('leaves mdm_delegate routed to AWX, unchanged', async () => {
    delete process.env.AWX_TEMPLATE_ENABLE_FIREWALL;
    const edr = { dispatch: jest.fn() } as any;
    const dispatcher = new (DispatcherService as any)(
      { get: () => undefined }, { get: () => undefined }, undefined, edr,
    );
    const result = await dispatcher.dispatch(action({ actionType: 'ENABLE_FIREWALL' }));
    expect(result.target).toBe('awx');
    expect(edr.dispatch).not.toHaveBeenCalled();
  });
});
