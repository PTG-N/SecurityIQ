import { EdrResponseService } from './edr-response.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';
import { ResponseAction } from '../../entities';

function action(overrides: Partial<ResponseAction> = {}): ResponseAction {
  return {
    actionKey: 'RESP-1', actionType: 'ISOLATE_ENDPOINT',
    targetType: 'endpoint', targetId: 'WAZUH-007',
    status: 'approved', requestedBy: 'u1', approvedBy: ['u2'], parameters: {},
    ...overrides,
  } as any as ResponseAction;
}

/** A Wazuh connector over a controlled environment, with fetch stubbed. */
function wazuh(env: Record<string, string | undefined>, fetchImpl?: any): WazuhConnector {
  const connector = new WazuhConnector({
    WAZUH_API_URL: 'https://wazuh.test:55000',
    WAZUH_API_USER: 'ro', WAZUH_API_PASSWORD: 'pw',
    ...env,
  });
  if (fetchImpl) (connector as any).fetchJson = fetchImpl;
  return connector;
}

function build(connector?: WazuhConnector) {
  return new EdrResponseService({ get: () => connector } as any);
}

describe('the EDR path never enforces without explicit permission', () => {
  it('does not enforce when Active Response is disabled', async () => {
    const result = await build(wazuh({ WAZUH_ACTIVE_RESPONSE_ENABLED: 'false' }))
      .dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('does not enforce when no connector is registered at all', async () => {
    const result = await build(undefined).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/has NOT been enforced/);
  });

  it('does not enforce when the action has no command mapped', async () => {
    delete process.env.WAZUH_AR_ISOLATE;
    const result = await build(wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    })).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/not set. Not dispatched/);
  });

  it('does not enforce when the mapped command is off the allow-list', async () => {
    process.env.WAZUH_AR_ISOLATE = 'rm-rf-everything';
    const result = await build(wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    })).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/not on the allow-list/);
  });

  it('does not enforce when the endpoint resolves to no Wazuh agent', async () => {
    process.env.WAZUH_AR_ISOLATE = 'firewall-drop';
    const connector = wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    }, async () => ({ data: { affected_items: [] } }));

    const result = await build(connector).dispatch(action({ targetId: 'AGENT-XYZ' }), 'nowhere');
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/No Wazuh agent resolves/);
  });
});

describe('dispatch, when everything is permitted', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('sends the allow-listed command and reports success', async () => {
    process.env.WAZUH_AR_ISOLATE = 'firewall-drop';
    const calls: any[] = [];
    const connector = wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    }, async (url: string, init: any) => {
      calls.push({ url, init });
      if (url.includes('/security/user/authenticate')) return { data: { token: 't' } };
      return { data: { affected_items: ['007'], failed_items: [] } };
    });

    const result = await build(connector).dispatch(action());
    expect(result.dispatched).toBe(true);
    expect(result.target).toBe('wazuh');

    const ar = calls.find((c) => c.url.includes('/active-response'));
    expect(ar).toBeDefined();
    // '!' means "run on the agent, not the manager". SecurityIQ adds it; the
    // caller passes the bare configured name.
    expect(JSON.parse(ar.init.body).command).toBe('!firewall-drop');
    expect(ar.url).toContain('agents_list=007');
  });

  it('reports failure when Wazuh accepts the request but affects no agent', async () => {
    process.env.WAZUH_AR_ISOLATE = 'firewall-drop';
    const connector = wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    }, async (url: string) => {
      if (url.includes('/security/user/authenticate')) return { data: { token: 't' } };
      return { data: { affected_items: [], failed_items: [] } };
    });

    const result = await build(connector).dispatch(action());
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/did NOT take effect/);
  });

  it('forwards only catalogue-validated parameters as arguments', async () => {
    process.env.WAZUH_AR_KILL_PROCESS = 'kill-process';
    let body: any = null;
    const connector = wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'kill-process',
    }, async (url: string, init: any) => {
      if (url.includes('/security/user/authenticate')) return { data: { token: 't' } };
      body = JSON.parse(init.body);
      return { data: { affected_items: ['007'], failed_items: [] } };
    });

    await build(connector).dispatch(action({
      actionType: 'TERMINATE_PROCESS',
      parameters: { pid: 4242, processName: 'powershell.exe' },
    }));
    expect(body.arguments).toEqual(['4242', 'powershell.exe']);
  });
});

describe('capability reporting', () => {
  const original = { ...process.env };
  afterEach(() => { process.env = { ...original }; });

  it('reports nothing enforceable when Active Response is off', () => {
    const report = build(wazuh({ WAZUH_ACTIVE_RESPONSE_ENABLED: 'false' })).capabilityReport();
    expect(report.available).toBe(false);
    expect(report.actions.every((a) => !a.enforceable)).toBe(true);
    for (const a of report.actions) {
      expect(a.reason).toMatch(/not enabled/);
    }
  });

  it('names the exact reason each action cannot be enforced', () => {
    process.env.WAZUH_AR_ISOLATE = 'firewall-drop';
    delete process.env.WAZUH_AR_BLOCK_HASH;
    const report = build(wazuh({
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    })).capabilityReport();

    expect(report.actions.find((a) => a.actionType === 'ISOLATE_ENDPOINT')?.enforceable).toBe(true);
    const blockHash = report.actions.find((a) => a.actionType === 'BLOCK_HASH');
    expect(blockHash?.enforceable).toBe(false);
    expect(blockHash?.reason).toMatch(/No Wazuh AR command mapped/);
  });
});
