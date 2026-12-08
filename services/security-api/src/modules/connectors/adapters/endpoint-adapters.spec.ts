import { ClamavConnector } from './clamav.connector';
import { OsqueryConnector } from './osquery.connector';
import { VelociraptorConnector } from './velociraptor.connector';
import { WazuhConnector } from './wazuh.connector';

const WAZUH_BASE = {
  WAZUH_API_URL: 'https://wazuh.test:55000',
  WAZUH_API_USER: 'ro',
  WAZUH_API_PASSWORD: 'pw',
};

function stub(connector: any, impl: any) {
  connector.fetchJson = impl;
  return connector;
}

describe('every optional connector degrades rather than throwing', () => {
  const unconfigured = [
    ['velociraptor', new VelociraptorConnector({})],
    ['osquery', new OsqueryConnector({})],
    ['clamav', new ClamavConnector({})],
  ] as const;

  it.each(unconfigured)('%s reports not_configured and names what is missing', async (_key, c) => {
    const health = await c.health();
    expect(health.health).toBe('not_configured');
    expect(health.configured).toBe(false);
    expect(health.detail).toMatch(/Not configured\. Set /);
  });

  it.each(unconfigured)('%s contributes nothing to the scheduled sync', async (_key, c) => {
    await expect(c.collect(new Date())).resolves.toEqual([]);
  });

  it('velociraptor returns empty results rather than throwing when unconfigured', async () => {
    const vr = new VelociraptorConnector({});
    await expect(vr.listClients()).resolves.toEqual([]);
    await expect(vr.getClient('C.1')).resolves.toBeNull();
    await expect(vr.runVql('SELECT 1', {})).resolves.toEqual({
      rows: [], error: 'Velociraptor is not configured.',
    });
    const collected = await vr.collectArtifact('C.1', 'Generic.System.Pstree');
    expect(collected.scheduled).toBe(false);
  });

  it('osquery reports the targeted host count even when it cannot run', async () => {
    const result = await new OsqueryConnector({}).liveQuery('SELECT 1', [1, 2]);
    expect(result.error).toMatch(/not configured/);
    expect(result.targetedHosts).toBe(2);
    expect(result.respondedHosts).toBe(0);
  });

  it('clamav returns an error verdict, never a clean one, when unconfigured', async () => {
    const result = await new ClamavConnector({}).scanBuffer(Buffer.from('x'));
    expect(result.verdict).toBe('error');
    expect(result.verdict).not.toBe('clean');
  });

  it('clamav refuses an oversized file without calling it clean', async () => {
    const clamav = new ClamavConnector({ CLAMAV_HOST: 'clamav.test' });
    const result = await clamav.scanBuffer(Buffer.alloc(1024), 512);
    expect(result.verdict).toBe('error');
    expect(result.detail).toMatch(/NOT a clean verdict/);
  });
});

describe('Wazuh — the existing adapter keeps its read-only default', () => {
  it('declares read-only permissions until Active Response is enabled', () => {
    const meta = new WazuhConnector(WAZUH_BASE).metadata();
    expect(meta.permissions).toMatch(/^Read-only/);
    expect(meta.permissions).toMatch(/Active Response is disabled/);
  });

  it('declares the write permission once Active Response is enabled', () => {
    const meta = new WazuhConnector({
      ...WAZUH_BASE, WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
    }).metadata();
    expect(meta.permissions).toMatch(/WRITE: active-response:command/);
  });

  it('still requires only the three original variables to be configured', () => {
    // Adding Active Response must not make a read-only deployment report as
    // misconfigured.
    expect(new WazuhConnector(WAZUH_BASE).metadata().key).toBe('wazuh');
    return expect(new WazuhConnector(WAZUH_BASE).health())
      .resolves.toEqual(expect.objectContaining({ configured: true }));
  });
});

describe('Wazuh — the added query surface', () => {
  it('returns null, not zeroes, when agent status cannot be read', async () => {
    const connector = stub(new WazuhConnector(WAZUH_BASE), async () => {
      throw new Error('connection refused');
    });
    await expect(connector.getAgentStatus()).resolves.toBeNull();
  });

  it('returns null agent status when Wazuh is not configured at all', async () => {
    await expect(new WazuhConnector({}).getAgentStatus()).resolves.toBeNull();
  });

  it('maps the agent summary onto the SecurityIQ shape (Wazuh 4.4+ nested)', async () => {
    // Wazuh 4.4+ nests the counts under data.connection.
    const connector = stub(new WazuhConnector(WAZUH_BASE), async (url: string) => {
      if (url.includes('authenticate')) return { data: { token: 't' } };
      return { data: { connection: { active: 12, disconnected: 3, never_connected: 1, pending: 0, total: 16 } } };
    });
    await expect(connector.getAgentStatus()).resolves.toEqual({
      active: 12, disconnected: 3, neverConnected: 1, pending: 0, total: 16,
    });
  });

  it('also reads the flat shape older managers return', async () => {
    const connector = stub(new WazuhConnector(WAZUH_BASE), async (url: string) => {
      if (url.includes('authenticate')) return { data: { token: 't' } };
      return { data: { active: 12, disconnected: 3, never_connected: 1, pending: 0, total: 16 } };
    });
    await expect(connector.getAgentStatus()).resolves.toEqual({
      active: 12, disconnected: 3, neverConnected: 1, pending: 0, total: 16,
    });
  });

  it('returns null — NOT five zeros — when the response shape is unrecognised', async () => {
    // The regression this guards: reading data.connection from a manager that
    // returns the flat shape yielded {active:0,...}. A dashboard rendering
    // "0 agents connected" reads as "the estate is gone", and is
    // indistinguishable from a real answer. Unknown must stay unknown.
    for (const body of [{ data: { something_else: true } }, { data: null }, {}, { data: {} }]) {
      const connector = stub(new WazuhConnector(WAZUH_BASE), async (url: string) => {
        if (url.includes('authenticate')) return { data: { token: 't' } };
        return body;
      });
      await expect(connector.getAgentStatus()).resolves.toBeNull();
    }
  });

  it('collects rootcheck findings, which were previously never read', async () => {
    let requested = '';
    const connector = stub(new WazuhConnector(WAZUH_BASE), async (url: string) => {
      if (url.includes('authenticate')) return { data: { token: 't' } };
      requested = url;
      return { data: { affected_items: [{ title: 'Rootkit hidden process' }] } };
    });
    const rows = await connector.collectRootcheck('7');
    expect(requested).toContain('/rootcheck/7');
    expect(rows).toHaveLength(1);
  });

  it('reads MITRE techniques from Wazuh rather than deriving its own', async () => {
    let requested = '';
    const connector = stub(new WazuhConnector(WAZUH_BASE), async (url: string) => {
      if (url.includes('authenticate')) return { data: { token: 't' } };
      requested = url;
      return { data: { affected_items: [{ id: 'T1059.001' }] } };
    });
    await connector.getMitreTechniques();
    expect(requested).toContain('/mitre/techniques');
  });

  it('degrades every added read to an empty list when unconfigured', async () => {
    const connector = new WazuhConnector({});
    await expect(connector.getAgents()).resolves.toEqual([]);
    await expect(connector.getAgent('1')).resolves.toBeNull();
    await expect(connector.collectRootcheck('1')).resolves.toEqual([]);
    await expect(connector.getRules()).resolves.toEqual([]);
    await expect(connector.getMitreTechniques()).resolves.toEqual([]);
  });
});

describe('Wazuh Active Response is refused unless all three conditions hold', () => {
  it('refuses when the enable flag is absent', async () => {
    const result = await new WazuhConnector(WAZUH_BASE)
      .executeActiveResponse('1', 'firewall-drop');
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/Active Response is disabled/);
  });

  it('refuses when the allow-list is empty, which is the default', async () => {
    const result = await new WazuhConnector({
      ...WAZUH_BASE, WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
    }).executeActiveResponse('1', 'firewall-drop');
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/\(none — the default\)/);
  });

  it('refuses a command that is not on the allow-list', async () => {
    const result = await new WazuhConnector({
      ...WAZUH_BASE,
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    }).executeActiveResponse('1', 'restart-wazuh');
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/not on the allow-list/);
  });

  it('reports Wazuh refusing the command rather than swallowing it', async () => {
    const connector = stub(new WazuhConnector({
      ...WAZUH_BASE,
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: 'firewall-drop',
    }), async (url: string) => {
      if (url.includes('authenticate')) return { data: { token: 't' } };
      return { data: { affected_items: [], failed_items: [{ error: { message: 'no permission' } }] } };
    });
    const result = await connector.executeActiveResponse('1', 'firewall-drop');
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/Wazuh refused the command/);
  });

  it('reports availability and the allow-list for the UI', () => {
    const off = new WazuhConnector(WAZUH_BASE);
    expect(off.activeResponseAvailable()).toBe(false);
    expect(off.allowedActiveResponseCommands()).toEqual([]);

    const on = new WazuhConnector({
      ...WAZUH_BASE,
      WAZUH_ACTIVE_RESPONSE_ENABLED: 'true',
      WAZUH_ACTIVE_RESPONSE_COMMANDS: ' firewall-drop , restart-wazuh ',
    });
    expect(on.activeResponseAvailable()).toBe(true);
    expect(on.allowedActiveResponseCommands()).toEqual(['firewall-drop', 'restart-wazuh']);
  });
});
