import { WazuhSyncService } from './wazuh-sync.service';

/**
 * §13 — Wazuh being unavailable must not crash SecurityIQ.
 *
 * These tests assert the negative case in every form it can take: not
 * configured, unreachable, degraded, throwing, and reachable-but-empty. In all
 * five the sync must return, must not throw, and must NOT report zero agents —
 * because "the manager is down" and "the fleet is gone" are different facts.
 */
function build(connectorOverride?: any) {
  const connectors = { get: () => connectorOverride } as any;
  const dataSource = {
    manager: { find: async () => [] },
    transaction: async (fn: any) => fn({ query: async () => [], find: async () => [], save: async () => [], count: async () => 0, create: (_e: any, v: any) => v }),
  } as any;
  return new WazuhSyncService(connectors, dataSource);
}

describe('Wazuh unavailability never crashes the sync', () => {
  it('skips when no connector is registered', async () => {
    const result = await build(undefined).syncTenant('t1');
    expect(result.skipped).toBe(true);
    expect(result.agentsSeen).toBeNull();
    expect(result.detail).toMatch(/No Wazuh connector/);
  });

  it('skips when Wazuh is not configured', async () => {
    const result = await build({
      health: async () => ({ health: 'not_configured', detail: 'Set WAZUH_API_URL.' }),
    }).syncTenant('t1');
    expect(result.skipped).toBe(true);
    expect(result.agentsSeen).toBeNull();
  });

  it('skips when Wazuh is unreachable, and says the picture may be stale', async () => {
    const result = await build({
      health: async () => ({ health: 'unreachable', detail: 'connection refused' }),
    }).syncTenant('t1');
    expect(result.skipped).toBe(true);
    expect(result.detail).toMatch(/NOT a report that zero agents are enrolled/);
  });

  it('never reports zero agents when it could not ask', async () => {
    for (const health of ['not_configured', 'unreachable', 'degraded']) {
      const result = await build({
        health: async () => ({ health, detail: 'x' }),
      }).syncTenant('t1');
      // null, not 0. A dashboard rendering 0 reads as "the fleet is gone".
      expect(result.agentsSeen).toBeNull();
      expect(result.agentsSeen).not.toBe(0);
    }
  });

  it('does not overwrite the projection when Wazuh answers with an empty fleet', async () => {
    const result = await build({
      health: async () => ({ health: 'healthy', detail: 'ok' }),
      getAgents: async () => [],
    }).syncTenant('t1');
    expect(result.skipped).toBe(true);
    expect(result.endpointsUpdated).toBe(0);
    expect(result.detail).toMatch(/not evidence that the fleet is empty/);
  });

  it('lets a thrown error surface to the caller rather than corrupting state', async () => {
    const service = build({
      health: async () => ({ health: 'healthy', detail: 'ok' }),
      getAgents: async () => { throw new Error('boom'); },
    });
    await expect(service.syncTenant('t1')).rejects.toThrow('boom');
  });

  it('swallows failures in the SCHEDULED path, so the scheduler survives', async () => {
    const service = build({
      health: async () => { throw new Error('boom'); },
    });
    // A scheduled job that throws takes the scheduler down with it.
    await expect(service.scheduledSync()).resolves.toBeUndefined();
  });
});

describe('the sync makes one bulk call, not one per agent', () => {
  it('requests the whole fleet in a single getAgents call', async () => {
    let calls = 0;
    const service = build({
      health: async () => ({ health: 'healthy', detail: 'ok' }),
      getAgents: async () => { calls++; return []; },
    });
    await service.syncTenant('t1');
    // At 1,500 agents, per-agent requests would be 1,500 round trips an hour.
    expect(calls).toBe(1);
  });
});
