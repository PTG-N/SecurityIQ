import { AgentSessionService } from './agent-session.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { loadAgentControlConfig } from './agent-control.config';

const device = { tenantId: '11111111-1111-4111-8111-111111111111', deviceId: 'DEV-0123456789ABCDEF', platform: 'linux' };

function wireCommand(id: string) {
  return {
    id, tenantId: device.tenantId, deviceId: device.deviceId, type: 'REFRESH_POLICY', params: {}, approvalRef: '',
    issuedAt: new Date(1765195200_000), expiresAt: new Date(1765195500_000), signature: 'c2ln', status: 'delivered',
  };
}

function build(opts: { hold?: number; poll?: number; queue?: any[][]; policy?: any; heartbeat?: any; rotations?: any; resign?: any } = {}) {
  const config = loadAgentControlConfig({
    NODE_ENV: 'test',
    AGENT_SESSION_HOLD_SECONDS: String(opts.hold ?? 1),
    AGENT_SESSION_POLL_INTERVAL_MS: String(opts.poll ?? 100),
  });
  const queue = opts.queue ?? [];
  const commands = {
    takeDeliverable: jest.fn(async () => queue.shift() ?? []),
    recordResult: jest.fn(async () => 'applied'),
  };
  const toWire = (p: any) => ({ version: String(p.version), sections: {}, signature: 'c2ln' });
  const policies = { toWire, toWireForDevice: async (_m: any, p: any) => toWire(p), targetFor: jest.fn(async () => opts.policy ?? null) };
  const wakeup = new AgentWakeupService();
  const audit = { append: jest.fn(async () => ({})) };
  const hb: any = { id: 'hb', tenantId: device.tenantId, deviceId: device.deviceId, updateStatus: {}, ...(opts.heartbeat ?? {}) };
  const manager: any = {
    saved: [] as any[], updates: [] as any[],
    query: async () => [],
    createQueryBuilder: () => ({ insert: () => ({ into: () => ({ values: () => ({ orIgnore: () => ({ execute: async () => ({}) }) }) }) }) }),
    findOneOrFail: async () => hb,
    findOne: async (e: any) => (e?.name === 'AgentPolicy' ? opts.policy ?? null : null),
    save: async (_e: any, v: any) => { manager.saved.push(v); return v; },
    update: async (e: any, where: any, v: any) => { manager.updates.push({ entity: e?.name, where, v }); return { affected: 1 }; },
  };
  const dataSource: any = { transaction: async (fn: any) => fn(manager) };
  const service = new AgentSessionService(dataSource, config, commands as any, policies as any, wakeup, audit as any, undefined, opts.rotations, opts.resign);
  return { service, commands, wakeup, manager, hb, audit, policies };
}

describe('session long poll', () => {
  it('returns at once with queued commands, in proto JSON shape', async () => {
    const { service } = build({ queue: [[wireCommand('c1')]] });
    const started = Date.now();
    const res = await service.poll(device, { heartbeat: {} });
    expect(Date.now() - started).toBeLessThan(500);
    expect(res.poll_after_seconds).toBe(0);
    expect(res.messages).toEqual([{ command: {
      id: 'c1', type: 'REFRESH_POLICY', device_id: device.deviceId, params: {}, approval_ref: '',
      issued_at: '2025-12-08T12:00:00Z', expires_at: '2025-12-08T12:05:00Z', signature: 'c2ln',
    } }]);
  });

  it('holds until the deadline and returns empty when nothing is queued', async () => {
    const { service, commands } = build({ hold: 1, poll: 200 });
    const started = Date.now();
    const res = await service.poll(device, {});
    const held = Date.now() - started;
    expect(res.messages).toEqual([]);
    expect(held).toBeGreaterThanOrEqual(900);
    expect(held).toBeLessThan(2500);
    expect(commands.takeDeliverable.mock.calls.length).toBeGreaterThan(1);
  });

  it('wakes early when a command is queued for the device', async () => {
    const queue: any[][] = [];
    const { service, wakeup } = build({ hold: 5, poll: 5000, queue });
    const started = Date.now();
    setTimeout(() => { queue.push([wireCommand('c2')]); wakeup.notify(device.tenantId, device.deviceId); }, 100);
    const res = await service.poll(device, {});
    expect(res.messages).toHaveLength(1);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it('stops holding when the agent disconnects', async () => {
    const { service } = build({ hold: 5, poll: 5000 });
    const abort = new AbortController();
    setTimeout(() => abort.abort(), 50);
    const started = Date.now();
    await service.poll(device, {}, abort.signal);
    expect(Date.now() - started).toBeLessThan(1000);
  });
});

describe('session inbound', () => {
  it('records heartbeat, hello, results and policy ack', async () => {
    const { service, manager, hb, commands, audit } = build();
    await service.apply(manager, device, {
      hello: { device_id: device.deviceId, agent_version: '1.2.0', event_schema_version: '2.0.0', policy_version: '3',
        modules: ['respond', 'telemetry'], supported_commands: ['ISOLATE_ENDPOINT'] },
      heartbeat: { sent_at: '2026-12-08T10:00:00Z', modules: [{ module: 'respond', state: 'HEALTH_STATE_HEALTHY' }],
        spool_depth: 7, events_dropped: '2', cpu_percent: 0.4, rss_bytes: '52428800', isolated: false, clock_skew_ms: '-15' },
      command_results: [{ command_id: 'x', status: 'COMMAND_STATUS_SUCCEEDED' }],
      policy_ack: { version: '4' },
    });
    expect(hb.moduleHealth).toEqual([{ module: 'respond', state: 'healthy' }]);
    expect(hb.supportedCommands).toEqual(['ISOLATE_ENDPOINT']);
    expect(hb.spoolDepth).toBe(7);
    expect(hb.rssBytes).toBe('52428800');
    expect(hb.clockSkewMs).toBe('-15');
    expect(hb.policyVersionApplied).toBe('4');
    expect(hb.receivedAt).toBeInstanceOf(Date);
    expect(commands.recordResult).toHaveBeenCalledTimes(1);
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({ action: 'agent.policy_applied' }));
    expect(manager.saved).toContain(hb);
  });

  it('stores the heartbeat isolation report (local-stack-heartbeat-isolated.md)', async () => {
    const { service, manager, hb } = build();
    const beat = (extra: object) => service.apply(manager, device, { heartbeat: { sent_at: '2026-12-11T10:00:00Z', modules: [], ...extra } });
    // No report (older agent): the legacy flag only, not reported.
    await beat({ isolated: false });
    expect(hb).toMatchObject({ isolated: false, isolationReported: false, isolatedSince: null, isolationMethod: null });
    await beat({ isolated: true, isolation: { isolated: true, since: '2026-12-11T09:30:00Z', method: 'nft' } });
    expect(hb).toMatchObject({ isolated: true, isolationReported: true, isolationMethod: 'nft' });
    expect(hb.isolatedSince.toISOString()).toBe('2026-12-11T09:30:00.000Z');
    // The report wins over the legacy flag; unknown methods and bad times are dropped.
    await beat({ isolated: false, isolation: { isolated: true, since: 'yesterday', method: 'iptables' } });
    expect(hb).toMatchObject({ isolated: true, isolationReported: true, isolatedSince: null, isolationMethod: null });
    await beat({ isolated: false, isolation: { isolated: false, since: '2026-12-11T09:30:00Z', method: 'wfp' } });
    expect(hb).toMatchObject({ isolated: false, isolationReported: true, isolatedSince: null, isolationMethod: null });
    // A later heartbeat without a report clears it (agent downgraded).
    await beat({ isolated: false });
    expect(hb.isolationReported).toBe(false);
  });

  it('keeps supported_commands unknown when Hello omits it', async () => {
    const { service, manager, hb } = build();
    await service.apply(manager, device, { hello: { device_id: device.deviceId } });
    expect(hb.supportedCommands).toBeNull();
  });

  it('refuses a Hello for another device', async () => {
    const { service, manager } = build();
    await expect(service.apply(manager, device, { hello: { device_id: 'DEV-FFFFFFFFFFFFFFFF' } })).rejects.toThrow();
  });

  it('does not advance the applied policy when a module rejected it', async () => {
    const { service, manager, hb, audit } = build({ heartbeat: { policyVersionApplied: '3' } });
    await service.apply(manager, device, { policy_ack: { version: '4', module_errors: { respond: 'bad section' } } });
    expect(hb.policyVersionApplied).toBe('3');
    expect(hb.policyErrors).toEqual({ respond: 'bad section' });
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({ action: 'agent.policy_rejected' }));
  });
});

describe('policy delivery', () => {
  it('sends a newer policy once, then not again until the resend interval', async () => {
    const { service, manager, hb } = build({ policy: { version: '5' }, heartbeat: { policyVersionApplied: '4' } });
    const first = await service.collect(manager, device);
    expect(first).toEqual([{ policy: { version: '5', sections: {}, signature: 'c2ln' } }]);
    hb.policyVersionSent = '5';
    hb.policySentAt = new Date();
    expect(await service.collect(manager, device)).toEqual([]);
  });

  it('sends nothing when the device already applied the latest version', async () => {
    const { service, manager } = build({ policy: { version: '5' }, heartbeat: { policyVersionApplied: '5' } });
    expect(await service.collect(manager, device)).toEqual([]);
  });
});

describe('session: command-key rotation (SR-22)', () => {
  const notice = { new_public_key: 'bmV3', not_before: '1765281600', signature: 'c2ln' };

  it('records command_key_sha256 and attaches the signed key_rotation to the response', async () => {
    const rotations = { recordReported: jest.fn(async () => undefined), noticeFor: jest.fn(async () => notice) };
    const { service } = build({ hold: 0, rotations });
    const res = await service.poll(device, { command_key_sha256: 'ab'.repeat(32) });
    expect(rotations.recordReported).toHaveBeenCalledWith(expect.anything(), device.tenantId, device.deviceId, 'ab'.repeat(32), expect.any(Date));
    expect(rotations.noticeFor).toHaveBeenCalledWith(expect.anything(), device.tenantId, device.deviceId);
    expect(res.key_rotation).toEqual(notice);
  });

  it('omits key_rotation when there is none, and never fails the poll over it', async () => {
    const none = { recordReported: jest.fn(async () => undefined), noticeFor: jest.fn(async () => null) };
    expect((await build({ hold: 0, rotations: none }).service.poll(device, {})).key_rotation).toBeUndefined();
    expect(none.recordReported).not.toHaveBeenCalled();
    const broken = { recordReported: jest.fn(async () => undefined), noticeFor: jest.fn(async () => { throw new Error('vault down'); }) };
    const res = await build({ hold: 0, rotations: broken }).service.poll(device, {});
    expect(res.messages).toEqual([]);
    expect(res.key_rotation).toBeUndefined();
  });

  it('does not send a policy the device could not verify (it must re-enrol)', async () => {
    const { CommandKeyUnavailableError } = require('./keys/command-key.service');
    const { service, manager } = build({ hold: 0, policy: { version: '4' } });
    (service as any).policies.toWireForDevice = async () => { throw new CommandKeyUnavailableError('must re-enrol'); };
    const res = await service.poll(device, {});
    expect(res.messages).toEqual([]);
    expect(manager.updates.filter((u: any) => u.v?.policyVersionSent)).toHaveLength(0);
  });
});

describe('session: re-sign after a key switch (SR-22)', () => {
  const resignNotice = { kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.10.1', ring: 'broad', sha256: 'q83v', not_before: '2026-12-10T12:00:00.000Z' };

  it('queues on the reported key before recording it, tracks held artefacts, confirms statuses and adds re-sign messages once per poll', async () => {
    const order: string[] = [];
    const rotations = {
      recordReported: jest.fn(async () => { order.push('record'); }), noticeFor: jest.fn(async () => null),
    };
    const resign = {
      queueOnSwitch: jest.fn(async () => { order.push('queue'); return true; }),
      observeUpdates: jest.fn(async () => undefined),
      messagesFor: jest.fn(async () => ({ policy: { version: '12', sections: {}, signature: 'TkVX' }, notices: [resignNotice] })),
    };
    const { service, hb } = build({ hold: 0, rotations, resign });
    const res = await service.poll(device, {
      command_key_sha256: 'ab'.repeat(32),
      update_status: [{ kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.10.1', state: 'applied', detail: 'already installed; signature by the current command key stored' }],
    });
    expect(order).toEqual(['queue', 'record']);
    expect(hb.artifactsHeld.ARTIFACT_KIND_HASH_SET.version).toBe('2026.12.10.1');
    expect(resign.observeUpdates).toHaveBeenCalledWith(expect.anything(), device, expect.any(Array), expect.any(Date));
    expect(resign.messagesFor).toHaveBeenCalledWith(expect.anything(), device, { policySent: false, noticeKinds: [] }, expect.any(Date));
    expect(res.messages).toEqual([{ policy: { version: '12', sections: {}, signature: 'TkVX' } }, { update: resignNotice }]);
  });

  it('looks at re-sign work only on the first check of a held poll, and never fails the poll over an unavailable key', async () => {
    const { CommandKeyUnavailableError } = require('./keys/command-key.service');
    const resign = { queueOnSwitch: jest.fn(), observeUpdates: jest.fn(), messagesFor: jest.fn(async () => { throw new CommandKeyUnavailableError('vault down'); }) };
    const { service } = build({ hold: 1, poll: 100, resign });
    const res = await service.poll(device, {});
    expect(res.messages).toEqual([]);
    expect(resign.messagesFor).toHaveBeenCalledTimes(1);
  });
});
