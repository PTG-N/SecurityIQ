import { AgentKeyResignService } from './agent-key-resign.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import { KEY_ROTATION_GRACE_SECONDS } from './wire/key-rotation';
import type { KeyRotationRow } from './wire/key-rotation';
import * as SQL from './wire/key-resign-sql';
import { RELEASE_VERSION_SQL } from './wire/artifact-release-sql';
import { AgentHeartbeat, AgentPolicy, DeviceAgent } from '../../entities';

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEV = 'DEV-AAAAAAAAAAAAAAAA';
const OLD = 'a'.repeat(64);
const NEW = 'b'.repeat(64);
const HS = 'ARTIFACT_KIND_HASH_SET';
const RB = 'ARTIFACT_KIND_RULE_BUNDLE';
const nb = new Date('2026-12-10T12:00:00Z');
const at = (sec: number) => new Date(nb.getTime() + sec * 1000);
const device = { tenantId: TENANT, deviceId: DEV, platform: 'linux' };

const rotation = (state: 'active' | 'completed' = 'active'): KeyRotationRow => ({
  id: '22222222-2222-4222-8222-222222222222', state, provider: 'file', oldKeyRef: 'file:default', oldKeySha256: OLD,
  newKeyRef: 'file:t/x', newKeySha256: NEW, newPublicKey: Buffer.alloc(32, 2),
  notBefore: nb, graceEndsAt: new Date(nb.getTime() + KEY_ROTATION_GRACE_SECONDS * 1000),
});

/** An in-memory stand-in answering exactly the statements of wire/key-resign-sql.ts (the Postgres self-check runs the real ones). */
function fakeDb(opts: { reported?: string | null; held?: Record<string, { version: string; at: string }>; policyApplied?: string | null } = {}) {
  const jobs: any[] = [];
  const state = {
    reported: opts.reported === undefined ? OLD : opts.reported,
    rotation: rotation(),
    hb: { tenantId: TENANT, deviceId: DEV, artifactsHeld: opts.held ?? { [HS]: { version: '2026.12.10.1', at: '' }, [RB]: { version: '3', at: '' } },
      policyVersionApplied: opts.policyApplied === undefined ? '12' : opts.policyApplied, agentVersion: '1.0.0' },
    releases: [
      { kind: HS, version: '2026.12.10.1', platform: 'linux', arch: 'any', sha256: 'c'.repeat(64), size: '10' },
      { kind: RB, version: '3', platform: 'any', arch: 'any', sha256: 'd'.repeat(64), size: '10' },
    ],
    policies: [{ tenantId: TENANT, version: '12', sections: { posture: '{}' }, signature: 'OLDSIG' }],
  };
  const find = (p: any[]) => jobs.find((j) => j.tenant_id === p[0] && j.device_id === p[1] && j.rotation_id === p[2]);
  const manager: any = {
    query: async (sql: string, p: any[] = []) => {
      switch (sql) {
        case SQL.RESIGN_QUEUE_SQL: {
          if (state.reported === p[3]) return [[], 0];
          if (find([p[0], p[1], p[2]])) return [[], 0];
          const j = { tenant_id: p[0], device_id: p[1], rotation_id: p[2], state: 'queued', switched_at: p[4], due_at: p[5], grace_ends_at: p[6], plan: null, deliveries: 0, last_delivery_at: null, completed_at: null, outcome: null };
          jobs.push(j);
          return [[{ device_id: p[1], due_at: p[5] }], 1];
        }
        case SQL.RESIGN_DUE_SQL: {
          const j = jobs.find((x) => x.tenant_id === p[0] && x.device_id === p[1] && x.state === 'queued' && Date.parse(x.due_at) <= Date.parse(p[2]));
          return j ? [{ ...j, plan: j.plan && JSON.parse(JSON.stringify(j.plan)), new_key_sha256: state.rotation.newKeySha256, rotation_state: state.rotation.state }] : [];
        }
        case SQL.RESIGN_OPEN_SQL: {
          const j = jobs.find((x) => x.tenant_id === p[0] && x.device_id === p[1] && x.state === 'queued' && x.plan);
          return j ? [{ ...j, plan: JSON.parse(JSON.stringify(j.plan)) }] : [];
        }
        case SQL.RESIGN_SAVE_SQL: {
          const j = find(p);
          if (!j || j.state !== 'queued') return [[], 0];
          j.plan = JSON.parse(p[3]);
          if (p[5]) { j.deliveries++; j.last_delivery_at = p[4]; }
          return [[{ device_id: j.device_id }], 1];
        }
        case SQL.RESIGN_FINISH_SQL: {
          const j = find(p);
          if (!j || j.state !== 'queued') return [[], 0];
          Object.assign(j, { state: p[3], plan: p[4] ? JSON.parse(p[4]) : j.plan, completed_at: p[5], outcome: p[6] });
          return [[{ device_id: j.device_id }], 1];
        }
        case SQL.RESIGN_EXPIRE_SQL: {
          const out = jobs.filter((j) => j.tenant_id === p[0] && j.state === 'queued' && Date.parse(j.grace_ends_at) <= Date.parse(p[1]));
          for (const j of out) Object.assign(j, { state: 'abandoned', completed_at: p[1] });
          return [out.map((j) => ({ device_id: j.device_id, rotation_id: j.rotation_id })), out.length];
        }
        case SQL.RESIGN_PROGRESS_SQL:
          return [{ queued: jobs.filter((j) => j.state === 'queued').length, in_progress: 0, done: jobs.filter((j) => j.state === 'done').length, abandoned: jobs.filter((j) => j.state === 'abandoned').length }];
        case RELEASE_VERSION_SQL:
          return state.releases.filter((r) => r.kind === p[1] && r.version === p[2]);
        default:
          throw new Error(`unexpected SQL: ${sql.slice(0, 80)}`);
      }
    },
    findOne: async (entity: any, o: any) => {
      if (entity === AgentHeartbeat) return state.hb;
      if (entity === DeviceAgent) return { tenantId: TENANT, deviceId: DEV, platform: 'linux', agentVersion: '1.0.0' };
      if (entity === AgentPolicy) return state.policies.find((x) => x.version === String(o.where.version)) ?? null;
      return null;
    },
  };
  return { manager, jobs, state };
}

function build(state: any, env: Record<string, string> = {}) {
  const keys = {
    rotationFor: jest.fn(async () => state.rotation),
    signerForDevice: jest.fn(async () => {
      if (state.keyUnavailable) throw new CommandKeyUnavailableError('vault down');
      return { keySha256: state.reported, signer: {} };
    }),
  };
  const policies = { toWireForDevice: jest.fn(async (_m: any, p: any) => ({ version: String(p.version), sections: {}, signature: 'NEWSIG' })) };
  const audit = { append: jest.fn(async () => ({})) };
  const config = loadAgentControlConfig({ NODE_ENV: 'test', AGENT_KEY_RESIGN_SPREAD_SECONDS: '0', ...env });
  const service = new AgentKeyResignService(keys as any, policies as any, audit as any, config);
  return { service, keys, policies, audit };
}

describe('AgentKeyResignService (SR-22 re-sign after a key switch)', () => {
  it('queues once when a device first reports the new key during the grace period, never for the old key or outside it', async () => {
    const { manager, jobs, state } = fakeDb();
    const { service } = build(state);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, OLD, at(10))).toBe(false);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(-10))).toBe(false); // before not_before
    expect(await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(KEY_ROTATION_GRACE_SECONDS))).toBe(false);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, 'garbage', at(10))).toBe(false);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, NEW.toUpperCase(), at(10))).toBe(true);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(11))).toBe(false); // idempotent
    expect(jobs).toHaveLength(1);
    expect(jobs[0]).toMatchObject({ state: 'queued', due_at: at(10).toISOString() });
  });

  it('queues nothing for a device enrolled on the new key (it already reported it)', async () => {
    const { manager, jobs, state } = fakeDb({ reported: NEW });
    const { service } = build(state);
    expect(await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10))).toBe(false);
    expect(jobs).toHaveLength(0);
  });

  it('spreads the start: not due until its time', async () => {
    const { manager, jobs, state } = fakeDb();
    const { service } = build(state, { AGENT_KEY_RESIGN_SPREAD_SECONDS: String(6 * 3600) });
    await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10));
    const due = Date.parse(jobs[0].due_at);
    expect(due).toBeGreaterThanOrEqual(at(10).getTime());
    expect(due).toBeLessThanOrEqual(at(10 + 6 * 3600).getTime());
    state.reported = NEW;
    if (due > at(10).getTime()) {
      expect(await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, new Date(due - 1000))).toEqual({ notices: [] });
    }
    const out = await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, new Date(due));
    expect(out.notices.length + (out.policy ? 1 : 0)).toBeGreaterThan(0);
  });

  it('re-sends the policy in force and every held artefact with the new key, confirms, completes and audits', async () => {
    const { manager, jobs, state } = fakeDb();
    const { service, policies, audit } = build(state);
    await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10));
    state.reported = NEW;
    const out = await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(11));
    expect(out.policy).toEqual({ version: '12', sections: {}, signature: 'NEWSIG' });
    expect(policies.toWireForDevice).toHaveBeenCalledWith(manager, state.policies[0], TENANT, DEV, at(11));
    expect(out.notices.map((n) => [n.kind, n.version, Buffer.from(n.sha256, 'base64').toString('hex')])).toEqual([
      [RB, '3', 'd'.repeat(64)], [HS, '2026.12.10.1', 'c'.repeat(64)],
    ]);
    expect(jobs[0]).toMatchObject({ state: 'queued', deliveries: 1 });
    // The agent's statuses confirm both artefacts.
    await service.observeUpdates(manager, device, [
      { kind: HS, version: '2026.12.10.1', state: 'applied', detail: 'already installed; signature by the current command key stored' },
      { kind: RB, version: '3', state: 'applied', detail: 'already installed; signature by the current command key stored' },
    ], at(12));
    expect(jobs[0].plan.artifacts[HS].state).toBe('done');
    expect(audit.append).not.toHaveBeenCalled(); // the policy goes out once more
    // Nothing more until the policy's second send is due.
    expect(await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(60))).toEqual({ notices: [] });
    const again = await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(11 + 1800));
    expect(again.policy?.signature).toBe('NEWSIG');
    expect(jobs[0]).toMatchObject({ state: 'done', deliveries: 2 });
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({
      action: 'agent.command_key_resign_completed', targetId: DEV,
      payload: expect.objectContaining({ policy: { version: '12', state: 'sent', sends: 2 } }),
    }));
    // Done is final: nothing further.
    expect(await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(7200))).toEqual({ notices: [] });
  });

  it('does not duplicate what the normal path sends in the same response', async () => {
    const { manager, state } = fakeDb();
    const { service } = build(state);
    await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10));
    state.reported = NEW;
    const out = await service.messagesFor(manager, device, { policySent: true, noticeKinds: [HS] }, at(11));
    expect(out.policy).toBeUndefined();
    expect(out.notices.map((n) => n.kind)).toEqual([RB]);
  });

  it('abandons (audited) when the device no longer reports the rotated key, or the grace period ended', async () => {
    const { manager, jobs, state } = fakeDb();
    const { service, audit } = build(state);
    await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10));
    state.reported = 'e'.repeat(64); // re-enrolled with another key
    expect(await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(11))).toEqual({ notices: [] });
    expect(jobs[0]).toMatchObject({ state: 'abandoned', outcome: 'the device no longer reports the rotated key' });
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({ action: 'agent.command_key_resign_abandoned' }));

    const b = fakeDb();
    const s2 = build(b.state);
    await s2.service.queueOnSwitch(b.manager, TENANT, DEV, NEW, at(10));
    expect(await s2.service.expireTenant(b.manager, TENANT, at(100))).toEqual([]);
    expect(await s2.service.expireTenant(b.manager, TENANT, at(KEY_ROTATION_GRACE_SECONDS))).toEqual([DEV]);
    expect(await s2.service.expireTenant(b.manager, TENANT, at(KEY_ROTATION_GRACE_SECONDS + 60))).toEqual([]);
    expect(s2.audit.append).toHaveBeenCalledTimes(1);
  });

  it('defers without failing when the key is unavailable, and caps job starts per tenant', async () => {
    const { manager, jobs, state } = fakeDb();
    const { service } = build(state, { AGENT_KEY_RESIGN_PER_MINUTE: '1' });
    await service.queueOnSwitch(manager, TENANT, DEV, NEW, at(10));
    state.reported = NEW;
    (state as any).keyUnavailable = true;
    expect(await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(11))).toEqual({ notices: [] });
    expect(jobs[0]).toMatchObject({ state: 'queued', plan: null });
    (state as any).keyUnavailable = false;
    const other = { ...device, deviceId: 'DEV-BBBBBBBBBBBBBBBB' };
    jobs.push({ ...jobs[0], device_id: other.deviceId });
    expect((await service.messagesFor(manager, device, { policySent: false, noticeKinds: [] }, at(12))).notices.length).toBe(2);
    // The bucket (1 per minute) is spent: the second device's job waits.
    expect(await service.messagesFor(manager, other, { policySent: false, noticeKinds: [] }, at(13))).toEqual({ notices: [] });
    expect(jobs[1].plan).toBeNull();
    expect((await service.messagesFor(manager, other, { policySent: false, noticeKinds: [] }, at(80))).notices.length).toBe(2);
  });
});
