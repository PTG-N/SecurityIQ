import {
  applyResult, commandLifetimeSeconds, isDeliverable, normaliseResultStatus, responseEligibility,
} from './queue';

const now = new Date('2026-12-08T10:00:00Z');
const at = (ms: number) => new Date(now.getTime() + ms);

describe('delivery rules', () => {
  it('delivers queued commands until they expire, never after', () => {
    expect(isDeliverable({ status: 'queued', expiresAt: at(1) }, now)).toBe(true);
    expect(isDeliverable({ status: 'queued', expiresAt: now }, now)).toBe(false);
    expect(isDeliverable({ status: 'queued', expiresAt: at(-1) }, now)).toBe(false);
  });

  it('re-sends an unacknowledged command only after the redelivery interval', () => {
    expect(isDeliverable({ status: 'delivered', expiresAt: at(60_000), deliveredAt: at(-5_000) }, now)).toBe(false);
    expect(isDeliverable({ status: 'delivered', expiresAt: at(60_000), deliveredAt: at(-60_000) }, now)).toBe(true);
    expect(isDeliverable({ status: 'delivered', expiresAt: at(-1), deliveredAt: at(-600_000) }, now)).toBe(false);
  });

  it('never delivers finished or expired commands', () => {
    for (const status of ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'] as const) {
      expect(isDeliverable({ status, expiresAt: at(60_000) }, now)).toBe(false);
    }
  });

  it('caps lifetime at 15 minutes', () => {
    expect(commandLifetimeSeconds(undefined, 300, 900)).toBe(300);
    expect(commandLifetimeSeconds(900, 300, 900)).toBe(900);
    expect(commandLifetimeSeconds(901, 300, 900)).toBeNull();
    expect(commandLifetimeSeconds(0, 300, 900)).toBeNull();
  });
});

describe('results', () => {
  it('accept Go and proto status spellings', () => {
    expect(normaliseResultStatus('COMMAND_STATUS_SUCCEEDED')).toBe('succeeded');
    expect(normaliseResultStatus('unsupported')).toBe('unsupported');
    expect(normaliseResultStatus('COMMAND_STATUS_UNSPECIFIED')).toBeNull();
  });

  it('are idempotent and let a late result correct an expiry', () => {
    expect(applyResult('delivered', 'succeeded')).toBe('succeeded');
    expect(applyResult('queued', 'rejected')).toBe('rejected');
    expect(applyResult('expired', 'failed')).toBe('failed');
    expect(applyResult('succeeded', 'failed')).toBeNull();
    expect(applyResult('delivered', null)).toBeNull();
  });
});

describe('response eligibility', () => {
  const ok = {
    agentStatus: 'active', heartbeatReceivedAt: at(-10_000),
    modules: [{ module: 'respond', state: 'HEALTH_STATE_HEALTHY' }],
    supportedCommands: ['ISOLATE_ENDPOINT'], commandType: 'ISOLATE_ENDPOINT', now, maxHeartbeatAgeMs: 300_000,
  };

  it('requires an active agent, a fresh heartbeat, a healthy respond module and declared support', () => {
    expect(responseEligibility(ok).eligible).toBe(true);
    expect(responseEligibility({ ...ok, modules: [{ module: 'respond', state: 'healthy' }] }).eligible).toBe(true);
    expect(responseEligibility({ ...ok, agentStatus: 'silent' }).reason).toMatch(/no active/);
    expect(responseEligibility({ ...ok, heartbeatReceivedAt: null }).reason).toMatch(/heartbeat/);
    expect(responseEligibility({ ...ok, heartbeatReceivedAt: at(-301_000) }).reason).toMatch(/old/);
    expect(responseEligibility({ ...ok, modules: [] }).reason).toMatch(/does not run/);
    expect(responseEligibility({ ...ok, modules: [{ module: 'respond', state: 'HEALTH_STATE_DEGRADED' }] }).reason).toMatch(/degraded/);
    expect(responseEligibility({ ...ok, supportedCommands: null }).reason).toMatch(/not declared/);
  });
});
