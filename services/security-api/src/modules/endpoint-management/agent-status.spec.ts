import {
  AGENT_STATUS_CTE, AgentStatusFacts, DEFAULT_OFFLINE_AFTER_MINUTES, agentStatus, compareVersions,
  isProtected, moduleHealth, statusParams, statusReason, thresholdsFromEnv,
} from './agent-status';

const NOW = new Date('2026-12-14T12:00:00Z');
const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000);
const T = thresholdsFromEnv({});

function facts(over: Partial<AgentStatusFacts> = {}): AgentStatusFacts {
  return { hasAgent: true, revoked: false, heartbeatAt: minutesAgo(1), isolated: false, agentVersion: '1.4.0', ...over };
}

describe('agent status comes from the SecurityIQ agent records only', () => {
  it('a device with an enrolled agent and a recent heartbeat is healthy, not "no agent"', () => {
    expect(agentStatus(facts(), T, NOW)).toBe('healthy');
  });

  it('a device without an enrolled agent is no_agent and never protected', () => {
    expect(agentStatus(facts({ hasAgent: false }), T, NOW)).toBe('no_agent');
    expect(isProtected('no_agent')).toBe(false);
  });

  it('revoked outranks silence', () => {
    expect(agentStatus(facts({ revoked: true, heartbeatAt: null }), T, NOW)).toBe('revoked');
  });

  it('no heartbeat within the threshold is offline; never a heartbeat is offline too', () => {
    expect(agentStatus(facts({ heartbeatAt: minutesAgo(DEFAULT_OFFLINE_AFTER_MINUTES + 1) }), T, NOW)).toBe('offline');
    expect(agentStatus(facts({ heartbeatAt: null }), T, NOW)).toBe('offline');
    expect(isProtected('offline')).toBe(false);
  });

  it('offline outranks isolated and outdated', () => {
    const t = thresholdsFromEnv({ ENDPOINT_MIN_AGENT_VERSION: '2.0.0' });
    expect(agentStatus(facts({ heartbeatAt: null, isolated: true, agentVersion: '1.0.0' }), t, NOW)).toBe('offline');
  });

  it('an online isolated agent is isolated (and still protected)', () => {
    expect(agentStatus(facts({ isolated: true }), T, NOW)).toBe('isolated');
    expect(isProtected('isolated')).toBe(true);
  });

  it('outdated only when a minimum version is configured', () => {
    expect(agentStatus(facts({ agentVersion: '0.1.0' }), T, NOW)).toBe('healthy');
    const t = thresholdsFromEnv({ ENDPOINT_MIN_AGENT_VERSION: '1.5' });
    expect(agentStatus(facts({ agentVersion: '1.4.9' }), t, NOW)).toBe('outdated');
    expect(agentStatus(facts({ agentVersion: '1.5.0' }), t, NOW)).toBe('healthy');
    expect(agentStatus(facts({ agentVersion: 'dev' }), t, NOW)).toBe('healthy');
  });
});

describe('thresholds', () => {
  it('defaults the offline threshold and leaves the version check off', () => {
    expect(T.offlineAfterMinutes).toBe(DEFAULT_OFFLINE_AFTER_MINUTES);
    expect(T.minimumAgentVersion).toBe('');
    expect(T.minimumVersionInvalid).toBeNull();
  });

  it('reports an unusable minimum version instead of guessing', () => {
    const t = thresholdsFromEnv({ ENDPOINT_MIN_AGENT_VERSION: "1.0'; DROP" });
    expect(t.minimumAgentVersion).toBe('');
    expect(t.minimumVersionInvalid).toContain('1.0');
  });

  it('passes the threshold to SQL in whole seconds', () => {
    expect(statusParams('t', thresholdsFromEnv({ ENDPOINT_OFFLINE_AFTER_MINUTES: '15', ENDPOINT_MIN_AGENT_VERSION: 'v1.2' })))
      .toEqual(['t', 900, '1.2']);
  });
});

describe('versions', () => {
  it('compares dotted versions numerically and ignores suffixes', () => {
    expect(compareVersions('1.10.0', '1.9.9')).toBe(1);
    expect(compareVersions('1.2', '1.2.0')).toBe(0);
    expect(compareVersions('1.4.0-rc1', '1.4.0')).toBe(0);
    expect(compareVersions('v0.9', '1.0')).toBe(-1);
  });
});

describe('SQL and helpers', () => {
  it('reads only the agent tables and the endpoint inventory', () => {
    expect(AGENT_STATUS_CTE).toMatch(/FROM device_agent a/);
    expect(AGENT_STATUS_CTE).toMatch(/agent_heartbeat h/);
    expect(AGENT_STATUS_CTE).not.toMatch(/wazuh/i);
  });

  it('normalises module health states', () => {
    expect(moduleHealth([{ module: 'respond', state: 'HEALTH_STATE_HEALTHY' }, { nope: 1 }]))
      .toEqual([{ module: 'respond', state: 'healthy', detail: '', since: null }]);
    expect(moduleHealth('not json')).toEqual([]);
  });

  it('explains every status without naming another product', () => {
    for (const s of ['healthy', 'offline', 'outdated', 'revoked', 'isolated', 'no_agent'] as const) {
      expect(statusReason(s, T, '1.0')).not.toMatch(/wazuh/i);
    }
  });
});
