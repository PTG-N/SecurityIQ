import {
  AgentObservation, DEFAULT_THRESHOLDS, compareVersions, deriveLifecycle,
  isProtected, thresholdsFromEnv,
} from './agent-lifecycle';

const NOW = new Date('2026-08-24T12:00:00Z');
const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000);

function obs(overrides: Partial<AgentObservation> = {}): AgentObservation {
  return {
    wazuhAgentId: '7',
    wazuhStatus: 'active',
    wazuhVersion: '4.9.2',
    lastKeepalive: minutesAgo(2),
    ...overrides,
  };
}

describe('an endpoint with no agent is unmanaged, not healthy', () => {
  it('reports no lifecycle state at all rather than inventing one', () => {
    const v = deriveLifecycle({ wazuhAgentId: null }, DEFAULT_THRESHOLDS, NOW);
    expect(v.state).toBeNull();
    expect(v.managementState).toBe('unmanaged');
    expect(v.unmanaged).toBe(true);
  });

  it('is never counted as protected', () => {
    expect(isProtected(null)).toBe(false);
  });
});

describe('lifecycle precedence', () => {
  it('puts a retired endpoint in DECOMMISSIONED above everything else', () => {
    const v = deriveLifecycle(
      obs({ identityState: 'retired', securityIqAgentStatus: 'revoked', wazuhStatus: 'disconnected' }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('DECOMMISSIONED');
  });

  it('ranks a revoked key as DISABLED above silence, because we know why it is silent', () => {
    const v = deriveLifecycle(
      obs({ securityIqAgentStatus: 'revoked', lastKeepalive: minutesAgo(9999) }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('DISABLED');
  });

  it('treats never_connected as ENROLL, an installation problem', () => {
    const v = deriveLifecycle(
      obs({ wazuhStatus: 'never_connected', lastKeepalive: null }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('ENROLL');
    expect(v.reason).toMatch(/installation problem/);
  });

  it('ranks OFFLINE above UPGRADE_REQUIRED — an unreachable agent cannot be upgraded', () => {
    const v = deriveLifecycle(
      obs({ wazuhVersion: '3.0.0', lastKeepalive: minutesAgo(500) }),
      { offlineAfterMinutes: 30, minimumWazuhVersion: '4.9.0' }, NOW,
    );
    expect(v.state).toBe('OFFLINE');
  });

  it('reports UPGRADE_REQUIRED for an agent that is reporting but outdated', () => {
    const v = deriveLifecycle(
      obs({ wazuhVersion: '4.3.1' }),
      { offlineAfterMinutes: 30, minimumWazuhVersion: '4.9.0' }, NOW,
    );
    expect(v.state).toBe('UPGRADE_REQUIRED');
    expect(v.reason).toMatch(/4\.3\.1.*below.*4\.9\.0/);
  });

  it('reports ACTIVE for a current, reporting agent', () => {
    const v = deriveLifecycle(obs(), { offlineAfterMinutes: 30, minimumWazuhVersion: '4.9.0' }, NOW);
    expect(v.state).toBe('ACTIVE');
    expect(v.managementState).toBe('managed');
    expect(isProtected(v.state)).toBe(true);
  });
});

describe('offline detection does not depend on a single signal', () => {
  it("believes Wazuh's own disconnected status", () => {
    const v = deriveLifecycle(
      obs({ wazuhStatus: 'disconnected', lastKeepalive: minutesAgo(1) }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('OFFLINE');
  });

  it('also goes offline on elapsed silence when the status still claims active', () => {
    // A manager that stopped updating its status field would otherwise leave
    // the whole fleet reading ACTIVE forever.
    const v = deriveLifecycle(
      obs({ wazuhStatus: 'active', lastKeepalive: minutesAgo(120) }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('OFFLINE');
    expect(v.reason).toMatch(/No heartbeat for 120 minute/);
  });

  it('does not assert health from an absence of any heartbeat', () => {
    const v = deriveLifecycle(
      obs({ lastKeepalive: null, wazuhStatus: 'active' }),
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('OFFLINE');
    expect(v.reason).toMatch(/No heartbeat has ever been recorded/);
  });

  it('treats a silent SecurityIQ agent as a tamper signal', () => {
    const v = deriveLifecycle(
      { wazuhAgentId: null, securityIqAgentStatus: 'silent', securityIqLastHeartbeat: minutesAgo(5) },
      DEFAULT_THRESHOLDS, NOW,
    );
    expect(v.state).toBe('OFFLINE');
    expect(v.reason).toMatch(/tamper signal/);
  });

  it('respects a configured threshold rather than a hard-coded one', () => {
    const within = deriveLifecycle(
      obs({ lastKeepalive: minutesAgo(45) }),
      { offlineAfterMinutes: 60, minimumWazuhVersion: '' }, NOW,
    );
    expect(within.state).toBe('ACTIVE');
  });
});

describe('version comparison', () => {
  it('orders dotted versions numerically, not lexically', () => {
    expect(compareVersions('4.10.0', '4.9.0')).toBeGreaterThan(0);
    expect(compareVersions('4.9.0', '4.10.0')).toBeLessThan(0);
    expect(compareVersions('4.9.2', '4.9.2')).toBe(0);
  });

  it('tolerates a v prefix and differing segment counts', () => {
    expect(compareVersions('v4.9', '4.9.0')).toBe(0);
    expect(compareVersions('4.9.1', '4.9')).toBeGreaterThan(0);
  });

  it('does not make a pre-release build look outdated', () => {
    // 4.9.2-rc1 must not compare below 4.9.2 in a way that flags the fleet.
    expect(compareVersions('4.9.2-rc1', '4.9.2')).toBe(0);
  });

  it('never throws on a version string it cannot parse', () => {
    expect(() => compareVersions('not-a-version', '4.9.0')).not.toThrow();
  });
});

describe('version compliance is off unless configured', () => {
  it('does not flag any agent as outdated when no minimum is set', () => {
    const v = deriveLifecycle(obs({ wazuhVersion: '1.0.0' }), DEFAULT_THRESHOLDS, NOW);
    expect(v.state).toBe('ACTIVE');
  });

  it('reads thresholds from configuration and falls back to the documented defaults', () => {
    expect(thresholdsFromEnv({})).toEqual(DEFAULT_THRESHOLDS);
    expect(thresholdsFromEnv({ ENDPOINT_OFFLINE_AFTER_MINUTES: '15' }).offlineAfterMinutes).toBe(15);
    expect(thresholdsFromEnv({ ENDPOINT_MIN_AGENT_VERSION: '4.9.0' }).minimumWazuhVersion).toBe('4.9.0');
  });

  it('ignores a nonsensical threshold rather than treating everything as offline', () => {
    for (const bad of ['0', '-5', 'soon', '']) {
      expect(thresholdsFromEnv({ ENDPOINT_OFFLINE_AFTER_MINUTES: bad }).offlineAfterMinutes)
        .toBe(DEFAULT_THRESHOLDS.offlineAfterMinutes);
    }
  });
});
