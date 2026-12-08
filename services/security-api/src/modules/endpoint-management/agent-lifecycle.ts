import { AgentLifecycleState, ManagementState } from '../../entities';

/**
 * Agent lifecycle derivation (§6).
 *
 * ── WHY THIS IS A PURE FUNCTION ──────────────────────────────────────────────
 * Lifecycle state is DERIVED from what the fleet reports, never hand-set. A
 * state an operator can type is a state that drifts from the thing it
 * describes: someone marks an agent DISABLED, the agent quietly starts
 * reporting again, and the console keeps saying DISABLED for a year.
 *
 * Keeping it a pure function over observed facts means the console cannot
 * disagree with the fleet, and means the precedence rules below are testable
 * without a database, a Wazuh manager, or a clock.
 */

export interface AgentObservation {
  /** Wazuh agent id, when this endpoint has one. */
  wazuhAgentId?: string | null;
  /** Wazuh's own status string: active | disconnected | never_connected | pending. */
  wazuhStatus?: string | null;
  wazuhVersion?: string | null;
  lastKeepalive?: Date | null;
  /** SecurityIQ Go agent, where one is enrolled. */
  securityIqAgentStatus?: 'active' | 'silent' | 'revoked' | null;
  securityIqLastHeartbeat?: Date | null;
  /** Set when the endpoint has been retired in SecurityIQ. */
  identityState?: string | null;
}

export interface LifecycleThresholds {
  /** Beyond this, an agent that claims to be active is treated as offline. */
  offlineAfterMinutes: number;
  /** Agents below this version are UPGRADE_REQUIRED. Empty disables the check. */
  minimumWazuhVersion: string;
}

export const DEFAULT_THRESHOLDS: LifecycleThresholds = {
  // Wazuh's default agent notify time is 10 minutes. Three missed notifications
  // is a real gap rather than one slow network moment.
  offlineAfterMinutes: 30,
  minimumWazuhVersion: '',
};

export interface LifecycleVerdict {
  state: AgentLifecycleState | null;
  managementState: ManagementState;
  /** Why this verdict was reached, in one line, for the UI and the audit trail. */
  reason: string;
  /** True when the endpoint carries no agent of any kind. */
  unmanaged: boolean;
}

/**
 * Compare two dotted version strings.
 *
 * Returns <0, 0 or >0. Non-numeric segments compare as 0 rather than throwing —
 * a build suffix like `4.9.2-rc1` must not make the whole fleet look outdated.
 */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) =>
    String(v).replace(/^v/i, '').split(/[.\-+]/).map((p) => {
      const n = parseInt(p, 10);
      return Number.isNaN(n) ? 0 : n;
    });
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Derive lifecycle and management state from one observation.
 *
 * ── PRECEDENCE, AND WHY IT IS THIS ORDER ─────────────────────────────────────
 *   DECOMMISSIONED  the endpoint is retired; nothing else about it matters
 *   DISABLED        the agent key was revoked — deliberate, and it outranks
 *                   silence, because we know why it is silent
 *   ENROLL          registered but has never once connected; this is an
 *                   installation problem, not a connectivity problem
 *   OFFLINE         we are not receiving data. Ranked ABOVE UPGRADE_REQUIRED
 *                   because an agent you cannot reach cannot be upgraded, and
 *                   because "no telemetry" is the more urgent fact
 *   UPGRADE_REQUIRED reporting normally, but below the minimum version
 *   ACTIVE          reporting, current
 */
export function deriveLifecycle(
  obs: AgentObservation,
  thresholds: LifecycleThresholds = DEFAULT_THRESHOLDS,
  now: Date = new Date(),
): LifecycleVerdict {
  const hasWazuh = !!obs.wazuhAgentId;
  const hasSecurityIq = !!obs.securityIqAgentStatus;

  if (!hasWazuh && !hasSecurityIq) {
    return {
      state: null,
      managementState: 'unmanaged',
      reason: 'No security agent is enrolled on this device.',
      unmanaged: true,
    };
  }

  if (obs.identityState === 'retired') {
    return {
      state: 'DECOMMISSIONED',
      managementState: 'decommissioned',
      reason: 'The endpoint is retired in SecurityIQ.',
      unmanaged: false,
    };
  }

  if (obs.securityIqAgentStatus === 'revoked') {
    return {
      state: 'DISABLED',
      managementState: 'managed',
      reason: 'The SecurityIQ agent key has been revoked.',
      unmanaged: false,
    };
  }

  const wazuhStatus = String(obs.wazuhStatus ?? '').toLowerCase();

  if (hasWazuh && wazuhStatus === 'never_connected') {
    return {
      state: 'ENROLL',
      managementState: 'managed',
      reason: 'The Wazuh agent is registered but has never connected. This is an installation problem, not a connectivity one.',
      unmanaged: false,
    };
  }

  const keepalive = obs.lastKeepalive ?? obs.securityIqLastHeartbeat ?? null;
  const staleMs = thresholds.offlineAfterMinutes * 60_000;
  const silentFor = keepalive ? now.getTime() - keepalive.getTime() : null;

  // Two independent ways to be offline: Wazuh says so, or nobody has heard
  // anything for longer than the threshold. Trusting only the status string
  // would miss a manager that stopped updating it.
  if (hasWazuh && wazuhStatus === 'disconnected') {
    return {
      state: 'OFFLINE',
      managementState: 'managed',
      reason: 'Wazuh reports the agent as disconnected.',
      unmanaged: false,
    };
  }
  if (obs.securityIqAgentStatus === 'silent' && !hasWazuh) {
    return {
      state: 'OFFLINE',
      managementState: 'managed',
      reason: 'The SecurityIQ agent has gone silent. Treat agent silence as a tamper signal, not an outage.',
      unmanaged: false,
    };
  }
  if (silentFor !== null && silentFor > staleMs) {
    const minutes = Math.round(silentFor / 60_000);
    return {
      state: 'OFFLINE',
      managementState: 'managed',
      reason: `No heartbeat for ${minutes} minute(s); the threshold is ${thresholds.offlineAfterMinutes}.`,
      unmanaged: false,
    };
  }
  if (keepalive === null) {
    // Enrolled, not marked never_connected, and yet nothing has ever been
    // heard. Reporting ACTIVE here would be asserting health from an absence.
    return {
      state: 'OFFLINE',
      managementState: 'managed',
      reason: 'No heartbeat has ever been recorded for this agent.',
      unmanaged: false,
    };
  }

  if (
    thresholds.minimumWazuhVersion &&
    obs.wazuhVersion &&
    compareVersions(obs.wazuhVersion, thresholds.minimumWazuhVersion) < 0
  ) {
    return {
      state: 'UPGRADE_REQUIRED',
      managementState: 'managed',
      reason: `Agent version ${obs.wazuhVersion} is below the required minimum ${thresholds.minimumWazuhVersion}.`,
      unmanaged: false,
    };
  }

  return {
    state: 'ACTIVE',
    managementState: 'managed',
    reason: 'The agent is connected and reporting.',
    unmanaged: false,
  };
}

/** Lifecycle states that mean "this endpoint is not currently protected". */
export const UNPROTECTED_STATES: AgentLifecycleState[] = [
  'ENROLL', 'OFFLINE', 'DISABLED', 'DECOMMISSIONED',
];

export function isProtected(state: AgentLifecycleState | null): boolean {
  return state !== null && !UNPROTECTED_STATES.includes(state);
}

/** Read thresholds from configuration, falling back to the documented defaults. */
export function thresholdsFromEnv(
  env: Record<string, string | undefined> = process.env,
): LifecycleThresholds {
  const minutes = Number(env.ENDPOINT_OFFLINE_AFTER_MINUTES);
  return {
    offlineAfterMinutes:
      Number.isFinite(minutes) && minutes > 0 ? minutes : DEFAULT_THRESHOLDS.offlineAfterMinutes,
    minimumWazuhVersion: env.ENDPOINT_MIN_AGENT_VERSION ?? DEFAULT_THRESHOLDS.minimumWazuhVersion,
  };
}
