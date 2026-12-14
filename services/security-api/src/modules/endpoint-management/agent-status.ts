/**
 * Agent status of every endpoint, from the SecurityIQ agent's own records
 * (decision 13, 14 Dec 2026): `device_agent` (enrolment, version, revoked),
 * `agent_heartbeat` (last heartbeat, module health, isolation) and the
 * `endpoint` inventory row the agent's posture report keeps.
 *
 * One definition serves Endpoint Management, its reports and the Endpoint
 * Security counts, so two pages can never disagree about one device.
 *
 * Status, in precedence order:
 *   no_agent  an endpoint row with no enrolled SecurityIQ agent
 *   revoked   device_agent.status = 'revoked' (deliberate; outranks silence)
 *   offline   no heartbeat within the offline threshold (or never one)
 *   isolated  online, and isolated as the heartbeat reports it (with the
 *             agent-control fallback to the newest isolate/release command)
 *   outdated  online, below ENDPOINT_MIN_AGENT_VERSION (when configured)
 *   healthy   online, current
 *
 * Offline outranks outdated: an agent nobody can reach cannot be upgraded,
 * and "no telemetry" is the more urgent fact.
 */
import { ISOLATION_COLUMNS, LAST_ISOLATION_COMMAND_JOIN } from '../agent-control/wire/isolation';

export const AGENT_STATUSES = ['healthy', 'offline', 'outdated', 'revoked', 'isolated', 'no_agent'] as const;
export type AgentStatus = (typeof AGENT_STATUSES)[number];

/** Statuses in which the device's agent is not currently protecting it. */
export const UNPROTECTED_STATUSES: AgentStatus[] = ['offline', 'revoked', 'no_agent'];

export function isProtected(status: AgentStatus | string | null | undefined): boolean {
  return !!status && !(UNPROTECTED_STATUSES as string[]).includes(status);
}

export interface AgentStatusThresholds {
  /** No heartbeat for longer than this: offline. */
  offlineAfterMinutes: number;
  /** Agents below this dotted version are outdated; '' = not configured. */
  minimumAgentVersion: string;
  /** Set when ENDPOINT_MIN_AGENT_VERSION is present but not a dotted number. */
  minimumVersionInvalid: string | null;
}

export const DEFAULT_OFFLINE_AFTER_MINUTES = 10;
const VERSION_RE = /^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$/;

/** Read thresholds from configuration; an unusable minimum version is reported, never guessed. */
export function thresholdsFromEnv(env: Record<string, string | undefined> = process.env): AgentStatusThresholds {
  const minutes = Number(env.ENDPOINT_OFFLINE_AFTER_MINUTES);
  const raw = (env.ENDPOINT_MIN_AGENT_VERSION ?? '').trim().replace(/^v/i, '');
  const valid = raw === '' || VERSION_RE.test(raw);
  return {
    offlineAfterMinutes: Number.isFinite(minutes) && minutes > 0 ? minutes : DEFAULT_OFFLINE_AFTER_MINUTES,
    minimumAgentVersion: valid ? raw : '',
    minimumVersionInvalid: valid ? null : raw.slice(0, 64),
  };
}

/**
 * Compare two dotted version strings: <0, 0 or >0. Only the leading numeric
 * part counts (`1.4.0-rc1` is 1.4.0); missing parts are zero.
 */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => (String(v).replace(/^v/i, '').match(/^[0-9]+(\.[0-9]+)*/)?.[0] ?? '')
    .split('.').filter(Boolean).map((p) => parseInt(p, 10));
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

export interface AgentStatusFacts {
  hasAgent: boolean;
  revoked: boolean;
  heartbeatAt: Date | null;
  isolated: boolean;
  agentVersion: string | null;
}

/** The status of one device, in JavaScript (same precedence as AGENT_STATUS_SQL). */
export function agentStatus(f: AgentStatusFacts, t: AgentStatusThresholds, now = new Date()): AgentStatus {
  if (!f.hasAgent) return 'no_agent';
  if (f.revoked) return 'revoked';
  if (!f.heartbeatAt || now.getTime() - f.heartbeatAt.getTime() > t.offlineAfterMinutes * 60_000) return 'offline';
  if (f.isolated) return 'isolated';
  if (t.minimumAgentVersion && /^v?[0-9]/.test(f.agentVersion ?? '') && compareVersions(f.agentVersion!, t.minimumAgentVersion) < 0) return 'outdated';
  return 'healthy';
}

/** Why a device has its status, in one line, for the console. */
export function statusReason(status: AgentStatus, t: AgentStatusThresholds, version?: string | null): string {
  switch (status) {
    case 'no_agent': return 'No SecurityIQ agent is enrolled on this device. It is not protected, and its telemetry is absent, not clean.';
    case 'revoked': return 'The device\'s agent was revoked; it cannot connect or re-enrol.';
    case 'offline': return `No heartbeat within ${t.offlineAfterMinutes} minute(s). Treat sustained silence as a tamper signal, not only as an outage.`;
    case 'isolated': return 'Network isolation is in force; only the control plane is reachable.';
    case 'outdated': return `Agent version ${version ?? '?'} is below the required minimum ${t.minimumAgentVersion}.`;
    default: return 'The agent is connected and reporting.';
  }
}

/**
 * One row per device: every endpoint row and every enrolled agent, joined on
 * device_id. $1 tenant, $2 offline threshold in seconds (integer), $3 minimum
 * agent version ('' = not configured; validated by thresholdsFromEnv).
 *
 * Columns: device_id, hostname, platform, os_version, has_agent,
 * agent_version, agent_record_status, device_group, enrolled_at,
 * heartbeat_at, module_health, cpu_percent, rss_bytes, policy_version_applied,
 * isolated, isolation_source, isolated_since, isolation_method, endpoint
 * columns prefixed e_, and agent_status.
 */
export const AGENT_STATUS_CTE = `
  WITH ep AS (SELECT * FROM endpoint WHERE tenant_id = $1),
  ag AS (
    SELECT a.device_id, a.hostname, a.platform, a.agent_version, a.status, a.device_group, a.enrolled_at, a.key_backend,
           h.received_at AS heartbeat_at,${ISOLATION_COLUMNS},
           CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END AS module_health,
           h.cpu_percent, h.rss_bytes, h.policy_version_applied
      FROM device_agent a
      LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
      ${LAST_ISOLATION_COMMAND_JOIN}
     WHERE a.tenant_id = $1
  ),
  joined AS (
    SELECT coalesce(ep.device_id, ag.device_id) AS device_id,
           coalesce(ep.hostname, ag.hostname) AS hostname,
           coalesce(ep.platform, ag.platform) AS platform,
           ep.os_version, ep.device_class, ep.business_unit, ep.business_criticality, ep.ip_address,
           ep.owner_principal_id, ep.location_id, ep.primary_owner, ep.identity_confidence, ep.confidence_band,
           ep.identity_state, ep.last_seen_at, ep.device_id IS NOT NULL AS has_endpoint,
           ag.device_id IS NOT NULL AS has_agent,
           ag.agent_version, ag.status AS agent_record_status, ag.device_group, ag.enrolled_at, ag.key_backend,
           ag.heartbeat_at, coalesce(ag.isolated, false) AS isolated, ag.isolation_source, ag.isolated_since, ag.isolation_method,
           coalesce(ag.module_health, '[]'::jsonb) AS module_health, ag.cpu_percent, ag.rss_bytes, ag.policy_version_applied,
           (ag.heartbeat_at IS NOT NULL AND ag.heartbeat_at >= now() - make_interval(secs => $2::int)) AS online,
           ($3::text <> '' AND ag.agent_version ~ '^v?[0-9]'
             AND (string_to_array(substring(ltrim(ag.agent_version, 'vV') from '^[0-9]{1,9}(?:\\.[0-9]{1,9}){0,3}'), '.')::int[] || array_fill(0, ARRAY[4]))[1:4]
               < (string_to_array($3::text, '.')::int[] || array_fill(0, ARRAY[4]))[1:4]) AS below_minimum
      FROM ep FULL OUTER JOIN ag ON ag.device_id = ep.device_id
  ),
  fleet AS (
    SELECT joined.*,
           CASE WHEN NOT has_agent THEN 'no_agent'
                WHEN agent_record_status = 'revoked' THEN 'revoked'
                WHEN NOT online THEN 'offline'
                WHEN isolated THEN 'isolated'
                WHEN below_minimum THEN 'outdated'
                ELSE 'healthy' END AS agent_status,
           (SELECT count(*)::int FROM jsonb_array_elements(joined.module_health) m
             WHERE jsonb_typeof(m) = 'object'
               AND regexp_replace(lower(coalesce(m ->> 'state', '')), '^health_state_', '') NOT IN ('healthy', 'disabled', 'unsupported')) AS modules_not_healthy
      FROM joined
  )`;

/** Counts per agent status. $1–$3 as AGENT_STATUS_CTE. */
export const AGENT_STATUS_COUNTS_SQL = `${AGENT_STATUS_CTE}
  SELECT agent_status, count(*)::int AS count FROM fleet GROUP BY 1`;

export function statusParams(tenantId: string, t: AgentStatusThresholds): [string, number, string] {
  return [tenantId, Math.round(t.offlineAfterMinutes * 60), t.minimumAgentVersion];
}

/** Module health entries as stored, normalised (state without the HEALTH_STATE_ prefix). */
export function moduleHealth(raw: unknown): Array<{ module: string; state: string; detail: string; since: string | null }> {
  const list = typeof raw === 'string' ? safeJson(raw) : raw;
  if (!Array.isArray(list)) return [];
  return list.filter((m) => m && typeof m === 'object' && typeof m.module === 'string').map((m: any) => ({
    module: m.module,
    state: String(m.state ?? 'unknown').toLowerCase().replace(/^health_state_/, '') || 'unknown',
    detail: typeof m.detail === 'string' ? m.detail : '',
    since: typeof m.since === 'string' ? m.since : null,
  }));
}

function safeJson(s: string): unknown {
  try { return JSON.parse(s); } catch { return null; }
}
