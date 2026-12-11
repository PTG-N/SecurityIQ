/**
 * Device isolation: what the agent reports in its heartbeat, with a fallback
 * for agents that do not report it (docs/agent/WIRE.md "Heartbeat
 * isolation"; proposal local-stack-heartbeat-isolated.md).
 *
 * - The agent's `heartbeat.isolation { isolated, since?, method? }` comes
 *   from respond's persisted isolation record: true exactly while an
 *   ISOLATE_ENDPOINT is in force and not released (re-asserted at agent
 *   start). It is stored on agent_heartbeat (`isolation_reported`,
 *   `isolated`, `isolated_since`, `isolation_method`).
 * - Without a report (older agents; respond not started), the device counts
 *   as isolated when its newest SUCCEEDED isolate / release command is an
 *   ISOLATE_ENDPOINT (`isolation_source: 'commands'`).
 *
 * The same expressions serve the device list, the overview count, one
 * device and the revoke warning. Dependency-free (self-check).
 */

export const ISOLATION_METHODS = ['wfp', 'netsh', 'nft', 'pf'] as const;
export type IsolationMethod = (typeof ISOLATION_METHODS)[number];
export type IsolationSource = 'heartbeat' | 'commands';

export interface ReportedIsolation {
  reported: boolean;
  isolated: boolean;
  since: Date | null;
  method: IsolationMethod | null;
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Parse one heartbeat's isolation. `isolation` (an object) is the report;
 * without it only the legacy `isolated` flag is kept and `reported` is
 * false. An unknown method or an unparsable time is dropped, never guessed.
 */
export function parseHeartbeatIsolation(hb: Record<string, any>): ReportedIsolation {
  const iso = hb?.isolation;
  if (!isObj(iso)) return { reported: false, isolated: hb?.isolated === true, since: null, method: null };
  const isolated = iso.isolated === true;
  const t = typeof iso.since === 'string' ? Date.parse(iso.since) : NaN;
  const method = typeof iso.method === 'string' && (ISOLATION_METHODS as readonly string[]).includes(iso.method)
    ? iso.method as IsolationMethod : null;
  return { reported: true, isolated, since: isolated && Number.isFinite(t) ? new Date(t) : null, method: isolated ? method : null };
}

/**
 * The newest succeeded isolate / release command of device `a` (columns
 * a.tenant_id, a.device_id), as `lc`. Served by agent_command_isolation_ix.
 */
export const LAST_ISOLATION_COMMAND_JOIN = `
      LEFT JOIN LATERAL (
        SELECT c.type, c.finished_at FROM agent_command c
         WHERE c.tenant_id = a.tenant_id AND c.device_id = a.device_id AND c.status = 'succeeded'
           AND c.type IN ('ISOLATE_ENDPOINT', 'RELEASE_ISOLATION') AND c.finished_at IS NOT NULL
         ORDER BY c.finished_at DESC, c.issued_at DESC LIMIT 1
      ) lc ON true`;

/** Columns isolated, isolation_source, isolated_since, isolation_method from `h` (agent_heartbeat) and `lc`. */
export const ISOLATION_COLUMNS = `
           CASE WHEN coalesce(h.isolation_reported, false) THEN h.isolated
                ELSE coalesce(h.isolated, false) OR coalesce(lc.type = 'ISOLATE_ENDPOINT', false) END AS isolated,
           CASE WHEN coalesce(h.isolation_reported, false) THEN 'heartbeat'
                WHEN lc.type IS NOT NULL THEN 'commands' END AS isolation_source,
           CASE WHEN coalesce(h.isolation_reported, false) THEN h.isolated_since
                WHEN lc.type = 'ISOLATE_ENDPOINT' THEN lc.finished_at END AS isolated_since,
           CASE WHEN coalesce(h.isolation_reported, false) THEN h.isolation_method END AS isolation_method`;

/** One device's isolation. $1 tenant, $2 device. No row for an unknown device. */
export const DEVICE_ISOLATION_SQL = `
  SELECT ${ISOLATION_COLUMNS}
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    ${LAST_ISOLATION_COMMAND_JOIN}
   WHERE a.tenant_id = $1 AND a.device_id = $2`;

export interface DeviceIsolation {
  isolated: boolean;
  source: IsolationSource | null;
  since: string | null;
  method: IsolationMethod | null;
}

/** The API shape of a row carrying ISOLATION_COLUMNS. */
export function isolationView(r: Record<string, any> | undefined | null): DeviceIsolation {
  const since = r?.isolated_since;
  const method = typeof r?.isolation_method === 'string' && (ISOLATION_METHODS as readonly string[]).includes(r.isolation_method)
    ? r.isolation_method as IsolationMethod : null;
  return {
    isolated: r?.isolated === true,
    source: r?.isolation_source === 'heartbeat' || r?.isolation_source === 'commands' ? r.isolation_source : null,
    since: since instanceof Date ? since.toISOString() : typeof since === 'string' ? since : null,
    method,
  };
}
