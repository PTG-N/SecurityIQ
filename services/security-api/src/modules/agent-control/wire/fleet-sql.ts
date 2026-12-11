/**
 * Read-only SQL for the console's "Agent Fleet" section (decision 12):
 * fleet overview, device list, policies by group, releases, software
 * catalogue and key-rotation devices. Every statement takes the tenant as $1
 * and runs inside the tenant transaction (RLS applies as well). Values are
 * parameters; nothing a caller sends is spliced into SQL text.
 *
 * Dependency-free (for the self-check and the Postgres check).
 */
import { ISOLATION_COLUMNS, LAST_ISOLATION_COMMAND_JOIN, isolationView } from './isolation';

/**
 * Device states, one definition for every view (docs/agent/proposals/
 * console-missing-apis.md):
 * - `revoked`: device_agent.status = 'revoked' (no other state is reported);
 * - `online`: not revoked, not silent, heartbeat within $2 seconds
 *   (AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS: the age past which a response
 *   action is refused);
 * - `stale`: not revoked and not online;
 * - `isolated`: the agent's heartbeat isolation report says isolated; for an
 *   agent that sends no report, its newest succeeded ISOLATE_ENDPOINT /
 *   RELEASE_ISOLATION is an isolate (wire/isolation.ts; with online or stale);
 * - `reenrolment_needed`: flagged by a command-key rotation (SR-22).
 */
export const DEVICE_STATES = ['online', 'stale', 'isolated', 'revoked', 'reenrolment_needed'] as const;

/**
 * One row per enrolled device. $1 tenant, $2 stale-after seconds (integer),
 * $3 the tenant's current command-key SHA-256 ('' when unknown):
 * `reports_current_key` is NULL when the device never reported a key or the
 * current key is unknown. `key_pending`: an active rotation exists and the
 * device does not report its new key.
 */
export const FLEET_DEVICES_CTE = `
  WITH rot AS (
    SELECT new_key_sha256 FROM agent_command_key_rotation WHERE tenant_id = $1 AND state = 'active' LIMIT 1
  ), dev AS (
    SELECT a.device_id, a.hostname, a.platform, a.agent_version, a.key_backend, a.status, a.device_group,
           a.enrolled_at, a.last_heartbeat_at, e.os_version,
           h.received_at AS heartbeat_at,${ISOLATION_COLUMNS},
           CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END AS module_health,
           h.policy_version_applied, h.cpu_percent, h.rss_bytes, h.spool_depth,
           k.reported_sha256, coalesce(k.needs_reenrolment, false) AS needs_reenrolment,
           (a.status NOT IN ('revoked', 'silent') AND h.received_at IS NOT NULL
             AND h.received_at >= now() - make_interval(secs => $2::int)) AS online,
           CASE WHEN k.reported_sha256 IS NULL OR $3::text = '' THEN NULL ELSE k.reported_sha256 = $3::text END AS reports_current_key,
           (EXISTS (SELECT 1 FROM rot) AND k.reported_sha256 IS DISTINCT FROM (SELECT new_key_sha256 FROM rot)) AS key_pending
      FROM device_agent a
      LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
      LEFT JOIN agent_device_command_key k ON k.tenant_id = a.tenant_id AND k.device_id = a.device_id
      LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
      ${LAST_ISOLATION_COMMAND_JOIN}
     WHERE a.tenant_id = $1
  )`;

/** Counts per state (a device is online or stale, and may also be isolated / reenrolment_needed). $1–$3 as the CTE. */
export const FLEET_COUNTS_SQL = `${FLEET_DEVICES_CTE}
  SELECT count(*)::int AS total,
         count(*) FILTER (WHERE status <> 'revoked' AND online)::int AS online,
         count(*) FILTER (WHERE status <> 'revoked' AND NOT online)::int AS stale,
         count(*) FILTER (WHERE status <> 'revoked' AND isolated)::int AS isolated,
         count(*) FILTER (WHERE status = 'revoked')::int AS revoked,
         count(*) FILTER (WHERE status <> 'revoked' AND needs_reenrolment)::int AS reenrolment_needed
    FROM dev`;

/** Per module and state, over non-revoked devices' latest heartbeat. $1–$3 as the CTE. */
export const FLEET_MODULE_HEALTH_SQL = `${FLEET_DEVICES_CTE}
  SELECT m ->> 'module' AS module,
         regexp_replace(lower(coalesce(m ->> 'state', '')), '^health_state_', '') AS state,
         count(*)::int AS devices
    FROM dev, jsonb_array_elements(dev.module_health) m
   WHERE dev.status <> 'revoked' AND jsonb_typeof(m) = 'object' AND m ->> 'module' IS NOT NULL
   GROUP BY 1, 2 ORDER BY 1, 2`;

/** Agent versions in use (non-revoked). $1 tenant. Sorted highest first by the service. */
export const FLEET_VERSIONS_SQL = `
  SELECT agent_version AS version, count(*)::int AS devices
    FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked'
   GROUP BY 1 LIMIT 500`;

/** Automatic quarantines in the last 24 hours, by outcome. $1 tenant. */
export const FLEET_AUTO_QUARANTINE_24H_SQL = `
  SELECT outcome, count(*)::int AS n FROM agent_auto_quarantine
   WHERE tenant_id = $1 AND occurred_at >= now() - interval '24 hours' GROUP BY 1`;

/**
 * Outcomes the detecting module reported in the last 24 hours
 * (`detection` events, `raw_event.auto_quarantine.status`: quarantined,
 * failed, changed, skipped, rate_limited; CONTRACTS.md "prevent"). The
 * skipped and rate-limited ones produce no response_action. $1 tenant.
 */
export const FLEET_AUTO_QUARANTINE_DETECTIONS_24H_SQL = `
  SELECT raw_event -> 'auto_quarantine' ->> 'status' AS status, count(*)::int AS n
    FROM security_event
   WHERE tenant_id = $1 AND source = 'AGENT' AND event_type = 'detection'
     AND occurred_at >= now() - interval '24 hours'
     AND jsonb_typeof(raw_event -> 'auto_quarantine') = 'object'
   GROUP BY 1`;

/**
 * The device list. $1–$3 as the CTE, $4 search ('' = none; hostname or
 * device id, case-insensitive), $5 state ('' = any), $6 device group
 * ('' = any; exact), $7 limit, $8 offset. Ordered by hostname, device id.
 */
export const DEVICE_LIST_SQL = `${FLEET_DEVICES_CTE}
  SELECT dev.*, count(*) OVER () AS total
    FROM dev
   WHERE ($4::text = '' OR strpos(lower(hostname), lower($4::text)) > 0 OR strpos(lower(device_id), lower($4::text)) > 0)
     AND ($5::text = ''
          OR ($5::text = 'revoked' AND status = 'revoked')
          OR ($5::text = 'online' AND status <> 'revoked' AND online)
          OR ($5::text = 'stale' AND status <> 'revoked' AND NOT online)
          OR ($5::text = 'isolated' AND status <> 'revoked' AND isolated)
          OR ($5::text = 'reenrolment_needed' AND status <> 'revoked' AND needs_reenrolment))
     AND ($6::text = '' OR device_group = $6::text)
   ORDER BY hostname, device_id
   LIMIT $7 OFFSET $8`;

/** One device. $1–$3 as the CTE, $4 device. */
export const FLEET_DEVICE_SQL = `${FLEET_DEVICES_CTE} SELECT * FROM dev WHERE device_id = $4`;

/**
 * Devices that do not report the ACTIVE rotation's new key (pending, or
 * flagged for re-enrolment), non-revoked. $1 tenant, $2 limit, $3 offset.
 */
export const ROTATION_PENDING_DEVICES_SQL = `
  WITH rot AS (
    SELECT new_key_sha256 FROM agent_command_key_rotation WHERE tenant_id = $1 AND state = 'active' LIMIT 1
  )
  SELECT a.device_id, a.hostname, k.reported_sha256, h.received_at AS last_heartbeat_at,
         coalesce(k.needs_reenrolment, false) AS needs_reenrolment, count(*) OVER () AS total
    FROM device_agent a
    JOIN rot ON true
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    LEFT JOIN agent_device_command_key k ON k.tenant_id = a.tenant_id AND k.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status <> 'revoked' AND k.reported_sha256 IS DISTINCT FROM rot.new_key_sha256
   ORDER BY coalesce(k.needs_reenrolment, false) DESC, a.hostname, a.device_id
   LIMIT $2 OFFSET $3`;

/** A policy by version, with its section contents. $1 tenant, $2 version. */
export const POLICY_BY_VERSION_SQL = `
  SELECT version, device_group, sections, created_by, created_at FROM agent_policy
   WHERE tenant_id = $1 AND version = $2::bigint`;

/** Policies paged, optionally one group ('' = all, '-' = tenant default only). $1 tenant, $2 group, $3 limit, $4 offset. */
export const POLICIES_PAGED_SQL = `
  SELECT version, device_group, sections, created_by, created_at, count(*) OVER () AS total
    FROM agent_policy
   WHERE tenant_id = $1 AND ($2::text = '' OR ($2::text = '-' AND device_group IS NULL) OR device_group = $2::text)
   ORDER BY version DESC LIMIT $3 OFFSET $4`;

/** Devices whose target is each group's policy (null = the default). $1 tenant. */
export const POLICY_GROUP_TARGETS_SQL = `
  SELECT g.device_group, g.latest_version::text AS latest_version,
         (SELECT count(*) FROM device_agent a WHERE a.tenant_id = $1 AND a.status <> 'revoked'
            AND (a.device_group IS NOT DISTINCT FROM g.device_group
                 OR (g.device_group IS NULL AND a.device_group IS NOT NULL
                     AND NOT EXISTS (SELECT 1 FROM agent_policy p2 WHERE p2.tenant_id = $1 AND p2.device_group = a.device_group))))::int AS devices
    FROM (SELECT device_group, max(version) AS latest_version FROM agent_policy WHERE tenant_id = $1 GROUP BY device_group) g
   ORDER BY g.device_group NULLS FIRST`;

/** Every release of the tenant, newest first, optionally one kind. $1 tenant, $2 kind ('' = all), $3 limit. */
export const RELEASES_SQL = `
  SELECT kind, version, platform, arch, sha256, size, published_by, published_at
    FROM agent_artifact_release
   WHERE tenant_id = $1 AND ($2::text = '' OR kind = $2::text)
   ORDER BY published_at DESC, kind, version_key DESC, platform, arch
   LIMIT $3`;

/** The tenant's software catalogue (SR-08: its own packages). $1 tenant, $2 limit. */
export const SOFTWARE_PACKAGES_SQL = `
  SELECT software_id, platform, arch, format, sha256, size, product, msi_product_code, published_by, published_at
    FROM agent_software_package
   WHERE tenant_id = $1
   ORDER BY software_id, platform, arch
   LIMIT $2`;

/** response_action.action_key for command rows. $1 tenant, $2 uuid[]. */
export const RESPONSE_ACTION_KEYS_SQL = `
  SELECT id, action_key FROM response_action WHERE tenant_id = $1 AND id = ANY($2::uuid[])`;

/** The newest commands of one device with their results. $1 tenant, $2 device, $3 limit. */
export const RECENT_COMMANDS_SQL = `
  SELECT id, type, params, status, result, issued_by, issued_at, delivered_at, finished_at, response_action_id
    FROM agent_command WHERE tenant_id = $1 AND device_id = $2
   ORDER BY issued_at DESC LIMIT $3`;

// ── Input parsing (query strings) ──────────────────────────────────────────

export class FleetQueryError extends Error {}

export function pageParams(limit: unknown, offset: unknown, max = 200, def = 50): { limit: number; offset: number } {
  const l = limit === undefined || limit === '' ? def : Number(limit);
  const o = offset === undefined || offset === '' ? 0 : Number(offset);
  if (!Number.isInteger(l) || l < 1 || l > max) throw new FleetQueryError(`limit must be an integer from 1 to ${max}.`);
  if (!Number.isInteger(o) || o < 0 || o > 1_000_000) throw new FleetQueryError('offset must be a non-negative integer.');
  return { limit: l, offset: o };
}

/** '' when absent; the value when it is one of `allowed`; otherwise an error naming the parameter. */
export function oneOf(name: string, v: unknown, allowed: readonly string[]): string {
  if (v === undefined || v === null || v === '') return '';
  if (typeof v !== 'string' || !allowed.includes(v)) throw new FleetQueryError(`${name} must be one of ${allowed.join(', ')}.`);
  return v;
}

/** Free-text search: trimmed, at most `max` characters, no control characters. */
export function searchParam(v: unknown, name = 'q', max = 200): string {
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') throw new FleetQueryError(`${name} must be text.`);
  const s = v.trim();
  if (s.length > max || /[\x00-\x1f\x7f]/.test(s)) throw new FleetQueryError(`${name} must be at most ${max} printable characters.`);
  return s;
}

const GROUP_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** '' = any, '-' = no group / tenant default, else a valid group name. */
export function groupParam(v: unknown): string {
  if (v === undefined || v === null || v === '') return '';
  if (v === '-') return '-';
  if (typeof v !== 'string' || !GROUP_RE.test(v)) throw new FleetQueryError("device_group must be a group name, or '-' for none.");
  return v;
}

export function pageOf<T>(rows: Array<Record<string, any>>, map: (r: Record<string, any>) => T, page: { limit: number; offset: number }) {
  const total = rows.length ? Number(rows[0].total) : 0;
  return {
    items: rows.map(map), total, limit: page.limit, offset: page.offset,
    next_offset: page.offset + rows.length < total ? page.offset + rows.length : null,
  };
}

export function moduleHealthList(v: unknown): Array<{ module: string; state: string; detail?: string; since?: string }> {
  if (!Array.isArray(v)) return [];
  return v.filter((m) => m && typeof m === 'object' && typeof m.module === 'string').map((m) => ({
    module: m.module, state: String(m.state ?? '').toLowerCase().replace(/^health_state_/, ''),
    ...(typeof m.detail === 'string' ? { detail: m.detail } : {}), ...(typeof m.since === 'string' ? { since: m.since } : {}),
  }));
}

/** Highest first: dotted numeric versions (optional leading v) numerically, then anything else by text. */
export function compareVersionsDesc(a: string, b: string): number {
  const parse = (v: string) => (/^v?\d+(\.\d+)*$/.test(String(v ?? '')) ? String(v).replace(/^v/, '').split('.').map(Number) : null);
  const pa = parse(a); const pb = parse(b);
  if (pa && !pb) return -1;
  if (!pa && pb) return 1;
  if (pa && pb) {
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const d = (pb[i] ?? 0) - (pa[i] ?? 0);
      if (d) return d;
    }
    return 0;
  }
  return String(b).localeCompare(String(a));
}

/** The states of one device row (see DEVICE_STATES). */
export function deviceStates(r: Record<string, any>): string[] {
  if (r.status === 'revoked') return ['revoked'];
  const out = [r.online === true ? 'online' : 'stale'];
  if (r.isolated === true) out.push('isolated');
  if (r.needs_reenrolment === true) out.push('reenrolment_needed');
  return out;
}

/** A device list item, exactly the console's shape (console-missing-apis.md §1). */
export function deviceView(r: Record<string, any>) {
  return {
    device_id: r.device_id, hostname: r.hostname, platform: r.platform, os_version: r.os_version ?? null,
    agent_version: r.agent_version, device_group: r.device_group ?? null, status: r.status,
    last_heartbeat_at: r.heartbeat_at ?? r.last_heartbeat_at ?? null, isolated: r.isolated === true,
    isolation: isolationView(r),
    needs_reenrolment: r.needs_reenrolment === true,
    reports_current_key: r.reports_current_key === null || r.reports_current_key === undefined ? null : r.reports_current_key === true,
    module_health: moduleHealthList(r.module_health).map((m) => ({ module: m.module, state: m.state, detail: m.detail ?? '', since: m.since ?? null })),
    states: deviceStates(r),
  };
}
