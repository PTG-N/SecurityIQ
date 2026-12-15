/**
 * SQL for device control (decision 14 F1). Fixed text, parameters only.
 * Every query runs with the tenant bound (forced RLS) and also filters on
 * tenant_id.
 */

export const LIST_POLICIES_SQL = `
  SELECT scope, policy, updated_by, updated_at FROM device_control_policy WHERE tenant_id = $1 ORDER BY scope`;

/** $1 tenant, $2 scope ('' = base), $3 policy json, $4 actor. */
export const UPSERT_POLICY_SQL = `
  INSERT INTO device_control_policy (tenant_id, scope, policy, updated_by)
  VALUES ($1, $2, $3::jsonb, $4)
  ON CONFLICT (tenant_id, scope) DO UPDATE SET policy = EXCLUDED.policy, updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING scope, policy, updated_by, updated_at`;

export const DELETE_POLICY_SQL = `DELETE FROM device_control_policy WHERE tenant_id = $1 AND scope = $2 RETURNING scope`;

/** Device groups that have their own agent policy: $1 tenant. */
export const POLICY_GROUPS_SQL = `
  SELECT DISTINCT device_group FROM agent_policy WHERE tenant_id = $1 AND device_group IS NOT NULL ORDER BY device_group`;

/**
 * Active devices seen in the last $2 minutes that run devicecontrol (the
 * heartbeat declares APPLY_DEVICE_CONTROL): $1 tenant, $3 device ('' = all).
 */
export const RECONCILE_DEVICES_SQL = `
  SELECT a.device_id, a.device_group
    FROM device_agent a
    JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status = 'active'
     AND h.received_at > now() - make_interval(mins => $2::int)
     AND 'APPLY_DEVICE_CONTROL' = ANY (coalesce(h.supported_commands, '{}'))
     AND ($3 = '' OR a.device_id = $3)
   ORDER BY a.device_id
   LIMIT 20000`;

/** The newest APPLY_ or REMOVE_DEVICE_CONTROL of a device: $1 tenant, $2 device. */
export const LAST_DC_COMMAND_SQL = `
  SELECT id, type, params, status, issued_at, result FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND type IN ('APPLY_DEVICE_CONTROL', 'REMOVE_DEVICE_CONTROL')
   ORDER BY issued_at DESC LIMIT 1`;

/**
 * Devices seen, one row per (endpoint, vendor, product, serial), from the
 * devicecontrol events of the last 30 days: $1 tenant, $2 limit, $3 endpoint ('' = all).
 */
export const DEVICES_SEEN_SQL = `
  WITH ev AS (
    SELECT e.device_id, e.hostname, e.event_type, e.occurred_at, e.response_status, e.user_name,
           e.metadata -> 'agent' -> 'device' AS dev
      FROM security_event e
     WHERE e.tenant_id = $1 AND e.source = 'AGENT'
       AND e.event_type IN ('device_connect', 'device_blocked', 'device_disconnect')
       AND e.metadata -> 'agent' ->> 'module' = 'devicecontrol'
       AND e.occurred_at > now() - interval '30 days'
       AND ($3 = '' OR e.device_id = $3)
  )
  SELECT device_id, max(hostname) AS hostname,
         coalesce(dev ->> 'vendor_id', '') AS vendor_id, coalesce(dev ->> 'product_id', '') AS product_id,
         coalesce(dev ->> 'serial', '') AS serial,
         max(dev ->> 'device_class') AS device_class, max(dev ->> 'bus') AS bus, max(dev ->> 'name') AS name,
         min(occurred_at) AS first_seen, max(occurred_at) AS last_seen,
         count(*) FILTER (WHERE event_type = 'device_blocked' AND response_status = 'blocked') AS blocks,
         (array_agg(event_type ORDER BY occurred_at DESC))[1] AS last_event,
         (array_agg(response_status ORDER BY occurred_at DESC) FILTER (WHERE event_type <> 'device_disconnect'))[1] AS last_status,
         (array_agg(user_name ORDER BY occurred_at DESC) FILTER (WHERE user_name IS NOT NULL AND user_name <> ''))[1] AS last_user
    FROM ev
   GROUP BY device_id, coalesce(dev ->> 'vendor_id', ''), coalesce(dev ->> 'product_id', ''), coalesce(dev ->> 'serial', '')
   ORDER BY last_seen DESC
   LIMIT $2`;

/** Recent device_blocked events: $1 tenant, $2 limit, $3 endpoint ('' = all). */
export const RECENT_BLOCKS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.user_name, e.severity, e.response_status, e.raw_event,
         e.metadata -> 'agent' -> 'device' AS device
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = 'device_blocked'
     AND ($3 = '' OR e.device_id = $3)
   ORDER BY e.occurred_at DESC
   LIMIT $2`;

/**
 * Temporary exceptions: the ALLOW_DEVICE_TEMPORARILY response actions, the
 * command that carried each, and a later REVOKE for the same device id.
 * $1 tenant, $2 limit.
 */
export const EXCEPTIONS_SQL = `
  SELECT a.action_key, a.target_id AS device_id, a.parameters, a.status, a.requested_by, a.approved_by, a.requested_at,
         c.id AS command_id, c.status AS command_status, c.result AS command_result, c.issued_at,
         (SELECT r.status FROM agent_command r
           WHERE r.tenant_id = a.tenant_id AND r.device_id = a.target_id AND r.type = 'REVOKE_DEVICE_EXCEPTION'
             AND r.params ->> 'device' = a.parameters ->> 'device' AND c.issued_at IS NOT NULL AND r.issued_at > c.issued_at
           ORDER BY r.issued_at DESC LIMIT 1) AS revoke_status
    FROM response_action a
    LEFT JOIN LATERAL (
      SELECT x.id, x.status, x.result, x.issued_at FROM agent_command x
       WHERE x.tenant_id = a.tenant_id AND x.response_action_id = a.id
       ORDER BY x.issued_at DESC LIMIT 1
    ) c ON true
   WHERE a.tenant_id = $1 AND a.action_type = 'ALLOW_DEVICE_TEMPORARILY'
   ORDER BY a.requested_at DESC NULLS LAST
   LIMIT $2`;

/** The policySha256 of the newest APPLY_DEVICE_CONTROL of a device: $1 tenant, $2 device. */
export const LAST_APPLY_SHA_SQL = `
  SELECT params ->> 'policySha256' AS sha FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND type = 'APPLY_DEVICE_CONTROL'
   ORDER BY issued_at DESC LIMIT 1`;
