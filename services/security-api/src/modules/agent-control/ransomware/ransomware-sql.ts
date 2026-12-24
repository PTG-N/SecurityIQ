/** SQL for the ransomware guard views (decision 17, SME EPP-04). Fixed text, parameters only. */

/** $1 tenant, $2 since, $3 device ('' = all), $4 limit. */
export const DETECTIONS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.severity, e.rule_id, e.rule_description, e.response_status,
         e.process_name, e.process_path, e.raw_event
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = 'detection' AND e.rule_id LIKE 'ransomguard.%'
     AND e.occurred_at >= $2::timestamptz AND ($3 = '' OR e.device_id = $3)
   ORDER BY e.occurred_at DESC LIMIT $4`;

/** prevent's own ransomware signals (canaries, mass modification) in the window. $1 tenant, $2 since. */
export const PREVENT_SIGNALS_SQL = `
  SELECT e.rule_id, count(*)::int AS n FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = 'detection' AND e.rule_id LIKE 'prevent.ransomware.%'
     AND e.occurred_at >= $2::timestamptz
   GROUP BY e.rule_id`;

/** Per active device: the guard's health and the latest guard detection. $1 tenant. */
export const DEVICES_SQL = `
  SELECT a.device_id, a.hostname, a.platform, a.device_group, a.last_heartbeat_at,
         (SELECT m FROM jsonb_array_elements(COALESCE(h.module_health, '[]'::jsonb)) m WHERE m ->> 'module' = 'ransomguard' LIMIT 1) AS module_health,
         d.occurred_at AS last_detection_at, d.rule_id AS last_rule, d.response_status AS last_status
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    LEFT JOIN LATERAL (
      SELECT e.occurred_at, e.rule_id, e.response_status FROM security_event e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'detection' AND e.rule_id LIKE 'ransomguard.%'
       ORDER BY e.occurred_at DESC LIMIT 1) d ON true
   WHERE a.tenant_id = $1 AND a.status = 'active'
   ORDER BY a.device_id LIMIT 5000`;
