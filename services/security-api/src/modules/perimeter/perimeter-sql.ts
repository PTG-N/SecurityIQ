/**
 * SQL for the perimeter and data-protection endpoints (decision 15).
 * Fixed text, parameters only. Every query runs with the tenant bound
 * (forced RLS) and also filters on tenant_id.
 */

// ── Web and DNS rules ──────────────────────────────────────────────────────

const HOST_RULE_COLS = 'rule_key, surface, kind, value, action, enabled, note, created_by, created_at, updated_by, updated_at';

/** $1 tenant, $2 surface ('' = both). */
export const LIST_HOST_RULES_SQL = `
  SELECT ${HOST_RULE_COLS} FROM perimeter_rule
   WHERE tenant_id = $1 AND ($2 = '' OR surface = $2)
   ORDER BY surface, action, value, rule_key
   LIMIT 100000`;

/** $1 tenant, $2 surface, $3 key, $4 kind, $5 value, $6 action, $7 enabled, $8 note, $9 actor. */
export const UPSERT_HOST_RULE_SQL = `
  INSERT INTO perimeter_rule (tenant_id, surface, rule_key, kind, value, action, enabled, note, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
  ON CONFLICT (tenant_id, surface, rule_key) DO UPDATE
     SET kind = EXCLUDED.kind, value = EXCLUDED.value, action = EXCLUDED.action, enabled = EXCLUDED.enabled,
         note = EXCLUDED.note, updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${HOST_RULE_COLS}`;

/** $1 tenant, $2 surface, $3 key, $4 enabled, $5 actor. */
export const SET_HOST_RULE_ENABLED_SQL = `
  UPDATE perimeter_rule SET enabled = $4, updated_by = $5, updated_at = now()
   WHERE tenant_id = $1 AND surface = $2 AND rule_key = $3
  RETURNING ${HOST_RULE_COLS}`;

export const DELETE_HOST_RULE_SQL = `
  DELETE FROM perimeter_rule WHERE tenant_id = $1 AND surface = $2 AND rule_key = $3 RETURNING rule_key`;

export const COUNT_HOST_RULES_SQL = `
  SELECT surface, kind, action, enabled, count(*)::int AS n FROM perimeter_rule WHERE tenant_id = $1 GROUP BY 1, 2, 3, 4`;

// ── Network-security rules ─────────────────────────────────────────────────

const FW_COLS = `rule_key, name, position, direction, action, protocol, local_ports, remote_ports, remote_addresses, enabled, note,
  created_by, created_at, updated_by, updated_at`;

export const LIST_FW_RULES_SQL = `SELECT ${FW_COLS} FROM perimeter_fw_rule WHERE tenant_id = $1 ORDER BY position, rule_key LIMIT 1000`;

/** $1 tenant, $2 key, $3 name, $4 position, $5 direction, $6 action, $7 protocol, $8 local, $9 remote ports, $10 addresses, $11 enabled, $12 note, $13 actor. */
export const UPSERT_FW_RULE_SQL = `
  INSERT INTO perimeter_fw_rule (tenant_id, rule_key, name, position, direction, action, protocol, local_ports, remote_ports,
                                 remote_addresses, enabled, note, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
  ON CONFLICT (tenant_id, rule_key) DO UPDATE
     SET name = EXCLUDED.name, position = EXCLUDED.position, direction = EXCLUDED.direction, action = EXCLUDED.action,
         protocol = EXCLUDED.protocol, local_ports = EXCLUDED.local_ports, remote_ports = EXCLUDED.remote_ports,
         remote_addresses = EXCLUDED.remote_addresses, enabled = EXCLUDED.enabled, note = EXCLUDED.note,
         updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${FW_COLS}`;

export const SET_FW_RULE_ENABLED_SQL = `
  UPDATE perimeter_fw_rule SET enabled = $3, updated_by = $4, updated_at = now() WHERE tenant_id = $1 AND rule_key = $2
  RETURNING ${FW_COLS}`;

export const DELETE_FW_RULE_SQL = `DELETE FROM perimeter_fw_rule WHERE tenant_id = $1 AND rule_key = $2 RETURNING rule_key`;

export const COUNT_FW_RULES_SQL = `
  SELECT direction, action, enabled, count(*)::int AS n FROM perimeter_fw_rule WHERE tenant_id = $1 GROUP BY 1, 2, 3`;

// ── DLP ────────────────────────────────────────────────────────────────────

const DET_COLS = `detector_key, name, kind, builtin, keywords, pattern, case_sensitive, min_matches, severity, enabled,
  created_by, created_at, updated_by, updated_at`;

export const LIST_DETECTORS_SQL = `SELECT ${DET_COLS} FROM dlp_detector WHERE tenant_id = $1 ORDER BY detector_key LIMIT 1000`;

/** $1 tenant, $2 key, $3 name, $4 kind, $5 builtin, $6 keywords, $7 pattern, $8 case, $9 min, $10 severity, $11 enabled, $12 actor. */
export const UPSERT_DETECTOR_SQL = `
  INSERT INTO dlp_detector (tenant_id, detector_key, name, kind, builtin, keywords, pattern, case_sensitive, min_matches, severity,
                            enabled, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
  ON CONFLICT (tenant_id, detector_key) DO UPDATE
     SET name = EXCLUDED.name, kind = EXCLUDED.kind, builtin = EXCLUDED.builtin, keywords = EXCLUDED.keywords,
         pattern = EXCLUDED.pattern, case_sensitive = EXCLUDED.case_sensitive, min_matches = EXCLUDED.min_matches,
         severity = EXCLUDED.severity, enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${DET_COLS}`;

export const SET_DETECTOR_ENABLED_SQL = `
  UPDATE dlp_detector SET enabled = $3, updated_by = $4, updated_at = now() WHERE tenant_id = $1 AND detector_key = $2
  RETURNING ${DET_COLS}`;

export const DELETE_DETECTOR_SQL = `DELETE FROM dlp_detector WHERE tenant_id = $1 AND detector_key = $2 RETURNING detector_key`;

const SETTINGS_COLS = 'enabled, watched_folders, extensions, max_file_bytes, max_files_per_minute, removable_enabled, removable_action, updated_by, updated_at';

export const GET_DLP_SETTINGS_SQL = `SELECT ${SETTINGS_COLS} FROM dlp_settings WHERE tenant_id = $1`;

/** $1 tenant, $2 enabled, $3 folders, $4 extensions, $5 max bytes, $6 files/min, $7 removable enabled, $8 action, $9 actor. */
export const UPSERT_DLP_SETTINGS_SQL = `
  INSERT INTO dlp_settings (tenant_id, enabled, watched_folders, extensions, max_file_bytes, max_files_per_minute,
                            removable_enabled, removable_action, updated_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
  ON CONFLICT (tenant_id) DO UPDATE
     SET enabled = EXCLUDED.enabled, watched_folders = EXCLUDED.watched_folders, extensions = EXCLUDED.extensions,
         max_file_bytes = EXCLUDED.max_file_bytes, max_files_per_minute = EXCLUDED.max_files_per_minute,
         removable_enabled = EXCLUDED.removable_enabled, removable_action = EXCLUDED.removable_action,
         updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${SETTINGS_COLS}`;

const ROLLOUT_COLS = `id, action, device_group, section_sha256, target_devices, status, reason, requested_by, requested_at,
  approved_by, decided_by, decided_at, decision_note, dispatched_at, dispatch_summary`;

/** $1 tenant, $2 action, $3 group, $4 sha, $5 targets, $6 reason, $7 actor. */
export const INSERT_DLP_ROLLOUT_SQL = `
  INSERT INTO dlp_rollout (tenant_id, action, device_group, section_sha256, target_devices, status, reason, requested_by)
  VALUES ($1, $2, $3, $4, $5, 'pending_approval', $6, $7)
  RETURNING ${ROLLOUT_COLS}`;

export const GET_DLP_ROLLOUT_SQL = `SELECT ${ROLLOUT_COLS} FROM dlp_rollout WHERE tenant_id = $1 AND id = $2`;

export const LIST_DLP_ROLLOUTS_SQL = `SELECT ${ROLLOUT_COLS} FROM dlp_rollout WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT $2`;

/** $1 tenant, $2 id, $3 approver, $4 note. Only while pending and not by the requester (also a CHECK). */
export const APPROVE_DLP_ROLLOUT_SQL = `
  UPDATE dlp_rollout SET approved_by = $3, decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2 AND status = 'pending_approval' AND approved_by IS NULL AND requested_by <> $3
  RETURNING ${ROLLOUT_COLS}`;

export const REJECT_DLP_ROLLOUT_SQL = `
  UPDATE dlp_rollout SET status = 'rejected', decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2 AND status = 'pending_approval'
  RETURNING ${ROLLOUT_COLS}`;

export const MARK_DLP_DISPATCHED_SQL = `
  UPDATE dlp_rollout SET status = 'dispatched', dispatched_at = now(), dispatch_summary = $3::jsonb
   WHERE tenant_id = $1 AND id = $2
  RETURNING ${ROLLOUT_COLS}`;

// ── Agent data ─────────────────────────────────────────────────────────────

const EVENT_COLS = `e.event_key, e.occurred_at, e.device_id, e.hostname, e.event_type, e.severity, e.response_status, e.rule_id,
  e.rule_description, e.mitre_technique, e.source_ip, e.source_port, e.destination_ip, e.destination_port, e.file_path,
  e.metadata -> 'agent' -> 'network' ->> 'domain' AS domain,
  e.metadata -> 'agent' -> 'network' ->> 'protocol' AS protocol,
  e.metadata -> 'agent' -> 'network' ->> 'direction' AS direction,
  e.metadata -> 'agent' -> 'file' ->> 'file_size' AS file_size,
  e.metadata -> 'agent' ->> 'module' AS module, e.raw_event`;

/**
 * Recent agent events: $1 tenant, $2 event types, $3 module ('' = any),
 * $4 limit, $5 device ('' = any), $6 raw_event.method filter ('' = any),
 * $7 decided_by filter ('' = any).
 */
export const RECENT_AGENT_EVENTS_SQL = `
  SELECT ${EVENT_COLS}
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = ANY($2::text[])
     AND ($3 = '' OR e.metadata -> 'agent' ->> 'module' = $3)
     AND ($5 = '' OR e.device_id = $5 OR e.raw_event ->> 'client_device_id' = $5)
     AND ($6 = '' OR e.event_type <> 'web_block' OR e.raw_event ->> 'method' = ANY(string_to_array($6, ',')))
     AND ($7 = '' OR e.event_type <> 'access_connection' OR e.raw_event ->> 'decided_by' = $7)
   ORDER BY e.occurred_at DESC
   LIMIT $4`;

/** Last 24 h counts by type, module, status: $1 tenant. */
export const COUNTS_24H_SQL = `
  SELECT e.event_type, e.metadata -> 'agent' ->> 'module' AS module, coalesce(e.response_status, '') AS status,
         coalesce(e.raw_event ->> 'method', '') AS method, coalesce(e.raw_event ->> 'decided_by', '') AS decided_by,
         coalesce(e.raw_event ->> 'action', '') AS action, coalesce(e.raw_event ->> 'channel', '') AS channel,
         count(*)::int AS n, count(DISTINCT e.device_id)::int AS devices
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.occurred_at > now() - interval '24 hours'
     AND e.event_type IN ('web_block', 'dns_query', 'access_connection', 'firewall_block', 'detection', 'dlp_match')
   GROUP BY 1, 2, 3, 4, 5, 6, 7`;

/** Module health across active devices from their latest heartbeat: $1 tenant, $2 module names. */
export const MODULE_HEALTH_SQL = `
  SELECT m ->> 'module' AS module, coalesce(m ->> 'state', 'unknown') AS state, count(*)::int AS devices,
         max(h.received_at) AS last_seen
    FROM device_agent a
    JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END) m
   WHERE a.tenant_id = $1 AND a.status = 'active' AND m ->> 'module' = ANY($2::text[])
   GROUP BY 1, 2`;

export const ACTIVE_DEVICES_SQL = `SELECT count(*)::int AS n FROM device_agent WHERE tenant_id = $1 AND status = 'active'`;

/** Latest result per device of a command type: $1 tenant, $2 types. */
export const LAST_COMMAND_STATES_SQL = `
  SELECT x.type, x.status, count(*)::int AS devices FROM (
    SELECT DISTINCT ON (c.device_id, c.type) c.device_id, c.type, c.status
      FROM agent_command c
     WHERE c.tenant_id = $1 AND c.type = ANY($2::text[])
     ORDER BY c.device_id, c.type, c.issued_at DESC) x
   GROUP BY 1, 2`;

/**
 * DLP-discovered data assets: the folders (watched) and removable media
 * where dlp_match found sensitive data, newest file per location. $1 tenant.
 */
export const DLP_ASSETS_SQL = `
  SELECT e.device_id, max(e.hostname) AS hostname, e.raw_event ->> 'channel' AS channel,
         coalesce(e.raw_event ->> 'mount_point', regexp_replace(e.file_path, '[/\\\\][^/\\\\]*$', '')) AS location,
         count(DISTINCT e.file_path)::int AS files, count(*)::int AS matches_reported,
         max(e.severity) FILTER (WHERE e.severity = 'critical') AS has_critical,
         array_agg(DISTINCT d.key) AS detectors, max(e.occurred_at) AS last_seen
    FROM security_event e
    CROSS JOIN LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(e.raw_event -> 'detectors') = 'object'
                                              THEN e.raw_event -> 'detectors' ELSE '{}'::jsonb END) AS d(key)
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = 'dlp_match'
   GROUP BY 1, 3, 4
   ORDER BY max(e.occurred_at) DESC
   LIMIT 200`;

/** DLP totals for data-security summary and movement: $1 tenant. */
export const DLP_TOTALS_SQL = `
  SELECT count(*)::int AS matches,
         count(*) FILTER (WHERE e.raw_event ->> 'channel' = 'removable')::int AS removable,
         count(*) FILTER (WHERE e.raw_event ->> 'action' = 'blocked')::int AS blocked,
         count(*) FILTER (WHERE e.raw_event ->> 'action' = 'block_failed')::int AS block_failed,
         count(DISTINCT e.device_id)::int AS devices,
         max(e.occurred_at) AS last_seen
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.source = 'AGENT' AND e.event_type = 'dlp_match'`;
