/**
 * SQL for App Control (decision 17, SME EPP-01). Fixed text, parameters only.
 * Every query runs with the tenant bound (forced RLS) and also filters on
 * tenant_id.
 */

export const POLICY_COLUMNS = `policy_key, name, description, mode, document, policy_version, section_sha256, version,
  created_by, created_at, updated_by, updated_at`;

export const LIST_POLICIES_SQL = `
  SELECT ${POLICY_COLUMNS} FROM app_control_policy WHERE tenant_id = $1 ORDER BY policy_key`;

export const GET_POLICY_SQL = `
  SELECT ${POLICY_COLUMNS}, base_xml, supplemental_xml, section_text FROM app_control_policy WHERE tenant_id = $1 AND policy_key = $2`;

export const NEXT_COMPILE_SEQ_SQL = `SELECT nextval('app_control_compile_seq')::bigint AS seq`;

/** $1 tenant, $2 key, $3 name, $4 description, $5 mode, $6 document, $7 version, $8 base, $9 supp, $10 text, $11 sha, $12 actor. */
export const UPSERT_POLICY_SQL = `
  INSERT INTO app_control_policy (tenant_id, policy_key, name, description, mode, document, policy_version, base_xml, supplemental_xml,
                                  section_text, section_sha256, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $12)
  ON CONFLICT (tenant_id, policy_key) DO UPDATE
     SET name = EXCLUDED.name, description = EXCLUDED.description, mode = EXCLUDED.mode, document = EXCLUDED.document,
         policy_version = EXCLUDED.policy_version, base_xml = EXCLUDED.base_xml, supplemental_xml = EXCLUDED.supplemental_xml,
         section_text = EXCLUDED.section_text, section_sha256 = EXCLUDED.section_sha256,
         version = app_control_policy.version + 1, updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${POLICY_COLUMNS}`;

/** $1 tenant, $2 group (NULL = tenant default): active devices that receive this group's policy (as the firewall). */
export const TARGET_DEVICES_SQL = `
  SELECT d.device_id FROM device_agent d
   WHERE d.tenant_id = $1 AND d.status = 'active'
     AND CASE WHEN $2::text IS NULL
              THEN d.device_group IS NULL OR NOT EXISTS (
                     SELECT 1 FROM agent_policy p WHERE p.tenant_id = d.tenant_id AND p.device_group = d.device_group)
              ELSE d.device_group = $2::text END
   ORDER BY d.device_id
   LIMIT 10000`;

export const ROLLOUT_COLUMNS = `id, action, mode, policy_key, policy_version, device_group, section_sha256, target_devices, status, reason,
  requested_by, requested_at, approved_by, decided_by, decided_at, decision_note, agent_policy_version, dispatched_at, dispatch_summary`;

export const LIST_ROLLOUTS_SQL = `
  SELECT ${ROLLOUT_COLUMNS} FROM app_control_rollout WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT $2`;

export const GET_ROLLOUT_SQL = `
  SELECT ${ROLLOUT_COLUMNS}, section_text FROM app_control_rollout WHERE tenant_id = $1 AND id = $2::uuid`;

/** $1 tenant, $2 action, $3 mode, $4 key, $5 policy version, $6 group, $7 text, $8 sha, $9 targets, $10 reason, $11 actor. */
export const INSERT_ROLLOUT_SQL = `
  INSERT INTO app_control_rollout (tenant_id, action, mode, policy_key, policy_version, device_group, section_text, section_sha256,
                                   target_devices, status, reason, requested_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending_approval', $10, $11)
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 approver, $4 note. Only while pending and not yet approved. */
export const APPROVE_ROLLOUT_SQL = `
  UPDATE app_control_rollout SET approved_by = $3, decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval' AND approved_by IS NULL
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 decider, $4 note. */
export const REJECT_ROLLOUT_SQL = `
  UPDATE app_control_rollout SET status = 'rejected', decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval'
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 agent policy version, $4 summary. */
export const MARK_DISPATCHED_SQL = `
  UPDATE app_control_rollout SET status = 'dispatched', agent_policy_version = COALESCE($3, agent_policy_version),
         dispatched_at = now(), dispatch_summary = $4::jsonb
   WHERE tenant_id = $1 AND id = $2::uuid
  RETURNING ${ROLLOUT_COLUMNS}`;

/** The newest dispatched rollout per device group (NULL = tenant default). */
export const CURRENT_ROLLOUTS_SQL = `
  SELECT DISTINCT ON (device_group) id, device_group, action, mode, policy_key, section_sha256, dispatched_at
    FROM app_control_rollout
   WHERE tenant_id = $1 AND status = 'dispatched'
   ORDER BY device_group, dispatched_at DESC`;

/** Per device: group, module health, the latest app_control_status, audit and block counts in 24 h. */
export const DEVICE_STATUS_SQL = `
  SELECT a.device_id, a.hostname, a.platform, a.device_group, a.last_heartbeat_at,
         (SELECT m FROM jsonb_array_elements(COALESCE(h.module_health, '[]'::jsonb)) m WHERE m ->> 'module' = 'appcontrol' LIMIT 1) AS module_health,
         s.occurred_at AS status_at, s.raw_event AS status,
         (SELECT count(*) FROM security_event e WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'app_control_event'
            AND e.source = 'AGENT' AND e.response_status = 'detected' AND e.occurred_at > now() - interval '24 hours')::int AS audits_24h,
         (SELECT count(*) FROM security_event e WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'app_control_event'
            AND e.source = 'AGENT' AND e.response_status = 'blocked' AND e.occurred_at > now() - interval '24 hours')::int AS blocks_24h
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    LEFT JOIN LATERAL (
      SELECT e.occurred_at, e.raw_event FROM security_event e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'app_control_status' AND e.source = 'AGENT'
         AND coalesce(e.raw_event ->> 'state', '') NOT IN ('rate_limited', 'activated')
       ORDER BY e.occurred_at DESC LIMIT 1) s ON true
   WHERE a.tenant_id = $1 AND a.status = 'active' AND ($2 = '' OR a.device_id = $2)
   ORDER BY a.device_id
   LIMIT 2000`;

/** $1 tenant, $2 limit, $3 device ('' = all), $4 response status ('' | detected | blocked), $5 since (timestamptz). */
export const EVENTS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.user_name, e.severity, e.response_status,
         e.file_path, e.process_path, e.process_name, e.raw_event
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.event_type = 'app_control_event' AND e.source = 'AGENT'
     AND ($3 = '' OR e.device_id = $3) AND ($4 = '' OR e.response_status = $4) AND e.occurred_at >= $5::timestamptz
   ORDER BY e.occurred_at DESC
   LIMIT $2`;

/** $1 tenant, $2 since: audit-mode events for suggestions (bounded). */
export const AUDIT_ROWS_SQL = `
  SELECT e.device_id, e.file_path, e.raw_event
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.event_type = 'app_control_event' AND e.source = 'AGENT' AND e.response_status = 'detected'
     AND e.occurred_at >= $2::timestamptz
   ORDER BY e.occurred_at DESC
   LIMIT 5000`;
