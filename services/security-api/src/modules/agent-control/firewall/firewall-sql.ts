/**
 * SQL for the host firewall (decision 14, batch F2). Fixed text, parameters
 * only. Every query runs with the tenant bound (forced RLS) and also
 * filters on tenant_id.
 */

export const LIST_POLICIES_SQL = `
  SELECT policy_key, name, description, document, section_sha256, version, created_by, created_at, updated_by, updated_at
    FROM firewall_policy WHERE tenant_id = $1 ORDER BY policy_key`;

export const GET_POLICY_SQL = `
  SELECT policy_key, name, description, document, section_text, section_sha256, version
    FROM firewall_policy WHERE tenant_id = $1 AND policy_key = $2`;

/** $1 tenant, $2 key, $3 name, $4 description, $5 document, $6 text, $7 sha, $8 actor. */
export const UPSERT_POLICY_SQL = `
  INSERT INTO firewall_policy (tenant_id, policy_key, name, description, document, section_text, section_sha256, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $8)
  ON CONFLICT (tenant_id, policy_key) DO UPDATE
     SET name = EXCLUDED.name, description = EXCLUDED.description, document = EXCLUDED.document,
         section_text = EXCLUDED.section_text, section_sha256 = EXCLUDED.section_sha256,
         version = firewall_policy.version + CASE WHEN firewall_policy.section_sha256 = EXCLUDED.section_sha256 THEN 0 ELSE 1 END,
         updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING policy_key, name, section_sha256, version, updated_at`;

/**
 * $1 tenant, $2 group (NULL = tenant default). Active devices that receive
 * a policy of this group (the same rule as wire/policy-target.ts
 * TARGETED_DEVICES_SQL).
 */
export const TARGET_DEVICES_SQL = `
  SELECT d.device_id FROM device_agent d
   WHERE d.tenant_id = $1 AND d.status = 'active'
     AND CASE WHEN $2::text IS NULL
              THEN d.device_group IS NULL OR NOT EXISTS (
                     SELECT 1 FROM agent_policy p WHERE p.tenant_id = d.tenant_id AND p.device_group = d.device_group)
              ELSE d.device_group = $2::text END
   ORDER BY d.device_id
   LIMIT 10000`;

export const ROLLOUT_COLUMNS = `id, action, policy_key, policy_version, device_group, section_sha256, target_devices, status, reason,
  requested_by, requested_at, approved_by, decided_by, decided_at, decision_note, agent_policy_version, dispatched_at, dispatch_summary`;

export const LIST_ROLLOUTS_SQL = `
  SELECT ${ROLLOUT_COLUMNS} FROM firewall_rollout WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT $2`;

export const GET_ROLLOUT_SQL = `
  SELECT ${ROLLOUT_COLUMNS}, section_text FROM firewall_rollout WHERE tenant_id = $1 AND id = $2::uuid`;

/** $1 tenant, $2 action, $3 key, $4 policy version, $5 group, $6 text, $7 sha, $8 targets, $9 status, $10 reason, $11 actor. */
export const INSERT_ROLLOUT_SQL = `
  INSERT INTO firewall_rollout (tenant_id, action, policy_key, policy_version, device_group, section_text, section_sha256,
                                target_devices, status, reason, requested_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 status, $4 approver (NULL unless approving), $5 decider, $6 note. Only while pending. */
export const DECIDE_ROLLOUT_SQL = `
  UPDATE firewall_rollout SET status = $3, approved_by = $4, decided_by = $5, decided_at = now(), decision_note = $6
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval'
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 approver, $4 note. Only while pending and not yet approved. */
export const APPROVE_ROLLOUT_SQL = `
  UPDATE firewall_rollout SET approved_by = $3, decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval' AND approved_by IS NULL
  RETURNING ${ROLLOUT_COLUMNS}`;

/** $1 tenant, $2 id, $3 agent policy version, $4 summary. */
export const MARK_DISPATCHED_SQL = `
  UPDATE firewall_rollout SET status = 'dispatched', agent_policy_version = COALESCE($3, agent_policy_version),
         dispatched_at = now(), dispatch_summary = $4::jsonb
   WHERE tenant_id = $1 AND id = $2::uuid
  RETURNING ${ROLLOUT_COLUMNS}`;

/** The newest dispatched rollout per device group (NULL = tenant default). */
export const CURRENT_ROLLOUTS_SQL = `
  SELECT DISTINCT ON (device_group) id, device_group, action, policy_key, section_sha256, dispatched_at
    FROM firewall_rollout
   WHERE tenant_id = $1 AND status = 'dispatched'
   ORDER BY device_group, dispatched_at DESC`;

/** Per device: group, heartbeat module health, the latest firewall_status and the latest rollback. */
export const DEVICE_STATUS_SQL = `
  SELECT a.device_id, a.hostname, a.platform, a.device_group, a.last_heartbeat_at,
         (SELECT m FROM jsonb_array_elements(COALESCE(h.module_health, '[]'::jsonb)) m WHERE m ->> 'module' = 'firewall' LIMIT 1) AS module_health,
         s.occurred_at AS status_at, s.raw_event AS status,
         rb.occurred_at AS rolled_back_at, rb.raw_event AS rollback
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    LEFT JOIN LATERAL (
      SELECT e.occurred_at, e.raw_event FROM security_event e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'firewall_status' AND e.source = 'AGENT'
       ORDER BY e.occurred_at DESC LIMIT 1) s ON true
    LEFT JOIN LATERAL (
      SELECT e.occurred_at, e.raw_event FROM security_event e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'firewall_status' AND e.source = 'AGENT'
         AND e.raw_event ->> 'state' = 'rolled_back'
       ORDER BY e.occurred_at DESC LIMIT 1) rb ON true
   WHERE a.tenant_id = $1 AND a.status = 'active' AND ($2 = '' OR a.device_id = $2)
   ORDER BY a.device_id
   LIMIT 2000`;

/** $1 tenant, $2 limit, $3 device ('' = all). */
export const RECENT_BLOCKS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.severity, e.response_status, e.rule_id,
         e.source_ip, e.source_port, e.destination_ip, e.destination_port,
         e.metadata -> 'agent' -> 'network' ->> 'protocol' AS protocol,
         e.metadata -> 'agent' -> 'network' ->> 'direction' AS direction,
         e.raw_event
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.event_type = 'firewall_block' AND e.source = 'AGENT'
     AND ($3 = '' OR e.device_id = $3)
   ORDER BY e.occurred_at DESC
   LIMIT $2`;
