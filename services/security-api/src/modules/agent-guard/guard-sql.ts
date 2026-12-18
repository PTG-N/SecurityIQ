/**
 * Lane agentctl: SQL of the agent-guard module. Every statement filters by
 * tenant ($1) as well as running under forced RLS; values are bind
 * parameters only.
 */

export const SETTINGS_SQL = `SELECT settings, updated_by, updated_at FROM agent_guard_setting WHERE tenant_id = $1`;
export const UPSERT_SETTINGS_SQL = `
  INSERT INTO agent_guard_setting (tenant_id, settings, updated_by, updated_at) VALUES ($1, $2::jsonb, $3, now())
  ON CONFLICT (tenant_id) DO UPDATE SET settings = EXCLUDED.settings, updated_by = EXCLUDED.updated_by, updated_at = now()`;

export const INSERT_DECISION_SQL = `
  INSERT INTO agent_guard_decision (tenant_id, actor, rule, outcome, command_type, device_id, detail)
  VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb) RETURNING id, at`;
export const DECISIONS_SQL = `
  SELECT id, at, actor, rule, outcome, command_type, device_id, detail, count(*) OVER()::int AS total
    FROM agent_guard_decision
   WHERE tenant_id = $1 AND ($2::text = '' OR outcome = $2) AND ($3::text = '' OR rule = $3) AND ($4::text = '' OR device_id = $4)
   ORDER BY at DESC LIMIT $5 OFFSET $6`;

export const PROTECTED_LIVE_SQL = `
  SELECT id, kind, value, reason, created_by, created_at FROM agent_protected_asset
   WHERE tenant_id = $1 AND removed_at IS NULL ORDER BY kind, value`;
export const INSERT_PROTECTED_SQL = `
  INSERT INTO agent_protected_asset (tenant_id, kind, value, reason, created_by) VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (tenant_id, kind, value) WHERE removed_at IS NULL DO NOTHING RETURNING id`;
export const REMOVE_PROTECTED_SQL = `
  UPDATE agent_protected_asset SET removed_at = now(), removed_by = $3 WHERE tenant_id = $1 AND id = $2 AND removed_at IS NULL RETURNING id, kind, value`;
/** Devices protected by id or by an endpoint tag. $2 tags. */
export const PROTECTED_DEVICES_SQL = `
  SELECT a.device_id FROM device_agent a
   WHERE a.tenant_id = $1 AND a.status <> 'revoked'
     AND (EXISTS (SELECT 1 FROM agent_protected_asset p WHERE p.tenant_id = $1 AND p.removed_at IS NULL AND p.kind = 'device' AND p.value = a.device_id)
          OR EXISTS (SELECT 1 FROM endpoint e WHERE e.tenant_id = $1 AND e.device_id = a.device_id AND e.tags && $2::text[]))
   ORDER BY a.device_id LIMIT 5000`;
export const IS_PROTECTED_DEVICE_SQL = `
  SELECT (EXISTS (SELECT 1 FROM agent_protected_asset p WHERE p.tenant_id = $1 AND p.removed_at IS NULL AND p.kind = 'device' AND p.value = $2)
          OR EXISTS (SELECT 1 FROM endpoint e WHERE e.tenant_id = $1 AND e.device_id = $2 AND e.tags && $3::text[])) AS protected`;

export const INSERT_REQUEST_SQL = `
  INSERT INTO agent_guard_request (tenant_id, kind, params, reason, requested_by, expires_at)
  VALUES ($1, $2, $3::jsonb, $4, $5, now() + ($6::int * interval '1 minute')) RETURNING *`;
export const REQUESTS_SQL = `
  SELECT id, kind, params, reason, state, requested_by, requested_at, decided_by, decided_at, expires_at, used_at,
         (result - 'token' - 'code') AS result, count(*) OVER()::int AS total
    FROM agent_guard_request
   WHERE tenant_id = $1 AND ($2::text = '' OR kind = $2) AND ($3::text = '' OR state = $3)
   ORDER BY requested_at DESC LIMIT $4 OFFSET $5`;
export const REQUEST_SQL = `SELECT * FROM agent_guard_request WHERE tenant_id = $1 AND id = $2 FOR UPDATE`;
export const EXPIRE_REQUESTS_SQL = `
  UPDATE agent_guard_request SET state = 'expired' WHERE tenant_id = $1 AND state IN ('pending', 'approved') AND expires_at < now()`;
export const DECIDE_REQUEST_SQL = `
  UPDATE agent_guard_request SET state = $3, decided_by = $4, decided_at = now(), result = $5::jsonb, expires_at = COALESCE($6::timestamptz, expires_at)
   WHERE tenant_id = $1 AND id = $2 AND state = 'pending' AND requested_by <> $4 RETURNING *`;
export const USE_OVERRIDE_SQL = `
  UPDATE agent_guard_request SET state = 'used', used_at = now()
   WHERE id = (SELECT id FROM agent_guard_request WHERE tenant_id = $1 AND kind = 'protected_override' AND state = 'approved'
                 AND expires_at > now() AND params->>'device_id' = $2 AND params->>'command_type' = $3
               ORDER BY decided_at LIMIT 1 FOR UPDATE SKIP LOCKED)
  RETURNING id`;
export const BLAST_APPROVAL_SQL = `
  SELECT id, params, decided_at FROM agent_guard_request
   WHERE tenant_id = $1 AND kind = 'blast_radius' AND state = 'approved' AND expires_at > now() AND params->>'command_type' = $2
   ORDER BY decided_at DESC LIMIT 1`;

export const KILL_SWITCHES_SQL = `
  SELECT feature, engaged, changed_by, approved_by, changed_at, request_id FROM agent_guard_kill_switch WHERE tenant_id = $1 ORDER BY feature`;
export const UPSERT_KILL_SWITCH_SQL = `
  INSERT INTO agent_guard_kill_switch (tenant_id, feature, engaged, changed_by, approved_by, request_id) VALUES ($1, $2, $3, $4, $5, $6)
  ON CONFLICT (tenant_id, feature) DO UPDATE SET engaged = EXCLUDED.engaged, changed_by = EXCLUDED.changed_by,
    approved_by = EXCLUDED.approved_by, request_id = EXCLUDED.request_id, changed_at = now()`;

export const SAFE_MODE_SQL = `SELECT scope, target, engaged, reason, changed_by, changed_at, command_id FROM agent_guard_safe_mode WHERE tenant_id = $1 ORDER BY scope, target`;
export const UPSERT_SAFE_MODE_SQL = `
  INSERT INTO agent_guard_safe_mode (tenant_id, scope, target, engaged, reason, changed_by, command_id) VALUES ($1, $2, $3, $4, $5, $6, $7)
  ON CONFLICT (tenant_id, scope, target) DO UPDATE SET engaged = EXCLUDED.engaged, reason = EXCLUDED.reason,
    changed_by = EXCLUDED.changed_by, command_id = EXCLUDED.command_id, changed_at = now()`;
/** Is the device (or its group) in safe mode? $2 device, $3 group ('' none). */
export const DEVICE_SAFE_MODE_SQL = `
  SELECT EXISTS (SELECT 1 FROM agent_guard_safe_mode WHERE tenant_id = $1 AND engaged
                   AND ((scope = 'device' AND target = $2) OR (scope = 'group' AND target = $3 AND $3 <> ''))) AS on`;

export const MODULE_TOGGLES_SQL = `SELECT device_group, module, enabled, changed_by, changed_at FROM agent_guard_module_toggle WHERE tenant_id = $1 ORDER BY device_group, module`;
export const UPSERT_MODULE_TOGGLE_SQL = `
  INSERT INTO agent_guard_module_toggle (tenant_id, device_group, module, enabled, changed_by) VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (tenant_id, device_group, module) DO UPDATE SET enabled = EXCLUDED.enabled, changed_by = EXCLUDED.changed_by, changed_at = now()`;
export const DELETE_MODULE_TOGGLE_SQL = `DELETE FROM agent_guard_module_toggle WHERE tenant_id = $1 AND device_group = $2 AND module = $3`;
export const MODULE_STATES_SQL = `
  SELECT a.device_id, a.hostname, a.device_group, h.module_health, h.received_at
    FROM device_agent a LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status <> 'revoked' AND ($2::text = '' OR a.device_group IS NOT DISTINCT FROM NULLIF($2, '-'))
   ORDER BY a.hostname NULLS LAST, a.device_id LIMIT 500`;

/** Destructive commands in the last hour: tenant, this actor, this device. */
export const RATE_COUNTS_SQL = `
  SELECT count(*)::int AS tenant,
         count(*) FILTER (WHERE issued_by = $3)::int AS operator,
         count(*) FILTER (WHERE device_id = $2)::int AS device
    FROM agent_command
   WHERE tenant_id = $1 AND issued_at > now() - interval '1 hour' AND type = ANY($4::text[]) AND issued_by <> $5`;
/** Distinct devices that got $2 in the window ($3 minutes); whether $4 is among them. */
export const BLAST_COUNTS_SQL = `
  SELECT count(DISTINCT device_id) FILTER (WHERE device_id <> $4)::int AS others,
         bool_or(device_id = $4) AS counted
    FROM agent_command WHERE tenant_id = $1 AND type = $2 AND issued_at > now() - ($3::int * interval '1 minute') AND issued_by <> $5`;
/** Devices that got $2 since $3 (the current wave). */
export const WAVE_COUNT_SQL = `
  SELECT count(DISTINCT device_id)::int AS n, min(issued_at) AS started FROM agent_command
   WHERE tenant_id = $1 AND type = $2 AND issued_at > now() - ($3::int * interval '1 minute') AND issued_by <> $4`;
export const ACTIVE_FLEET_SQL = `SELECT count(*)::int AS n FROM device_agent WHERE tenant_id = $1 AND status = 'active'`;
export const DEVICE_GROUP_SQL = `SELECT device_group, platform, hostname, status FROM device_agent WHERE tenant_id = $1 AND device_id = $2`;

/** The latest agent_health of each kind for one device. */
export const DEVICE_HEALTH_EVENTS_SQL = `
  SELECT DISTINCT ON (raw_event->>'kind') raw_event->>'kind' AS kind, raw_event, occurred_at, event_type
    FROM security_event
   WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type IN ('agent_health', 'agent_tamper')
     AND occurred_at > now() - interval '30 days'
   ORDER BY raw_event->>'kind', occurred_at DESC`;
/** Circuit-breaker events of the last 30 days, newest first. */
export const BREAKER_EVENTS_SQL = `
  SELECT s.device_id, coalesce(s.hostname, a.hostname) AS hostname, s.occurred_at, s.raw_event
    FROM security_event s LEFT JOIN device_agent a ON a.tenant_id = s.tenant_id AND a.device_id = s.device_id
   WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'circuit_breaker'
     AND s.occurred_at > now() - interval '30 days'
   ORDER BY s.occurred_at DESC LIMIT 2000`;
export const TAMPER_EVENTS_SQL = `
  SELECT s.event_key, s.device_id, coalesce(s.hostname, a.hostname) AS hostname, s.occurred_at, s.received_at, s.severity,
         s.raw_event->>'kind' AS kind, s.raw_event, count(*) OVER()::int AS total
    FROM security_event s LEFT JOIN device_agent a ON a.tenant_id = s.tenant_id AND a.device_id = s.device_id
   WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'agent_tamper' AND s.occurred_at > now() - ($2::int * interval '1 day')
     AND ($3::text = '' OR s.device_id = $3)
   ORDER BY s.occurred_at DESC LIMIT $4 OFFSET $5`;
/** Tamper events received recently (alerts are idempotent per event key). */
export const RECENT_TAMPER_SQL = `
  SELECT s.event_key, s.device_id, s.occurred_at, s.severity, s.raw_event->>'kind' AS kind, s.raw_event
    FROM security_event s
   WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'agent_tamper' AND s.received_at > now() - interval '15 minutes'
   ORDER BY s.received_at LIMIT 500`;
/** Active agents silent for longer than $2 minutes, with their latest planned stop. */
export const SILENT_AGENTS_SQL = `
  SELECT a.device_id, a.hostname, a.last_heartbeat_at,
         (SELECT s.raw_event FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT'
             AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'planned_stop' AND s.occurred_at > a.last_heartbeat_at - interval '1 day'
           ORDER BY s.occurred_at DESC LIMIT 1) AS planned
    FROM device_agent a
   WHERE a.tenant_id = $1 AND a.status = 'active' AND a.last_heartbeat_at IS NOT NULL
     AND a.last_heartbeat_at < now() - ($2::int * interval '1 minute') AND a.last_heartbeat_at > now() - interval '7 days'
   LIMIT 1000`;

export const OFFLINE_STATE_SQL = `SELECT * FROM agent_offline_code_state WHERE tenant_id = $1 AND device_id = $2`;
export const OFFLINE_PENDING_SQL = `
  SELECT a.device_id, coalesce(o.generation, 1) AS generation
    FROM device_agent a LEFT JOIN agent_offline_code_state o ON o.tenant_id = a.tenant_id AND o.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status = 'active' AND a.last_heartbeat_at > now() - interval '1 hour'
     AND (o.device_id IS NULL OR o.delivered_generation IS DISTINCT FROM o.generation)
     AND (o.issued_at IS NULL OR o.issued_at < now() - interval '30 minutes')
   LIMIT $2`;
export const UPSERT_OFFLINE_ISSUED_SQL = `
  INSERT INTO agent_offline_code_state (tenant_id, device_id, generation, command_id, issued_at) VALUES ($1, $2, $3, $4, now())
  ON CONFLICT (tenant_id, device_id) DO UPDATE SET command_id = EXCLUDED.command_id, issued_at = now()`;
export const OFFLINE_DELIVERED_SQL = `
  UPDATE agent_offline_code_state o SET delivered_generation = o.generation
    FROM agent_command c
   WHERE o.tenant_id = $1 AND c.tenant_id = $1 AND c.id = o.command_id AND c.status = 'succeeded'
     AND o.delivered_generation IS DISTINCT FROM o.generation`;
/** A revealed code that was used (planned_stop via offline code) or is a week old: next generation. */
export const OFFLINE_ROTATE_SQL = `
  UPDATE agent_offline_code_state o SET generation = o.generation + 1, revealed_at = NULL, issued_at = NULL
   WHERE o.tenant_id = $1 AND o.revealed_at IS NOT NULL
     AND (o.revealed_at < now() - interval '7 days'
          OR EXISTS (SELECT 1 FROM security_event s WHERE s.tenant_id = $1 AND s.device_id = o.device_id AND s.source = 'AGENT'
                       AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'planned_stop'
                       AND s.raw_event->>'token_id' = 'offline-g' || o.generation::text))
  RETURNING o.device_id, o.generation`;

// ── Rollouts ───────────────────────────────────────────────────────────────

export const ROLLOUTS_SQL = `SELECT * FROM agent_rollout WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200`;
export const ROLLOUT_SQL = `SELECT * FROM agent_rollout WHERE tenant_id = $1 AND id = $2 FOR UPDATE`;
export const ROLLOUT_BY_VERSION_SQL = `SELECT * FROM agent_rollout WHERE tenant_id = $1 AND version = $2`;
export const RUNNING_ROLLOUTS_SQL = `SELECT * FROM agent_rollout WHERE tenant_id = $1 AND state = 'running' FOR UPDATE SKIP LOCKED`;
export const INSERT_ROLLOUT_SQL = `
  INSERT INTO agent_rollout (tenant_id, version, rings, soak_minutes, thresholds, pilot_groups, created_by)
  VALUES ($1, $2, $3::jsonb, $4, $5::jsonb, $6::text[], $7) RETURNING *`;
export const UPDATE_ROLLOUT_SQL = `
  UPDATE agent_rollout SET state = $3, current_ring = $4, ring_opened_at = $5, health = $6::jsonb, state_reason = $7, updated_at = now()
   WHERE tenant_id = $1 AND id = $2 RETURNING *`;
export const PINS_SQL = `SELECT device_group, version, reason, pinned_by, pinned_at FROM agent_version_pin WHERE tenant_id = $1 ORDER BY device_group`;
export const PIN_FOR_GROUP_SQL = `SELECT version FROM agent_version_pin WHERE tenant_id = $1 AND device_group = $2`;
export const UPSERT_PIN_SQL = `
  INSERT INTO agent_version_pin (tenant_id, device_group, version, reason, pinned_by) VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (tenant_id, device_group) DO UPDATE SET version = EXCLUDED.version, reason = EXCLUDED.reason, pinned_by = EXCLUDED.pinned_by, pinned_at = now()`;
export const DELETE_PIN_SQL = `DELETE FROM agent_version_pin WHERE tenant_id = $1 AND device_group = $2`;
export const AGENT_BINARY_BUILDS_SQL = `
  SELECT kind, version, platform, arch, sha256, size FROM agent_artifact_release
   WHERE tenant_id = $1 AND kind = 'ARTIFACT_KIND_AGENT_BINARY' AND version = $2`;
/** Devices that were offered, staged or run the version, with their health inputs. */
export const ROLLOUT_DEVICES_SQL = `
  SELECT a.device_id, a.platform, a.device_group, a.last_heartbeat_at, h.cpu_percent,
         h.update_status->'ARTIFACT_KIND_AGENT_BINARY'->>'state' AS update_state,
         (SELECT count(*) FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT'
             AND s.event_type = 'agent_tamper' AND s.raw_event->>'kind' = 'agent_killed' AND s.occurred_at >= $3)::int AS crashes,
         (SELECT count(*) FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT'
             AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'module_crash' AND s.occurred_at >= $3)::int AS module_crashes
    FROM device_agent a JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status = 'active'
     AND (a.agent_version = $2 OR h.update_notices->'ARTIFACT_KIND_AGENT_BINARY'->>'version' = $2
          OR h.update_status->'ARTIFACT_KIND_AGENT_BINARY'->>'version' = $2)`;
