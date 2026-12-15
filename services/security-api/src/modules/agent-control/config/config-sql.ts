/**
 * SQL for configuration enforcement (batch F3). Fixed text, parameters only.
 * Every query runs with the tenant bound (forced RLS) and also filters on
 * tenant_id.
 */

export const LIST_BASELINES_SQL = `
  SELECT baseline_key, name, description, version, items, digest, created_by, updated_by, created_at, updated_at
    FROM config_baseline WHERE tenant_id = $1 ORDER BY baseline_key`;

export const GET_BASELINE_SQL = `
  SELECT baseline_key, name, description, version, items, digest, created_by, updated_by, created_at, updated_at
    FROM config_baseline WHERE tenant_id = $1 AND baseline_key = $2`;

/** Insert, or update and bump the version when the items, name or description changed. */
export const UPSERT_BASELINE_SQL = `
  INSERT INTO config_baseline (tenant_id, baseline_key, name, description, items, digest, created_by, updated_by)
  VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $7)
  ON CONFLICT (tenant_id, baseline_key) DO UPDATE
     SET name = EXCLUDED.name, description = EXCLUDED.description, items = EXCLUDED.items, digest = EXCLUDED.digest,
         version = config_baseline.version + 1, updated_by = EXCLUDED.updated_by, updated_at = now()
   WHERE config_baseline.digest <> EXCLUDED.digest OR config_baseline.name <> EXCLUDED.name
      OR config_baseline.description <> EXCLUDED.description
  RETURNING baseline_key, name, description, version, items, digest, updated_at`;

export const DELETE_BASELINE_SQL = `
  DELETE FROM config_baseline b WHERE b.tenant_id = $1 AND b.baseline_key = $2
     AND NOT EXISTS (SELECT 1 FROM config_assignment a WHERE a.tenant_id = b.tenant_id AND a.baseline_key = b.baseline_key)
  RETURNING baseline_key`;

export const LIST_ASSIGNMENTS_SQL = `
  SELECT a.device_group, a.baseline_key, a.requested_by, a.requested_at, a.approved_by, a.approved_at,
         a.approved_digest, a.approved_version, b.digest, b.version, b.items,
         (SELECT count(*)::int FROM device_agent d
           WHERE d.tenant_id = a.tenant_id AND d.device_group = a.device_group AND d.status = 'active') AS device_count
    FROM config_assignment a
    JOIN config_baseline b ON b.tenant_id = a.tenant_id AND b.baseline_key = a.baseline_key
   WHERE a.tenant_id = $1
   ORDER BY a.device_group`;

/** A new or changed assignment always starts unapproved. */
export const UPSERT_ASSIGNMENT_SQL = `
  INSERT INTO config_assignment (tenant_id, device_group, baseline_key, requested_by)
  VALUES ($1, $2, $3, $4)
  ON CONFLICT (tenant_id, device_group) DO UPDATE
     SET baseline_key = EXCLUDED.baseline_key, requested_by = EXCLUDED.requested_by, requested_at = now(),
         approved_by = NULL, approved_at = NULL, approved_digest = NULL, approved_version = NULL
  RETURNING device_group, baseline_key, requested_by, requested_at`;

/** Approval by someone other than the requester (the CHECK enforces it too). */
export const APPROVE_ASSIGNMENT_SQL = `
  UPDATE config_assignment SET approved_by = $3, approved_at = now(), approved_digest = $4, approved_version = $5
   WHERE tenant_id = $1 AND device_group = $2 AND requested_by <> $3
  RETURNING device_group, baseline_key, approved_by, approved_at, approved_digest, approved_version`;

export const DELETE_ASSIGNMENT_SQL = `
  DELETE FROM config_assignment WHERE tenant_id = $1 AND device_group = $2 RETURNING device_group`;

export const GROUP_DEVICES_SQL = `
  SELECT device_id, hostname, platform, device_group, last_heartbeat_at
    FROM device_agent WHERE tenant_id = $1 AND device_group = $2 AND status = 'active'
   ORDER BY device_id`;

export const DEVICE_SQL = `
  SELECT device_id, hostname, platform, device_group, status FROM device_agent WHERE tenant_id = $1 AND device_id = $2`;

export const DEVICE_COMMANDS_SQL = `
  SELECT id, params->>'items' AS items, status, issued_at, approval_ref, result
    FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND type = 'APPLY_CONFIG_BASELINE'
   ORDER BY issued_at DESC LIMIT 20`;

export const DEVICE_DRIFTS_SQL = `
  SELECT occurred_at, raw_event->>'remediation_id' AS remediation_id, raw_event->>'mode' AS mode,
         COALESCE((raw_event->>'reapplied')::boolean, false) AS reapplied,
         raw_event->>'outcome' AS outcome, raw_event->>'reason' AS reason
    FROM security_event
   WHERE tenant_id = $1 AND device_id = $2 AND event_type = 'config_drift' AND occurred_at > now() - interval '7 days'
   ORDER BY occurred_at DESC LIMIT 200`;

/** The latest config_change per remediation on one device. */
export const LATEST_CHANGES_SQL = `
  SELECT DISTINCT ON (raw_event->>'remediation_id')
         occurred_at, raw_event->>'remediation_id' AS remediation_id, raw_event->>'outcome' AS outcome,
         raw_event->>'post_check' AS post_check, raw_event->>'reason' AS reason, raw_event->>'trigger' AS trigger
    FROM security_event
   WHERE tenant_id = $1 AND device_id = $2 AND event_type = 'config_change'
   ORDER BY raw_event->>'remediation_id', occurred_at DESC`;

/** Devices with a drift the agent did not re-apply in the last 10 minutes (reconcile tick). */
export const FRESH_UNHANDLED_DRIFT_DEVICES_SQL = `
  SELECT DISTINCT device_id FROM security_event
   WHERE tenant_id = $1 AND event_type = 'config_drift' AND occurred_at > now() - interval '10 minutes'
     AND raw_event->>'reapplied' = 'false' AND raw_event->>'mode' = 'enforce_continuous'`;

/** Enforcement results and drift history (newest first), optionally for one device. */
export const RECENT_CONFIG_EVENTS_SQL = `
  SELECT event_key, event_type, occurred_at, device_id, hostname, severity, rule_id, rule_description, response_status, raw_event
    FROM security_event
   WHERE tenant_id = $1 AND event_type = ANY($2::text[]) AND ($3::text IS NULL OR device_id = $3)
   ORDER BY occurred_at DESC LIMIT $4`;
