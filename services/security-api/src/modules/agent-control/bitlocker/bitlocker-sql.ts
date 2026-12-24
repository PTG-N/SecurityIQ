/**
 * SQL for BitLocker escrow (decision 17, SME MGT-02.1). Fixed text,
 * parameters only; every query runs with the tenant bound (forced RLS) and
 * also filters on tenant_id. No query returns key material except
 * KEY_FOR_REVEAL_SQL, used only by the single reveal.
 */

/**
 * Per active device: the latest bitlocker_status of every volume (14 days),
 * the module's health, and the live escrow rows (protector ids only).
 * $1 tenant, $2 device ('' = all).
 */
export const FLEET_SQL = `
  SELECT a.device_id, a.hostname, a.platform, a.device_group, a.last_heartbeat_at,
         (SELECT m FROM jsonb_array_elements(COALESCE(h.module_health, '[]'::jsonb)) m WHERE m ->> 'module' = 'bitlocker' LIMIT 1) AS module_health,
         COALESCE((SELECT jsonb_agg(jsonb_build_object('occurred_at', v.occurred_at, 'raw', v.raw_event) ORDER BY v.raw_event ->> 'volume')
            FROM (SELECT DISTINCT ON (e.raw_event ->> 'volume') e.occurred_at, e.raw_event FROM security_event e
                   WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.event_type = 'bitlocker_status' AND e.source = 'AGENT'
                     AND e.occurred_at > now() - interval '14 days'
                   ORDER BY e.raw_event ->> 'volume', e.occurred_at DESC) v), '[]'::jsonb) AS volumes,
         COALESCE((SELECT jsonb_agg(jsonb_build_object('id', k.id, 'volume', k.volume, 'protector_id', k.protector_id,
                     'escrowed_at', k.escrowed_at, 'view_count', k.view_count, 'last_viewed_at', k.last_viewed_at) ORDER BY k.escrowed_at DESC)
            FROM bitlocker_recovery_key k WHERE k.tenant_id = a.tenant_id AND k.device_id = a.device_id AND k.superseded_at IS NULL), '[]'::jsonb) AS escrowed
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
   WHERE a.tenant_id = $1 AND a.status = 'active' AND ($2 = '' OR a.device_id = $2)
   ORDER BY a.device_id
   LIMIT 5000`;

/** Escrow history (no key material). $1 tenant, $2 device. */
export const HISTORY_SQL = `
  SELECT id, volume, protector_id, escrowed_at, superseded_at, view_count, last_viewed_at, command_id, provider, escrow_key_id
    FROM bitlocker_recovery_key WHERE tenant_id = $1 AND device_id = $2 ORDER BY escrowed_at DESC LIMIT 200`;

/** bitlocker_escrow events. $1 tenant, $2 device. */
export const ESCROW_EVENTS_SQL = `
  SELECT event_key, occurred_at, raw_event FROM security_event
   WHERE tenant_id = $1 AND device_id = $2 AND event_type = 'bitlocker_escrow' AND source = 'AGENT'
   ORDER BY occurred_at DESC LIMIT 100`;

/** The open command an escrow message names. $1 tenant, $2 device, $3 command id. */
export const OPEN_ESCROW_COMMAND_SQL = `
  SELECT id, type, status FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND id::text = $3
     AND type IN ('ESCROW_BITLOCKER_KEY', 'ROTATE_BITLOCKER_KEY', 'ENABLE_BITLOCKER')
     AND status IN ('queued', 'delivered', 'accepted')`;

/** Supersede the live row of a protector. $1 tenant, $2 device, $3 protector. */
export const SUPERSEDE_SQL = `
  UPDATE bitlocker_recovery_key SET superseded_at = now()
   WHERE tenant_id = $1 AND device_id = $2 AND protector_id = $3 AND superseded_at IS NULL`;

/** $1 tenant .. $12 command. */
export const INSERT_KEY_SQL = `
  INSERT INTO bitlocker_recovery_key (tenant_id, device_id, volume, protector_id, ciphertext, iv, tag, wrapped_key, kek_ref, provider,
                                      escrow_key_id, command_id)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
  RETURNING id, escrowed_at`;

/** Live row for a request (protector id, or the newest of a volume). $1 tenant, $2 device, $3 protector ('' = any), $4 volume. */
export const LIVE_KEY_SQL = `
  SELECT id, volume, protector_id FROM bitlocker_recovery_key
   WHERE tenant_id = $1 AND device_id = $2 AND superseded_at IS NULL AND ($3 = '' OR protector_id = $3) AND volume = $4
   ORDER BY escrowed_at DESC LIMIT 1`;

export const REQUEST_COLUMNS = `r.id, r.device_id, r.volume, r.protector_id, r.key_id, r.reason, r.ticket, r.status, r.requested_by, r.requested_at,
  r.approved_by, r.decided_at, r.decision_note, r.revealed_at, r.rotate_command_id,
  (SELECT a.hostname FROM device_agent a WHERE a.tenant_id = r.tenant_id AND a.device_id = r.device_id) AS hostname`;

export const LIST_REQUESTS_SQL = `
  SELECT ${REQUEST_COLUMNS} FROM bitlocker_recovery_request r WHERE r.tenant_id = $1 ORDER BY r.requested_at DESC LIMIT $2`;

export const GET_REQUEST_SQL = `
  SELECT ${REQUEST_COLUMNS} FROM bitlocker_recovery_request r WHERE r.tenant_id = $1 AND r.id = $2::uuid`;

/** Rate limits: requests by this requester and for this device in 24 h. $1 tenant, $2 requester, $3 device. */
export const RATE_SQL = `
  SELECT count(*) FILTER (WHERE requested_by = $2)::int AS by_user, count(*) FILTER (WHERE device_id = $3)::int AS by_device
    FROM bitlocker_recovery_request WHERE tenant_id = $1 AND requested_at > now() - interval '24 hours'`;

/** $1 tenant, $2 device, $3 volume, $4 protector, $5 key id, $6 reason, $7 ticket, $8 requester. */
export const INSERT_REQUEST_SQL = `
  INSERT INTO bitlocker_recovery_request (tenant_id, device_id, volume, protector_id, key_id, reason, ticket, requested_by)
  VALUES ($1, $2, $3, $4, $5::uuid, $6, $7, $8) RETURNING id`;

/** $1 tenant, $2 id, $3 approver, $4 note: only pending, never by the requester. */
export const APPROVE_REQUEST_SQL = `
  UPDATE bitlocker_recovery_request SET status = 'approved', approved_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval' AND requested_by <> $3
  RETURNING id`;

export const REJECT_REQUEST_SQL = `
  UPDATE bitlocker_recovery_request SET status = 'rejected', decided_at = now(), decision_note = $3
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'pending_approval'
  RETURNING id`;

/** Expire approvals not revealed within 30 minutes. $1 tenant. */
export const EXPIRE_REQUESTS_SQL = `
  UPDATE bitlocker_recovery_request SET status = 'expired'
   WHERE tenant_id = $1 AND status = 'approved' AND decided_at < now() - interval '30 minutes'`;

/**
 * Mark the single reveal: requester only, approved, within 30 minutes.
 * $1 tenant, $2 id, $3 requester, $4 ip.
 */
export const MARK_REVEALED_SQL = `
  UPDATE bitlocker_recovery_request SET status = 'revealed', revealed_at = now(), reveal_ip = $4
   WHERE tenant_id = $1 AND id = $2::uuid AND status = 'approved' AND requested_by = $3 AND approved_by IS NOT NULL
     AND decided_at > now() - interval '30 minutes'
  RETURNING id, device_id, volume, protector_id, key_id`;

/** Key material for the one reveal. $1 tenant, $2 key id. */
export const KEY_FOR_REVEAL_SQL = `
  SELECT id, device_id, protector_id, ciphertext, iv, tag, wrapped_key, kek_ref, provider, superseded_at
    FROM bitlocker_recovery_key WHERE tenant_id = $1 AND id = $2::uuid`;

export const COUNT_VIEW_SQL = `
  UPDATE bitlocker_recovery_key SET view_count = view_count + 1, last_viewed_at = now() WHERE tenant_id = $1 AND id = $2::uuid`;

export const SET_ROTATE_SQL = `
  UPDATE bitlocker_recovery_request SET rotate_command_id = $3 WHERE tenant_id = $1 AND id = $2::uuid`;

export const GET_SETTINGS_SQL = `SELECT auto_escrow, rotate_after_view, updated_by, updated_at FROM bitlocker_settings WHERE tenant_id = $1`;

export const UPSERT_SETTINGS_SQL = `
  INSERT INTO bitlocker_settings (tenant_id, auto_escrow, rotate_after_view, updated_by) VALUES ($1, $2, $3, $4)
  ON CONFLICT (tenant_id) DO UPDATE SET auto_escrow = EXCLUDED.auto_escrow, rotate_after_view = EXCLUDED.rotate_after_view,
    updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING auto_escrow, rotate_after_view, updated_by, updated_at`;

/** An ESCROW command issued for the device in the last hour. $1 tenant, $2 device. */
export const RECENT_ESCROW_COMMAND_SQL = `
  SELECT 1 FROM agent_command WHERE tenant_id = $1 AND device_id = $2 AND type = 'ESCROW_BITLOCKER_KEY'
     AND issued_at > now() - interval '1 hour' LIMIT 1`;
