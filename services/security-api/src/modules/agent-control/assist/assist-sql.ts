/**
 * SQL for remote assistance (decision 14 D2). Fixed text, parameters only.
 * Every query runs with the tenant bound (forced RLS) and also filters on
 * tenant_id.
 */

const SESSION_COLUMNS = `id, device_id, relay_key, technician_id, technician, reason, ticket, minutes, status, requires_approval,
  approved_by, decided_by, decided_at, decision_note, requested_at, issued_at, ends_at, command_id, end_command_id,
  consent, consent_at, started_at, ended_at, end_reason, frames, bytes, relay_stats, viewed_by`;

export const GET_SETTINGS_SQL = `
  SELECT require_second_approver, max_session_minutes, updated_by, updated_at FROM assist_setting WHERE tenant_id = $1`;

/** $1 tenant, $2 require approver, $3 max minutes, $4 actor. */
export const UPSERT_SETTINGS_SQL = `
  INSERT INTO assist_setting (tenant_id, require_second_approver, max_session_minutes, updated_by)
  VALUES ($1, $2, $3, $4)
  ON CONFLICT (tenant_id) DO UPDATE SET require_second_approver = EXCLUDED.require_second_approver,
    max_session_minutes = EXCLUDED.max_session_minutes, updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING require_second_approver, max_session_minutes, updated_by, updated_at`;

/** Relays with their gateway: $1 tenant. */
export const LIST_RELAYS_SQL = `
  SELECT r.gateway_key, r.viewer_url, r.enabled AS relay_enabled, r.updated_by, r.updated_at, r.last_seen_at,
         g.address, g.server_name, g.certificate_pem, g.certificate_sha256, g.device_id, coalesce(g.enabled, false) AS gateway_enabled
    FROM assist_relay r
    LEFT JOIN access_gateway g ON g.tenant_id = r.tenant_id AND g.gateway_key = r.gateway_key
   WHERE r.tenant_id = $1 ORDER BY r.gateway_key`;

/** $1 tenant, $2 key. */
export const GATEWAY_EXISTS_SQL = `SELECT gateway_key FROM access_gateway WHERE tenant_id = $1 AND gateway_key = $2`;

/** $1 tenant, $2 key, $3 viewer url, $4 enabled, $5 actor. */
export const UPSERT_RELAY_SQL = `
  INSERT INTO assist_relay (tenant_id, gateway_key, viewer_url, enabled, updated_by)
  VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (tenant_id, gateway_key) DO UPDATE SET viewer_url = EXCLUDED.viewer_url, enabled = EXCLUDED.enabled,
    updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING gateway_key, viewer_url, enabled, updated_by, updated_at`;

/** The relay of a gateway device: $1 tenant, $2 key, $3 device. */
export const RELAY_FOR_DEVICE_SQL = `
  SELECT r.gateway_key, r.enabled AS relay_enabled, g.enabled AS gateway_enabled
    FROM assist_relay r JOIN access_gateway g ON g.tenant_id = r.tenant_id AND g.gateway_key = r.gateway_key
   WHERE r.tenant_id = $1 AND r.gateway_key = $2 AND g.device_id = $3`;

export const RELAY_SEEN_SQL = `UPDATE assist_relay SET last_seen_at = now() WHERE tenant_id = $1 AND gateway_key = $2`;

/** Open sessions of a relay, with the device's active certificate hashes: $1 tenant, $2 relay. */
export const OPEN_SESSIONS_FOR_RELAY_SQL = `
  SELECT s.id, s.device_id, s.technician, s.ends_at, s.viewer_token_sha256,
         (SELECT array_agg(c.fingerprint_sha256) FROM agent_certificate c
           WHERE c.tenant_id = s.tenant_id AND c.device_id = s.device_id AND c.status = 'issued'
             AND c.revoked_at IS NULL AND c.fingerprint_sha256 IS NOT NULL
             AND (c.not_after IS NULL OR c.not_after > now())) AS certs
    FROM assist_session s
   WHERE s.tenant_id = $1 AND s.relay_key = $2 AND s.status IN ('issued', 'active') AND s.ends_at > now()
   ORDER BY s.id LIMIT 1000`;

/** $1 tenant, $2 session id, $3 relay, $4 stats json. Only a session of that relay. */
export const SET_RELAY_STATS_SQL = `
  UPDATE assist_session SET relay_stats = $4::jsonb WHERE tenant_id = $1 AND id = $2 AND relay_key = $3`;

/** $1 tenant .. see columns. */
export const INSERT_SESSION_SQL = `
  INSERT INTO assist_session (tenant_id, device_id, relay_key, technician_id, technician, reason, ticket, minutes, status, requires_approval)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
  RETURNING ${SESSION_COLUMNS}`;

export const GET_SESSION_SQL = `SELECT ${SESSION_COLUMNS}, viewer_token FROM assist_session WHERE tenant_id = $1 AND id = $2`;

/** $1 tenant, $2 limit, $3 device ('' = all), $4 status ('' = all). */
export const LIST_SESSIONS_SQL = `
  SELECT ${SESSION_COLUMNS} FROM assist_session
   WHERE tenant_id = $1 AND ($3 = '' OR device_id = $3) AND ($4 = '' OR status = $4)
   ORDER BY requested_at DESC LIMIT $2`;

/** Sessions the sweep looks at: $1 tenant. */
export const OPEN_SESSIONS_SQL = `
  SELECT ${SESSION_COLUMNS} FROM assist_session WHERE tenant_id = $1 AND status IN ('issued', 'active') ORDER BY requested_at LIMIT 1000`;

/** $1 tenant, $2 id, $3 approver, $4 note, $5 new status. Only from awaiting_approval. */
export const DECIDE_SQL = `
  UPDATE assist_session SET status = $5, approved_by = CASE WHEN $5 = 'rejected' THEN NULL ELSE $3 END,
         decided_by = $3, decided_at = now(), decision_note = $4
   WHERE tenant_id = $1 AND id = $2 AND status = 'awaiting_approval'
   RETURNING ${SESSION_COLUMNS}`;

/** $1 tenant, $2 id, $3 command id, $4 ends_at, $5 token, $6 token sha. */
export const MARK_ISSUED_SQL = `
  UPDATE assist_session SET status = 'issued', command_id = $3, issued_at = now(), ends_at = $4, viewer_token = $5, viewer_token_sha256 = $6
   WHERE tenant_id = $1 AND id = $2 AND status = 'awaiting_approval' AND command_id IS NULL
   RETURNING ${SESSION_COLUMNS}`;

/** $1 tenant, $2 id, $3 end command id. */
export const SET_END_COMMAND_SQL = `
  UPDATE assist_session SET end_command_id = $3 WHERE tenant_id = $1 AND id = $2 AND end_command_id IS NULL RETURNING id`;

/** $1 tenant, $2 id, then the reconciled fields; status change clears the token when finished. */
export const APPLY_UPDATE_SQL = `
  UPDATE assist_session SET
    status = coalesce($3, status), consent = coalesce($4, consent), consent_at = coalesce($5, consent_at),
    started_at = coalesce($6, started_at), ended_at = coalesce($7, ended_at), end_reason = coalesce($8, end_reason),
    frames = coalesce($9, frames), bytes = coalesce($10, bytes),
    viewer_token = CASE WHEN coalesce($3, status) IN ('issued', 'active') THEN viewer_token ELSE NULL END
   WHERE tenant_id = $1 AND id = $2 AND status IN ('issued', 'active')
   RETURNING ${SESSION_COLUMNS}`;

/** $1 tenant, $2 id, $3 user: record a viewer once. Returns a row only the first time. */
export const ADD_VIEWER_SQL = `
  UPDATE assist_session SET viewed_by = array_append(viewed_by, $3)
   WHERE tenant_id = $1 AND id = $2 AND NOT ($3 = ANY (viewed_by)) RETURNING id`;

/** The device's assist events for a START command: $1 tenant, $2 device, $3 command id. */
export const SESSION_EVENTS_SQL = `
  SELECT event_type, occurred_at, raw_event, response_status FROM security_event
   WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT'
     AND event_type IN ('assist_session_consent', 'assist_session_start', 'assist_session_end')
     AND metadata -> 'agent' ->> 'command_id' = $3
   ORDER BY occurred_at, event_key LIMIT 20`;

export const COMMAND_SQL = `SELECT status, result, finished_at FROM agent_command WHERE tenant_id = $1 AND id = $2`;

/** An active agent: $1 tenant, $2 device. */
export const ACTIVE_AGENT_SQL = `SELECT device_id, platform FROM device_agent WHERE tenant_id = $1 AND device_id = $2 AND status = 'active'`;

/** The signed-in user's e-mail: $1 tenant, $2 user id. */
export const USER_EMAIL_SQL = `SELECT email FROM app_user WHERE tenant_id = $1 AND id::text = $2`;
