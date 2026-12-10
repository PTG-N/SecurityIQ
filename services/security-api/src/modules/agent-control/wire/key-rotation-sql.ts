/**
 * SQL of command-key rotation (SR-22; migration
 * 1735960000000-AgentCommandKeyRotation). Shared by CommandKeyService,
 * AgentKeyRotationService and the Postgres self-check, so the self-check runs
 * exactly these statements as `securityiq_app` under forced RLS.
 */

const ROTATION_COLUMNS = `id, state, provider, old_key_ref, old_key_sha256, new_key_ref, new_key_sha256,
  encode(new_public_key, 'hex') AS new_public_key, not_before, grace_ends_at`;

/** The rotation that decides signing: the active one, else the latest completed. $1 tenant. */
export const KEY_ROTATION_CURRENT_SQL = `
  SELECT ${ROTATION_COLUMNS}
  FROM agent_command_key_rotation WHERE tenant_id = $1
  ORDER BY (state = 'active') DESC, created_at DESC LIMIT 1`;

/** Serialises rotation starts per tenant (transaction-scoped). $1 tenant. */
export const KEY_ROTATION_LOCK_SQL = `SELECT pg_advisory_xact_lock(hashtextextended('agent_command_key_rotation/' || $1::text, 0))`;

/** The active rotation, if any. $1 tenant. */
export const KEY_ROTATION_ACTIVE_SQL = `
  SELECT ${ROTATION_COLUMNS} FROM agent_command_key_rotation WHERE tenant_id = $1 AND state = 'active'`;

/**
 * Record a rotation. The partial unique index refuses a second active one
 * (23505) even if the lock were bypassed.
 * $1 tenant, $2 provider, $3 old ref, $4 old sha256, $5 new ref, $6 new sha256,
 * $7 new public key (base64), $8 not_before, $9 actor.
 */
export const KEY_ROTATION_INSERT_SQL = `
  INSERT INTO agent_command_key_rotation
    (tenant_id, state, provider, old_key_ref, old_key_sha256, new_key_ref, new_key_sha256, new_public_key,
     not_before, grace_ends_at, created_by)
  VALUES ($1, 'active', $2, $3, $4, $5, $6, decode($7, 'base64'), $8::timestamptz, $8::timestamptz + interval '24 hours', $9)
  RETURNING ${ROTATION_COLUMNS}`;

/** Active rotations whose grace period is over, locked. $1 tenant, $2 now. */
export const KEY_ROTATION_DUE_SQL = `
  SELECT ${ROTATION_COLUMNS} FROM agent_command_key_rotation
  WHERE tenant_id = $1 AND state = 'active' AND grace_ends_at <= $2::timestamptz
  FOR UPDATE`;

/**
 * Flag every active device of the tenant that never reported the new key
 * (and is not already flagged) for re-enrolment. Returns the device ids.
 * $1 tenant, $2 rotation id, $3 now, $4 new key sha256.
 */
export const KEY_ROTATION_FLAG_DEVICES_SQL = `
  INSERT INTO agent_device_command_key (tenant_id, device_id, needs_reenrolment, flagged_at, flagged_rotation_id, updated_at)
  SELECT a.tenant_id, a.device_id, true, $3::timestamptz, $2::uuid, $3::timestamptz
  FROM device_agent a
  LEFT JOIN agent_device_command_key k ON k.tenant_id = a.tenant_id AND k.device_id = a.device_id
  WHERE a.tenant_id = $1 AND a.status <> 'revoked'
    AND k.reported_sha256 IS DISTINCT FROM $4
    AND NOT coalesce(k.needs_reenrolment, false)
  ON CONFLICT (tenant_id, device_id) DO UPDATE
    SET needs_reenrolment = true, flagged_at = EXCLUDED.flagged_at,
        flagged_rotation_id = EXCLUDED.flagged_rotation_id, updated_at = EXCLUDED.updated_at
  RETURNING device_id`;

/** Retire the old key: active → completed. $1 tenant, $2 rotation id, $3 now, $4 devices flagged. */
export const KEY_ROTATION_COMPLETE_SQL = `
  UPDATE agent_command_key_rotation
  SET state = 'completed', completed_at = $3::timestamptz, devices_flagged = $4
  WHERE tenant_id = $1 AND id = $2 AND state = 'active'
  RETURNING id`;

/** One device's key state. $1 tenant, $2 device. */
export const DEVICE_KEY_STATE_SQL = `
  SELECT reported_sha256, needs_reenrolment, rotation_id, rotation_signature
  FROM agent_device_command_key WHERE tenant_id = $1 AND device_id = $2`;

/** Record the key hash a device reported in a SessionRequest. $1 tenant, $2 device, $3 sha256, $4 now. */
export const DEVICE_KEY_REPORT_SQL = `
  INSERT INTO agent_device_command_key (tenant_id, device_id, reported_sha256, reported_at, updated_at)
  VALUES ($1, $2, $3, $4::timestamptz, $4::timestamptz)
  ON CONFLICT (tenant_id, device_id) DO UPDATE
    SET reported_sha256 = EXCLUDED.reported_sha256, reported_at = EXCLUDED.reported_at, updated_at = EXCLUDED.updated_at
    WHERE agent_device_command_key.reported_sha256 IS DISTINCT FROM EXCLUDED.reported_sha256
       OR agent_device_command_key.reported_at < EXCLUDED.reported_at - interval '10 minutes'`;

/**
 * Cache the signed key_rotation notice for a device (signed once per device
 * and rotation). $1 tenant, $2 device, $3 rotation id, $4 signature base64, $5 now.
 */
export const DEVICE_KEY_NOTICE_SQL = `
  INSERT INTO agent_device_command_key (tenant_id, device_id, rotation_id, rotation_signature, rotation_sent_at, updated_at)
  VALUES ($1, $2, $3, $4, $5::timestamptz, $5::timestamptz)
  ON CONFLICT (tenant_id, device_id) DO UPDATE
    SET rotation_id = EXCLUDED.rotation_id, rotation_signature = EXCLUDED.rotation_signature,
        rotation_sent_at = EXCLUDED.rotation_sent_at, updated_at = EXCLUDED.updated_at`;

/**
 * (Re-)enrolment: the device pinned `$3` in its EnrolResponse, so that is its
 * key, and a re-enrolment clears the flag. $1 tenant, $2 device, $3 sha256, $4 now.
 */
export const DEVICE_KEY_ENROLLED_SQL = `
  INSERT INTO agent_device_command_key (tenant_id, device_id, reported_sha256, reported_at, needs_reenrolment, updated_at)
  VALUES ($1, $2, $3, $4::timestamptz, false, $4::timestamptz)
  ON CONFLICT (tenant_id, device_id) DO UPDATE
    SET reported_sha256 = EXCLUDED.reported_sha256, reported_at = EXCLUDED.reported_at,
        needs_reenrolment = false, flagged_at = NULL, flagged_rotation_id = NULL,
        rotation_id = NULL, rotation_signature = NULL, rotation_sent_at = NULL, updated_at = EXCLUDED.updated_at`;

/** Rotation progress for the console. $1 tenant, $2 new key sha256. */
export const KEY_ROTATION_PROGRESS_SQL = `
  SELECT
    count(*) FILTER (WHERE a.status <> 'revoked') AS devices,
    count(*) FILTER (WHERE a.status <> 'revoked' AND k.reported_sha256 = $2) AS reporting_new_key,
    count(*) FILTER (WHERE a.status <> 'revoked' AND k.needs_reenrolment) AS needs_reenrolment
  FROM device_agent a
  LEFT JOIN agent_device_command_key k ON k.tenant_id = a.tenant_id AND k.device_id = a.device_id
  WHERE a.tenant_id = $1`;

/** Rotation history, newest first. $1 tenant, $2 limit. */
export const KEY_ROTATION_LIST_SQL = `
  SELECT id, state, provider, old_key_sha256, new_key_sha256, not_before, grace_ends_at,
         created_by, created_at, completed_at, devices_flagged
  FROM agent_command_key_rotation WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`;
