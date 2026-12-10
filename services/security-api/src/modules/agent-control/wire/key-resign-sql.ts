/**
 * SQL of re-signing after a command-key switch (SR-22; migration
 * 1735970000000-AgentKeyResign). Shared by AgentKeyResignService and the
 * Postgres self-check, which runs exactly these statements as
 * `securityiq_app` under forced RLS.
 */

const JOB_COLUMNS = `j.device_id, j.rotation_id, j.state, j.switched_at, j.due_at, j.grace_ends_at, j.plan, j.deliveries,
  j.last_delivery_at, j.completed_at, j.outcome`;

/**
 * Queue the job when a device first reports the rotation's new key: only if
 * the hash it reported BEFORE this poll was not already the new key (so a
 * device enrolled on the new key gets none), once per device and rotation.
 * Run before DEVICE_KEY_REPORT_SQL in the same transaction.
 * $1 tenant, $2 device, $3 rotation id, $4 new key sha256, $5 now, $6 due_at, $7 grace_ends_at.
 */
export const RESIGN_QUEUE_SQL = `
  INSERT INTO agent_key_resign (tenant_id, device_id, rotation_id, state, switched_at, due_at, grace_ends_at, updated_at)
  SELECT $1::uuid, $2::text, $3::uuid, 'queued', $5::timestamptz, $6::timestamptz, $7::timestamptz, $5::timestamptz
  WHERE NOT EXISTS (
    SELECT 1 FROM agent_device_command_key k WHERE k.tenant_id = $1 AND k.device_id = $2 AND k.reported_sha256 = $4)
  ON CONFLICT (tenant_id, device_id, rotation_id) DO NOTHING
  RETURNING device_id, due_at`;

/**
 * The device's queued job that is due, with its rotation's new key and
 * state, locked (a concurrent poll of the same device skips it).
 * $1 tenant, $2 device, $3 now.
 */
export const RESIGN_DUE_SQL = `
  SELECT ${JOB_COLUMNS}, r.new_key_sha256, r.state AS rotation_state
  FROM agent_key_resign j JOIN agent_command_key_rotation r ON r.id = j.rotation_id AND r.tenant_id = j.tenant_id
  WHERE j.tenant_id = $1 AND j.device_id = $2 AND j.state = 'queued' AND j.due_at <= $3::timestamptz
  ORDER BY j.due_at LIMIT 1
  FOR UPDATE OF j SKIP LOCKED`;

/** The device's planned, queued job (to confirm statuses), locked. $1 tenant, $2 device. */
export const RESIGN_OPEN_SQL = `
  SELECT ${JOB_COLUMNS} FROM agent_key_resign j
  WHERE j.tenant_id = $1 AND j.device_id = $2 AND j.state = 'queued' AND j.plan IS NOT NULL
  ORDER BY j.due_at LIMIT 1
  FOR UPDATE OF j`;

/** Store the plan after a delivery or a status. $1 tenant, $2 device, $3 rotation, $4 plan json, $5 now, $6 delivered (bool). */
export const RESIGN_SAVE_SQL = `
  UPDATE agent_key_resign
  SET plan = $4::jsonb, updated_at = $5::timestamptz,
      deliveries = deliveries + CASE WHEN $6::boolean THEN 1 ELSE 0 END,
      last_delivery_at = CASE WHEN $6::boolean THEN $5::timestamptz ELSE last_delivery_at END
  WHERE tenant_id = $1 AND device_id = $2 AND rotation_id = $3::uuid AND state = 'queued'
  RETURNING device_id`;

/** Finish a job: done or abandoned. $1 tenant, $2 device, $3 rotation, $4 state, $5 plan json (or NULL), $6 now, $7 outcome. */
export const RESIGN_FINISH_SQL = `
  UPDATE agent_key_resign
  SET state = $4, plan = coalesce($5::jsonb, plan), completed_at = $6::timestamptz, outcome = $7, updated_at = $6::timestamptz
  WHERE tenant_id = $1 AND device_id = $2 AND rotation_id = $3::uuid AND state = 'queued'
  RETURNING device_id`;

/** Abandon every queued job whose grace period is over. $1 tenant, $2 now. */
export const RESIGN_EXPIRE_SQL = `
  UPDATE agent_key_resign
  SET state = 'abandoned', completed_at = $2::timestamptz, updated_at = $2::timestamptz,
      outcome = 'the grace period ended before every re-signed item was confirmed'
  WHERE tenant_id = $1 AND state = 'queued' AND grace_ends_at <= $2::timestamptz
  RETURNING device_id, rotation_id`;

/** Progress per state for one rotation. $1 tenant, $2 rotation. */
export const RESIGN_PROGRESS_SQL = `
  SELECT count(*) FILTER (WHERE state = 'queued') AS queued,
         count(*) FILTER (WHERE state = 'queued' AND plan IS NOT NULL) AS in_progress,
         count(*) FILTER (WHERE state = 'done') AS done,
         count(*) FILTER (WHERE state = 'abandoned') AS abandoned
  FROM agent_key_resign WHERE tenant_id = $1 AND rotation_id = $2::uuid`;
