/**
 * The SQL behind artefact uploads (agent_artefact_upload, migration
 * 1735910000000). Shared by AgentArtefactUploadService and the Postgres
 * self-check, which runs these exact statements as `securityiq_app` under
 * forced RLS. Every statement also filters on tenant_id ($1).
 */

/** The command an upload is bound to ($1 tenant, $2 command id). */
export const UPLOAD_COMMAND_SQL = `
  SELECT id, device_id, type, status, issued_at, expires_at, final_deadline_at, result, response_action_id
    FROM agent_command WHERE tenant_id = $1 AND id = $2`;

const UPLOAD_COLUMNS = `id, command_id, device_id, artefact_id, sha256, size, chunks, format, state, storage_key,
       detail, stored_at, expires_at, deleted_at, created_at`;

/**
 * One upload per command: the first chunk creates the row, every later
 * request finds it ($1 tenant, $2 device, $3 command, $4 sha256, $5 size,
 * $6 chunks). Returns nothing when the row already exists.
 */
export const CLAIM_UPLOAD_SQL = `
  INSERT INTO agent_artefact_upload (tenant_id, device_id, command_id, sha256, size, chunks, state)
  VALUES ($1, $2, $3, $4, $5, $6, 'receiving')
  ON CONFLICT (command_id) DO NOTHING
  RETURNING ${UPLOAD_COLUMNS}`;

/** The upload for a command ($1 tenant, $2 command id). */
export const UPLOAD_FOR_COMMAND_SQL = `
  SELECT ${UPLOAD_COLUMNS} FROM agent_artefact_upload WHERE tenant_id = $1 AND command_id = $2`;

/** The same row, locked: `complete` runs once per upload at a time. */
export const LOCK_UPLOAD_FOR_COMMAND_SQL = `${UPLOAD_FOR_COMMAND_SQL} FOR UPDATE`;

/**
 * receiving → complete ($1 tenant, $2 upload id, $3 artefact id, $4 format,
 * $5 storage key, $6 retention days). Conditional on `receiving`, so two
 * completes cannot both apply. Times come from the database clock.
 */
export const COMPLETE_UPLOAD_SQL = `
  UPDATE agent_artefact_upload
     SET state = 'complete', artefact_id = $3, format = $4, storage_key = $5,
         stored_at = now(), expires_at = now() + make_interval(days => $6::int), updated_at = now()
   WHERE tenant_id = $1 AND id = $2 AND state = 'receiving'
  RETURNING artefact_id, stored_at, expires_at`;

/** receiving → rejected, with the reason ($1 tenant, $2 upload id, $3 detail). */
export const REJECT_UPLOAD_SQL = `
  UPDATE agent_artefact_upload SET state = 'rejected', detail = $3, updated_at = now()
   WHERE tenant_id = $1 AND id = $2 AND state = 'receiving'
  RETURNING id`;

/**
 * Sweep: uploads still receiving 24 hours after their first chunk become
 * `abandoned`; rejected ones are marked deleted then too (their chunks were
 * discarded at rejection; this retries a discard that failed). The caller
 * deletes the chunks before committing ($1 tenant, $2 hours).
 */
export const SWEEP_INCOMPLETE_SQL = `
  UPDATE agent_artefact_upload
     SET state = CASE WHEN state = 'receiving' THEN 'abandoned' ELSE state END,
         deleted_at = now(), updated_at = now()
   WHERE tenant_id = $1 AND state IN ('receiving', 'rejected') AND deleted_at IS NULL
     AND created_at <= now() - make_interval(hours => $2::int)
  RETURNING id, command_id, device_id, state`;

/**
 * Sweep: complete bundles past retention become `expired` ($1 tenant, $2 the
 * tenant's retention days now in force). Past retention = its recorded
 * expires_at, or older than the current retention when the tenant has
 * shortened it since the bundle was stored.
 */
export const SWEEP_EXPIRED_SQL = `
  UPDATE agent_artefact_upload
     SET state = 'expired', deleted_at = now(), updated_at = now()
   WHERE tenant_id = $1 AND state = 'complete'
     AND (expires_at <= now() OR stored_at <= now() - make_interval(days => $2::int))
  RETURNING id, command_id, device_id, artefact_id, storage_key`;

/**
 * A stored bundle an operator may download ($1 tenant, $2 artefact id, $3
 * retention days in force): complete and within both retentions.
 */
export const DOWNLOADABLE_ARTEFACT_SQL = `
  SELECT ${UPLOAD_COLUMNS} FROM agent_artefact_upload
   WHERE tenant_id = $1 AND artefact_id = $2 AND state = 'complete' AND expires_at > now()
     AND stored_at > now() - make_interval(days => $3::int)`;

/** Uploads of one device, newest first ($1 tenant, $2 device, $3 limit). */
export const DEVICE_UPLOADS_SQL = `
  SELECT ${UPLOAD_COLUMNS} FROM agent_artefact_upload
   WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC LIMIT $3`;
