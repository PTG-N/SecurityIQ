/**
 * SQL for zero-trust access without VPN (decision 17 item 6,
 * docs/agent/ZTA-BROKER.md). Fixed text, parameters only. Every query runs
 * with the tenant bound (forced RLS) and also filters on tenant_id.
 */

export const LIST_BROKERS_SQL = `
  SELECT broker_key, name, address, server_name, connector_address, connector_server_name, withdraw_within_seconds, names, enabled,
         device_id, certificate_pem, certificate_sha256, registered_at, last_seen_at, policy_version, last_stats, agent_version,
         created_by, created_at, (registration_code_hash IS NOT NULL AND registration_expires_at > now()) AS registration_pending,
         registration_expires_at
    FROM access_broker WHERE tenant_id = $1 ORDER BY broker_key`;

/** $1 tenant, $2 key, $3 name, $4 address, $5 server name, $6 connector address, $7 connector server name,
 *  $8 withdraw seconds, $9 code hash, $10 ttl hours, $11 actor. */
export const CREATE_BROKER_SQL = `
  INSERT INTO access_broker (tenant_id, broker_key, name, address, server_name, connector_address, connector_server_name,
                             withdraw_within_seconds, registration_code_hash, registration_expires_at, created_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(hours => $10::int), $11)
  RETURNING broker_key, name, address, server_name, connector_address, connector_server_name, withdraw_within_seconds, registration_expires_at`;

export const SET_BROKER_ENABLED_SQL = `
  UPDATE access_broker SET enabled = $3 WHERE tenant_id = $1 AND broker_key = $2 RETURNING broker_key, enabled`;

/** $1 tenant, $2 key, $3 withdraw seconds. */
export const SET_BROKER_WITHDRAW_SQL = `
  UPDATE access_broker SET withdraw_within_seconds = $3 WHERE tenant_id = $1 AND broker_key = $2
  RETURNING broker_key, withdraw_within_seconds`;

/** A broker awaiting registration: $1 tenant, $2 key. Locked. */
export const BROKER_FOR_REGISTRATION_SQL = `
  SELECT broker_key, server_name, connector_server_name, registration_code_hash, registration_expires_at, device_id
    FROM access_broker WHERE tenant_id = $1 AND broker_key = $2 FOR UPDATE`;

/** $1 tenant, $2 key, $3 device, $4 certificate PEM, $5 sha256, $6 names, $7 version. */
export const REGISTER_BROKER_SQL = `
  UPDATE access_broker
     SET device_id = $3, certificate_pem = $4, certificate_sha256 = $5, names = $6, agent_version = $7,
         registered_at = now(), registration_code_hash = NULL, registration_expires_at = NULL
   WHERE tenant_id = $1 AND broker_key = $2 AND device_id IS NULL
  RETURNING broker_key`;

/** The registered broker this device is: $1 tenant, $2 key, $3 device. */
export const BROKER_FOR_DEVICE_SQL = `
  SELECT broker_key, enabled, withdraw_within_seconds FROM access_broker WHERE tenant_id = $1 AND broker_key = $2 AND device_id = $3`;

/** $1 tenant, $2 key, $3 version, $4 stats, $5 agent version. */
export const BROKER_SEEN_SQL = `
  UPDATE access_broker SET last_seen_at = now(), policy_version = $3, last_stats = $4::jsonb, agent_version = $5
   WHERE tenant_id = $1 AND broker_key = $2`;

/** Connectors with their mapped apps and current device certificates. */
export const LIST_CONNECTORS_SQL = `
  SELECT c.connector_key, c.name, c.enabled, c.device_id, c.registered_at, c.last_seen_at, c.config_version, c.last_health,
         c.agent_version, c.created_by, c.created_at,
         (c.registration_code_hash IS NOT NULL AND c.registration_expires_at > now()) AS registration_pending, c.registration_expires_at,
         COALESCE((SELECT array_agg(m.app_key ORDER BY m.app_key) FROM access_connector_app m
                    WHERE m.tenant_id = c.tenant_id AND m.connector_key = c.connector_key), '{}') AS apps,
         (SELECT array_agg(x.fingerprint_sha256 ORDER BY x.not_after DESC NULLS LAST) FROM agent_certificate x
           WHERE x.tenant_id = c.tenant_id AND x.device_id = c.device_id AND x.status = 'issued'
             AND x.revoked_at IS NULL AND x.fingerprint_sha256 IS NOT NULL
             AND (x.not_after IS NULL OR x.not_after > now())) AS certs
    FROM access_connector c WHERE c.tenant_id = $1 ORDER BY c.connector_key`;

/** $1 tenant, $2 key, $3 name, $4 code hash, $5 ttl hours, $6 actor. */
export const CREATE_CONNECTOR_SQL = `
  INSERT INTO access_connector (tenant_id, connector_key, name, registration_code_hash, registration_expires_at, created_by)
  VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5::int), $6)
  RETURNING connector_key, name, registration_expires_at`;

export const CONNECTOR_EXISTS_SQL = `SELECT 1 FROM access_connector WHERE tenant_id = $1 AND connector_key = $2`;

export const CLEAR_CONNECTOR_APPS_SQL = `DELETE FROM access_connector_app WHERE tenant_id = $1 AND connector_key = $2`;

/** $1 tenant, $2 connector, $3 app keys (only existing apps), $4 actor. */
export const ADD_CONNECTOR_APPS_SQL = `
  INSERT INTO access_connector_app (tenant_id, connector_key, app_key, created_by)
  SELECT $1, $2, a.app_key, $4 FROM access_app a WHERE a.tenant_id = $1 AND a.app_key = ANY($3::text[])
  ON CONFLICT DO NOTHING
  RETURNING app_key`;

export const SET_CONNECTOR_ENABLED_SQL = `
  UPDATE access_connector SET enabled = $3 WHERE tenant_id = $1 AND connector_key = $2 RETURNING connector_key, enabled`;

export const CONNECTOR_FOR_REGISTRATION_SQL = `
  SELECT connector_key, registration_code_hash, registration_expires_at, device_id
    FROM access_connector WHERE tenant_id = $1 AND connector_key = $2 FOR UPDATE`;

/** $1 tenant, $2 key, $3 device, $4 version. */
export const REGISTER_CONNECTOR_SQL = `
  UPDATE access_connector
     SET device_id = $3, agent_version = $4, registered_at = now(), registration_code_hash = NULL, registration_expires_at = NULL
   WHERE tenant_id = $1 AND connector_key = $2 AND device_id IS NULL
  RETURNING connector_key`;

export const CONNECTOR_FOR_DEVICE_SQL = `
  SELECT c.connector_key, c.enabled,
         COALESCE((SELECT array_agg(m.app_key ORDER BY m.app_key) FROM access_connector_app m
                    WHERE m.tenant_id = c.tenant_id AND m.connector_key = c.connector_key), '{}') AS apps
    FROM access_connector c WHERE c.tenant_id = $1 AND c.connector_key = $2 AND c.device_id = $3`;

/** $1 tenant, $2 key, $3 config version, $4 health, $5 agent version. */
export const CONNECTOR_SEEN_SQL = `
  UPDATE access_connector SET last_seen_at = now(), config_version = $3, last_health = $4::jsonb, agent_version = $5
   WHERE tenant_id = $1 AND connector_key = $2`;

/** The enrolment group of a device: $1 tenant, $2 device. */
export const DEVICE_GROUP_SQL = `SELECT device_group FROM device_agent WHERE tenant_id = $1 AND device_id = $2`;

/** Access attempts decided by brokers (and connector refusals): $1 tenant, $2 limit. */
export const BROKER_EVENTS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.severity, e.response_status,
         e.destination_ip, e.destination_port, e.raw_event,
         e.metadata -> 'agent' -> 'network' ->> 'domain' AS domain,
         e.metadata -> 'agent' ->> 'module' AS module
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.event_type = 'access_connection' AND e.source = 'AGENT'
     AND e.raw_event ->> 'decided_by' IN ('broker', 'connector')
   ORDER BY e.occurred_at DESC
   LIMIT $2`;
