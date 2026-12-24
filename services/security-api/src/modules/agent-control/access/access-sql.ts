/**
 * SQL for private access (decision 14). Fixed text, parameters only.
 * Every query runs with the tenant bound (forced RLS) and also filters on
 * tenant_id.
 */
import { ISOLATION_COLUMNS, LAST_ISOLATION_COMMAND_JOIN } from '../wire/isolation';

/**
 * What the control plane knows about every active device of tenant $1, for
 * the gateway's decisions: group, current certificates, isolation (the
 * same definition as the device list), last heartbeat and module health,
 * critical failing posture rules (latest result per rule, last 7 days) and
 * the logged-in users of the latest posture snapshot.
 */
export const DEVICE_STATES_SQL = `
  SELECT a.device_id, a.device_group,
         EXTRACT(EPOCH FROM h.received_at)::bigint AS state_at, h.module_health,
         ${ISOLATION_COLUMNS},
         (SELECT array_agg(c.fingerprint_sha256 ORDER BY c.not_after DESC NULLS LAST) FROM agent_certificate c
           WHERE c.tenant_id = a.tenant_id AND c.device_id = a.device_id AND c.status = 'issued'
             AND c.revoked_at IS NULL AND c.fingerprint_sha256 IS NOT NULL
             AND (c.not_after IS NULL OR c.not_after > now())) AS certs,
         pr.critical_failures, EXTRACT(EPOCH FROM pr.evaluated_at)::bigint AS posture_at,
         ps.users
    FROM device_agent a
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    ${LAST_ISOLATION_COMMAND_JOIN}
    LEFT JOIN LATERAL (
      SELECT count(*) FILTER (WHERE x.state = 'fail' AND x.severity = 'critical' AND x.actionable) AS critical_failures,
             max(x.evaluated_at) AS evaluated_at
        FROM (SELECT DISTINCT ON (r.rule_id) r.state, r.severity, r.actionable, r.evaluated_at
                FROM rule_result r
               WHERE r.tenant_id = a.tenant_id AND r.device_id = a.device_id
                 AND r.evaluated_at > now() - interval '7 days'
               ORDER BY r.rule_id, r.evaluated_at DESC) x
    ) pr ON true
    LEFT JOIN LATERAL (
      SELECT s.tables -> 'logged_in_users' -> 'rows' AS users FROM posture_snapshot s
       WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id
       ORDER BY s.collected_at DESC LIMIT 1
    ) ps ON true
   WHERE a.tenant_id = $1 AND a.status = 'active'
   ORDER BY a.device_id
   LIMIT 20000`;

export const LIST_APPS_SQL = `
  SELECT app_key, name, hosts, ports, gateways, route, enabled, created_by, created_at, updated_at
    FROM access_app WHERE tenant_id = $1 ORDER BY app_key`;

export const ENABLED_APPS_SQL = `
  SELECT app_key, name, hosts, ports, gateways, route FROM access_app WHERE tenant_id = $1 AND enabled ORDER BY app_key`;

/** $1 tenant, $2 key, $3 name, $4 hosts, $5 ports, $6 gateways, $7 enabled, $8 actor,
 *  $9 route (gateway | broker; decision 17 item 6, ZTA-BROKER.md). */
export const UPSERT_APP_SQL = `
  INSERT INTO access_app (tenant_id, app_key, name, hosts, ports, gateways, enabled, created_by, route)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
  ON CONFLICT (tenant_id, app_key) DO UPDATE
     SET name = EXCLUDED.name, hosts = EXCLUDED.hosts, ports = EXCLUDED.ports, gateways = EXCLUDED.gateways,
         enabled = EXCLUDED.enabled, route = EXCLUDED.route, updated_at = now()
  RETURNING app_key, name, hosts, ports, gateways, route, enabled, created_at, updated_at`;

export const DELETE_APP_SQL = `DELETE FROM access_app WHERE tenant_id = $1 AND app_key = $2 RETURNING app_key`;

export const LIST_RULES_SQL = `
  SELECT rule_key, app_key, priority, action, device_groups, users, idp_users, idp_groups, require, enabled, created_by, created_at, updated_at
    FROM access_rule WHERE tenant_id = $1 ORDER BY app_key, priority, rule_key`;

export const ENABLED_RULES_SQL = `
  SELECT rule_key, app_key, priority, action, device_groups, users, idp_users, idp_groups, require
    FROM access_rule WHERE tenant_id = $1 AND enabled ORDER BY app_key, priority, rule_key`;

/** $1 tenant, $2 key, $3 app, $4 priority, $5 action, $6 groups, $7 users, $8 require, $9 enabled, $10 actor,
 *  $11 IdP users, $12 IdP groups (lane idp). */
export const UPSERT_RULE_SQL = `
  INSERT INTO access_rule (tenant_id, rule_key, app_key, priority, action, device_groups, users, require, enabled, created_by,
                           idp_users, idp_groups)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12)
  ON CONFLICT (tenant_id, rule_key) DO UPDATE
     SET app_key = EXCLUDED.app_key, priority = EXCLUDED.priority, action = EXCLUDED.action,
         device_groups = EXCLUDED.device_groups, users = EXCLUDED.users, require = EXCLUDED.require,
         enabled = EXCLUDED.enabled, idp_users = EXCLUDED.idp_users, idp_groups = EXCLUDED.idp_groups, updated_at = now()
  RETURNING rule_key, app_key, priority, action, device_groups, users, idp_users, idp_groups, require, enabled`;

/** Live access tickets of tenant $1 (lane idp, IDENTITY.md 8.2). */
export const LIVE_TICKETS_SQL = `
  SELECT device_id, ticket_sha256, user_name, subject, idp_groups, mfa, cert_sha256,
         EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at
    FROM access_user_ticket
   WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now()
   ORDER BY device_id, issued_at DESC
   LIMIT 50000`;

export const DELETE_RULE_SQL = `DELETE FROM access_rule WHERE tenant_id = $1 AND rule_key = $2 RETURNING rule_key`;

export const APP_EXISTS_SQL = `SELECT 1 FROM access_app WHERE tenant_id = $1 AND app_key = $2`;

export const LIST_GATEWAYS_SQL = `
  SELECT gateway_key, name, address, server_name, names, enabled, device_id, certificate_pem, certificate_sha256,
         registered_at, last_seen_at, policy_version, last_stats, agent_version, created_by, created_at,
         (registration_code_hash IS NOT NULL AND registration_expires_at > now()) AS registration_pending,
         registration_expires_at
    FROM access_gateway WHERE tenant_id = $1 ORDER BY gateway_key`;

/** $1 tenant, $2 key, $3 name, $4 address, $5 server name, $6 code hash, $7 ttl hours, $8 actor. */
export const CREATE_GATEWAY_SQL = `
  INSERT INTO access_gateway (tenant_id, gateway_key, name, address, server_name, registration_code_hash,
                              registration_expires_at, created_by)
  VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(hours => $7::int), $8)
  RETURNING gateway_key, name, address, server_name, registration_expires_at`;

/** A gateway awaiting registration: $1 tenant, $2 key. Locked. */
export const GATEWAY_FOR_REGISTRATION_SQL = `
  SELECT gateway_key, server_name, registration_code_hash, registration_expires_at, device_id
    FROM access_gateway WHERE tenant_id = $1 AND gateway_key = $2 FOR UPDATE`;

/** $1 tenant, $2 key, $3 device, $4 certificate PEM, $5 cert sha256, $6 names, $7 version. */
export const REGISTER_GATEWAY_SQL = `
  UPDATE access_gateway
     SET device_id = $3, certificate_pem = $4, certificate_sha256 = $5, names = $6, agent_version = $7,
         registered_at = now(), registration_code_hash = NULL, registration_expires_at = NULL
   WHERE tenant_id = $1 AND gateway_key = $2 AND device_id IS NULL
  RETURNING gateway_key`;

/** The registered gateway this device is: $1 tenant, $2 key, $3 device. */
export const GATEWAY_FOR_DEVICE_SQL = `
  SELECT gateway_key, enabled FROM access_gateway WHERE tenant_id = $1 AND gateway_key = $2 AND device_id = $3`;

/** $1 tenant, $2 key, $3 version, $4 stats, $5 agent version. */
export const GATEWAY_SEEN_SQL = `
  UPDATE access_gateway SET last_seen_at = now(), policy_version = $3, last_stats = $4::jsonb, agent_version = $5
   WHERE tenant_id = $1 AND gateway_key = $2`;

export const SET_GATEWAY_ENABLED_SQL = `
  UPDATE access_gateway SET enabled = $3 WHERE tenant_id = $1 AND gateway_key = $2 RETURNING gateway_key, enabled`;

/** Recent access_connection or web_block events: $1 tenant, $2 type, $3 limit, $4 device ('' = any). */
export const RECENT_EVENTS_SQL = `
  SELECT e.event_key, e.occurred_at, e.device_id, e.hostname, e.severity, e.response_status,
         e.destination_ip, e.destination_port, e.raw_event,
         e.metadata -> 'agent' -> 'network' ->> 'domain' AS domain,
         e.metadata -> 'agent' ->> 'module' AS module
    FROM security_event e
   WHERE e.tenant_id = $1 AND e.event_type = $2 AND e.source = 'AGENT'
     AND ($4 = '' OR e.device_id = $4 OR e.raw_event ->> 'client_device_id' = $4)
   ORDER BY e.occurred_at DESC
   LIMIT $3`;
