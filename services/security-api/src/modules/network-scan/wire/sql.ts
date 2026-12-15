/**
 * SQL of the network-scan module. Every statement filters on the tenant
 * ($1) as well as running under forced RLS.
 */

export const ACTIVE_RANGES_SQL = `SELECT cidr FROM network_scan_range WHERE tenant_id = $1 AND status = 'active' ORDER BY cidr`;

export const LIST_RANGES_SQL = `SELECT id, cidr, label, status, created_by, created_at, retired_by, retired_at, retire_reason
  FROM network_scan_range WHERE tenant_id = $1 ORDER BY status, cidr`;

export const INSERT_RANGE_SQL = `INSERT INTO network_scan_range (tenant_id, cidr, label, created_by) VALUES ($1, $2, $3, $4)
  ON CONFLICT DO NOTHING RETURNING id, cidr, label, status, created_by, created_at`;

export const RETIRE_RANGE_SQL = `UPDATE network_scan_range SET status = 'retired', retired_by = $3, retired_at = now(), retire_reason = $4
  WHERE tenant_id = $1 AND id = $2 AND status = 'active' RETURNING id, cidr`;

export const INSERT_SCANNER_TOKEN_SQL = `INSERT INTO network_scanner_token (tenant_id, token_id, name, created_by) VALUES ($1, $2, $3, $4)`;

/** The enrolment token a device last enrolled with, if it was issued for a scanner. */
export const SCANNER_TOKEN_FOR_DEVICE_SQL = `SELECT t.name FROM agent_enrolment_token_use u
  JOIN network_scanner_token t ON t.tenant_id = u.tenant_id AND t.token_id = u.token_id
  WHERE u.tenant_id = $1 AND u.device_id = $2 ORDER BY u.used_at DESC LIMIT 1`;

export const SCANNER_SQL = `SELECT * FROM network_scanner WHERE tenant_id = $1 AND device_id = $2`;

export const UPSERT_SCANNER_SQL = `INSERT INTO network_scanner (tenant_id, device_id, name, hostname, version, allow_ranges, profiles, icmp, last_seen_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
  ON CONFLICT (tenant_id, device_id) DO UPDATE SET hostname = EXCLUDED.hostname, version = EXCLUDED.version,
    allow_ranges = EXCLUDED.allow_ranges, profiles = EXCLUDED.profiles, icmp = EXCLUDED.icmp, last_seen_at = now()
  WHERE network_scanner.status = 'active'
  RETURNING *`;

export const HEARTBEAT_SQL = `UPDATE network_scanner SET last_seen_at = now(), version = $3, state = $4, current_job = $5, allow_ranges = $6
  WHERE tenant_id = $1 AND device_id = $2 AND status = 'active' RETURNING id`;

export const LIST_SCANNERS_SQL = `SELECT id, device_id, name, hostname, version, status, state, current_job, allow_ranges, profiles, icmp,
    registered_at, last_seen_at, revoked_at, revoked_by
  FROM network_scanner WHERE tenant_id = $1 ORDER BY status, name`;

export const REVOKE_SCANNER_SQL = `UPDATE network_scanner SET status = 'revoked', revoked_at = now(), revoked_by = $3, state = 'idle', current_job = NULL
  WHERE tenant_id = $1 AND device_id = $2 AND status = 'active' RETURNING id`;

export const CANCEL_SCANNER_JOBS_SQL = `UPDATE network_scan_job SET status = 'cancelled', reason = coalesce(reason, '') || $3, updated_at = now()
  WHERE tenant_id = $1 AND scanner_device_id = $2 AND status IN ('pending_approval', 'approved') RETURNING job_key`;

export const INSERT_JOB_SQL = `INSERT INTO network_scan_job (tenant_id, job_key, scanner_device_id, schedule_id, profile, targets, approved_ranges,
    max_probes_per_second, max_probes_per_host_per_second, max_concurrency, top_ports, allow_anonymous_ftp,
    not_before, not_after, status, reason, requested_by, approval_ref, approved_by, approved_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING *`;

export const JOB_SQL = `SELECT * FROM network_scan_job WHERE tenant_id = $1 AND job_key = $2`;
export const JOB_FOR_UPDATE_SQL = `SELECT * FROM network_scan_job WHERE tenant_id = $1 AND job_key = $2 FOR UPDATE`;

export const LIST_JOBS_SQL = `SELECT j.*, s.name AS schedule_name FROM network_scan_job j
  LEFT JOIN network_scan_schedule s ON s.id = j.schedule_id AND s.tenant_id = j.tenant_id
  WHERE j.tenant_id = $1 AND ($2::text IS NULL OR j.status = $2) ORDER BY j.created_at DESC LIMIT $3`;

export const DECIDE_JOB_SQL = `UPDATE network_scan_job SET status = $3, approved_by = $4, approved_at = now(), approval_ref = $5,
    decided_note = $6, approved_ranges = $7, updated_at = now()
  WHERE tenant_id = $1 AND job_key = $2 AND status = 'pending_approval' RETURNING *`;

export const CANCEL_JOB_SQL = `UPDATE network_scan_job SET status = 'cancelled', decided_note = $3, updated_at = now()
  WHERE tenant_id = $1 AND job_key = $2 AND status IN ('pending_approval', 'approved') RETURNING *`;

/** Approved jobs whose window closed before dispatch, and dispatched jobs never acknowledged. */
export const EXPIRE_JOBS_SQL = `UPDATE network_scan_job SET status = 'expired', updated_at = now()
  WHERE tenant_id = $1 AND ((status = 'approved' AND not_after <= now())
     OR (status = 'dispatched' AND expires_at <= now())
     OR (status = 'running' AND not_after + interval '1 hour' <= now()))
  RETURNING job_key, scanner_device_id`;

/** The next job for a scanner: approved, window open. Locked so two polls never take it twice. */
export const NEXT_JOB_SQL = `SELECT * FROM network_scan_job WHERE tenant_id = $1 AND scanner_device_id = $2 AND status = 'approved'
  AND not_before <= now() AND not_after > now() ORDER BY not_before, created_at LIMIT 1 FOR UPDATE SKIP LOCKED`;

export const DISPATCH_JOB_SQL = `UPDATE network_scan_job SET status = 'dispatched', issued_at = $3, expires_at = $4, dispatched_at = now(), updated_at = now()
  WHERE tenant_id = $1 AND id = $2 AND status = 'approved' RETURNING id`;

export const ACK_JOB_SQL = `UPDATE network_scan_job SET status = $4, acknowledged_at = now(), refusal_reason = $5, updated_at = now()
  WHERE tenant_id = $1 AND job_key = $2 AND scanner_device_id = $3 AND status = 'dispatched' RETURNING id`;

export const FINISH_JOB_SQL = `UPDATE network_scan_job SET status = $4, finished_at = $5, hosts_up = $6, findings_count = $7, probe_count = $8,
    probe_log_sha256 = $9, result_summary = $10, updated_at = now()
  WHERE tenant_id = $1 AND job_key = $2 AND scanner_device_id = $3 AND status IN ('dispatched', 'running') RETURNING id`;

export const INSERT_HOST_SQL = `INSERT INTO network_scan_host (tenant_id, job_id, address, name, device_id, method, ports, observed_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`;

export const ENDPOINT_BY_ADDRESS_SQL = `SELECT device_id FROM endpoint WHERE tenant_id = $1 AND host(ip_address) = $2 LIMIT 2`;

export const FINDING_BY_KEY_SQL = `SELECT id, status FROM vulnerability WHERE tenant_id = $1 AND finding_key = $2`;

export const INSERT_FINDING_SQL = `INSERT INTO vulnerability (tenant_id, finding_key, device_id, cve, name, cvss, severity, description,
    affected_component, port, source_system, scan_report_id, scanned_at, scan_age_hours, status, first_seen_at, last_seen_at,
    solution, detection_method, protocol, service, finding_type, cpe, host_address, correlated_sources)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 0, 'open', $13, $13, $14, $15, 'tcp', $16, $17, $18, $19, ARRAY[$11]::text[])`;

/** Re-observed: refresh, and reopen anything that was waiting on validation. */
export const REOBSERVE_FINDING_SQL = `UPDATE vulnerability SET last_seen_at = $3, scanned_at = $3, scan_report_id = $4, severity = $5,
    description = $6, scan_age_hours = 0, updated_at = now(),
    status = CASE WHEN status IN ('pending_validation', 'remediating', 'resolved') THEN 'open' ELSE status END,
    validated_at = CASE WHEN status = 'resolved' THEN NULL ELSE validated_at END,
    validation_report_id = CASE WHEN status = 'resolved' THEN NULL ELSE validation_report_id END
  WHERE tenant_id = $1 AND finding_key = $2`;

/** Open network findings on a host that this scan did not see again: the rescan validates them closed. */
export const OPEN_HOST_FINDINGS_SQL = `SELECT finding_key, detection_method FROM vulnerability
  WHERE tenant_id = $1 AND source_system = $2 AND host_address = $3 AND status IN ('open', 'remediating', 'pending_validation')`;

export const RESOLVE_FINDING_SQL = `UPDATE vulnerability SET status = 'resolved', validated_at = $3, validation_report_id = $4, updated_at = now()
  WHERE tenant_id = $1 AND finding_key = $2 AND status IN ('open', 'remediating', 'pending_validation')`;

export const LIST_SCHEDULES_SQL = `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 ORDER BY created_at DESC`;
export const SCHEDULE_FOR_UPDATE_SQL = `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 AND id = $2 FOR UPDATE`;

export const INSERT_SCHEDULE_SQL = `INSERT INTO network_scan_schedule (tenant_id, name, scanner_device_id, targets, profile,
    max_probes_per_second, max_probes_per_host_per_second, max_concurrency, top_ports, allow_anonymous_ftp,
    interval_hours, window_minutes, reason, created_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING *`;

export const DECIDE_SCHEDULE_SQL = `UPDATE network_scan_schedule SET status = $3, approved_by = $4, approved_at = now(), decided_note = $5,
    next_run_at = CASE WHEN $3 = 'active' THEN now() ELSE NULL END, updated_at = now()
  WHERE tenant_id = $1 AND id = $2 AND status = 'pending_approval' RETURNING *`;

export const DISABLE_SCHEDULE_SQL = `UPDATE network_scan_schedule SET status = 'disabled', decided_note = $3, next_run_at = NULL, updated_at = now()
  WHERE tenant_id = $1 AND id = $2 AND status IN ('pending_approval', 'active') RETURNING *`;

export const DUE_SCHEDULES_SQL = `SELECT * FROM network_scan_schedule WHERE tenant_id = $1 AND status = 'active' AND next_run_at <= now()
  ORDER BY next_run_at LIMIT 20 FOR UPDATE SKIP LOCKED`;

export const ADVANCE_SCHEDULE_SQL = `UPDATE network_scan_schedule SET last_run_at = now(),
    next_run_at = now() + make_interval(hours => interval_hours), updated_at = now()
  WHERE tenant_id = $1 AND id = $2`;

/** Latest observation per address, with open network findings by severity. */
export const HOSTS_VIEW_SQL = `
  WITH latest AS (
    SELECT DISTINCT ON (h.address) h.address, h.name, h.device_id, h.ports, h.observed_at, j.job_key
      FROM network_scan_host h JOIN network_scan_job j ON j.id = h.job_id AND j.tenant_id = h.tenant_id
     WHERE h.tenant_id = $1 ORDER BY h.address, h.observed_at DESC)
  SELECT l.*,
    (SELECT count(*)::int FROM vulnerability v WHERE v.tenant_id = $1 AND v.source_system = $2 AND v.host_address = l.address AND v.status <> 'resolved') AS open_findings,
    (SELECT count(*)::int FROM vulnerability v WHERE v.tenant_id = $1 AND v.source_system = $2 AND v.host_address = l.address AND v.status <> 'resolved' AND v.severity IN ('critical', 'high')) AS high_findings
  FROM latest l ORDER BY high_findings DESC, open_findings DESC, l.address LIMIT $3`;

export const HOST_FINDINGS_SQL = `SELECT finding_key, device_id, cve, name, severity, cvss, description, port, service, finding_type, cpe,
    detection_method, solution, status, first_seen_at, last_seen_at, scan_report_id, validated_at
  FROM vulnerability WHERE tenant_id = $1 AND source_system = $2 AND host_address = $3
  ORDER BY (status = 'resolved'), CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, port`;

export const JOB_HOSTS_SQL = `SELECT address, name, device_id, method, ports, observed_at FROM network_scan_host
  WHERE tenant_id = $1 AND job_id = $2 ORDER BY address`;

export const JOB_FINDINGS_SQL = `SELECT finding_key, host_address, port, name, severity, finding_type, detection_method, cpe, cve, status, description
  FROM vulnerability WHERE tenant_id = $1 AND source_system = $2 AND scan_report_id = $3 ORDER BY host_address, port`;

export const SCANNER_STATE_SQL = `UPDATE network_scanner SET state = $3, current_job = $4, last_seen_at = now()
  WHERE tenant_id = $1 AND device_id = $2 AND status = 'active'`;
