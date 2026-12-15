/**
 * SQL for digital experience monitoring (decision 14, batch D1). Fixed
 * text, parameters only. Every query runs with the tenant bound (forced
 * RLS) and also filters on tenant_id.
 */

export const DEVICE_GROUP_SQL = `SELECT device_group FROM device_agent WHERE tenant_id = $1 AND device_id = $2`;

/** Idempotent on (tenant, event_key): RETURNING is empty for a re-sent event, so rollups are not counted twice. */
export const INSERT_SAMPLE_SQL = `
  INSERT INTO experience_sample (tenant_id, device_id, event_key, device_group, window_start, window_end, platform, os_build,
    cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct, disk_used_pct, disk_queue_avg, battery_health_pct, boot_ms, logon_ms,
    crashes, hangs, network_kind, gateway_subnet, gateway_rtt_ms, gateway_loss_pct, dns_ms, dns_ok, wifi_signal_pct, metrics)
  VALUES ($1, $2, $3, $4, $5::timestamptz, $6::timestamptz, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21,
    $22, $23, $24, $25, $26, $27::jsonb)
  ON CONFLICT (tenant_id, event_key) DO NOTHING
  RETURNING event_key`;

/** $1 tenant, $2 device, $3 hour, $4 group, $5 os_build, $6 subnet, $7 cpu, $8 cpu max, $9 mem, $10 mem max, $11 queue,
 *  $12 gw rtt, $13 dns ms, $14 dns failed (bool), $15 crashes, $16 hangs. */
export const UPSERT_DEVICE_HOUR_SQL = `
  INSERT INTO experience_device_hour AS h (tenant_id, device_id, hour, device_group, os_build, gateway_subnet, samples,
    cpu_sum, cpu_n, cpu_max, mem_sum, mem_n, mem_max, queue_sum, queue_n, gw_sum, gw_n, dns_sum, dns_n, dns_fail, crashes, hangs)
  VALUES ($1, $2, $3::timestamptz, $4, $5, $6, 1,
    COALESCE($7::float8, 0), CASE WHEN $7::float8 IS NULL THEN 0 ELSE 1 END, $8::real,
    COALESCE($9::float8, 0), CASE WHEN $9::float8 IS NULL THEN 0 ELSE 1 END, $10::real,
    COALESCE($11::float8, 0), CASE WHEN $11::float8 IS NULL THEN 0 ELSE 1 END,
    COALESCE($12::float8, 0), CASE WHEN $12::float8 IS NULL THEN 0 ELSE 1 END,
    COALESCE($13::float8, 0), CASE WHEN $13::float8 IS NULL THEN 0 ELSE 1 END,
    CASE WHEN $14::boolean THEN 1 ELSE 0 END, $15, $16)
  ON CONFLICT (tenant_id, device_id, hour) DO UPDATE SET
    device_group = EXCLUDED.device_group,
    os_build = COALESCE(EXCLUDED.os_build, h.os_build),
    gateway_subnet = COALESCE(EXCLUDED.gateway_subnet, h.gateway_subnet),
    samples = h.samples + 1,
    cpu_sum = h.cpu_sum + EXCLUDED.cpu_sum, cpu_n = h.cpu_n + EXCLUDED.cpu_n, cpu_max = GREATEST(h.cpu_max, EXCLUDED.cpu_max),
    mem_sum = h.mem_sum + EXCLUDED.mem_sum, mem_n = h.mem_n + EXCLUDED.mem_n, mem_max = GREATEST(h.mem_max, EXCLUDED.mem_max),
    queue_sum = h.queue_sum + EXCLUDED.queue_sum, queue_n = h.queue_n + EXCLUDED.queue_n,
    gw_sum = h.gw_sum + EXCLUDED.gw_sum, gw_n = h.gw_n + EXCLUDED.gw_n,
    dns_sum = h.dns_sum + EXCLUDED.dns_sum, dns_n = h.dns_n + EXCLUDED.dns_n, dns_fail = h.dns_fail + EXCLUDED.dns_fail,
    crashes = h.crashes + EXCLUDED.crashes, hangs = h.hangs + EXCLUDED.hangs`;

/** $1 tenant, $2 group key, $3 app, $4 hour, $5 crashes, $6 hangs, $7 device. */
export const UPSERT_APP_HOUR_SQL = `
  INSERT INTO experience_app_hour AS h (tenant_id, group_key, app, hour, crashes, hangs, devices)
  VALUES ($1, $2, $3, $4::timestamptz, $5, $6, ARRAY[$7::text])
  ON CONFLICT (tenant_id, group_key, app, hour) DO UPDATE SET
    crashes = h.crashes + EXCLUDED.crashes, hangs = h.hangs + EXCLUDED.hangs,
    devices = CASE WHEN $7::text = ANY(h.devices) OR cardinality(h.devices) >= 1000 THEN h.devices ELSE h.devices || $7::text END`;

export const INSERT_PROBE_SQL = `
  INSERT INTO experience_probe_result (tenant_id, device_id, event_key, device_group, target_id, host, via, ok, status,
    dns_ms, connect_ms, tls_ms, ttfb_ms, total_ms, slow, error, observed_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::timestamptz)
  ON CONFLICT (tenant_id, event_key, target_id) DO NOTHING
  RETURNING target_id`;

/** $1 tenant, $2 group key, $3 target, $4 hour, $5 ok, $6 slow, $7 ttfb. */
export const UPSERT_PROBE_HOUR_SQL = `
  INSERT INTO experience_probe_hour AS h (tenant_id, group_key, target_id, hour, n, ok_n, slow_n, ttfb_sum, ttfb_n, ttfb_max)
  VALUES ($1, $2, $3, $4::timestamptz, 1, CASE WHEN $5::boolean THEN 1 ELSE 0 END, CASE WHEN $6::boolean THEN 1 ELSE 0 END,
    COALESCE($7::float8, 0), CASE WHEN $7::float8 IS NULL THEN 0 ELSE 1 END, $7::real)
  ON CONFLICT (tenant_id, group_key, target_id, hour) DO UPDATE SET
    n = h.n + 1, ok_n = h.ok_n + EXCLUDED.ok_n, slow_n = h.slow_n + EXCLUDED.slow_n,
    ttfb_sum = h.ttfb_sum + EXCLUDED.ttfb_sum, ttfb_n = h.ttfb_n + EXCLUDED.ttfb_n, ttfb_max = GREATEST(h.ttfb_max, EXCLUDED.ttfb_max)`;

/**
 * Score inputs per device: the last hour of samples (CPU, memory, disk,
 * network), crashes and hangs over 24 hours, the latest boot (7 days) and
 * battery health (30 days). $1 tenant, $2 device ('' = all), $3 group
 * ('' = all, '-' = no group).
 */
export const SCORE_INPUTS_SQL = `
  SELECT a.device_id, a.hostname, a.platform, a.device_group, a.last_heartbeat_at,
         s.samples, s.last_window_end, s.cpu_avg, s.mem_avg, s.disk_queue, s.gateway_rtt, s.gateway_loss, s.dns_ms, s.dns_checks,
         s.dns_failures, s.wifi_signal,
         l.disk_used_pct AS disk_used, l.os_build, l.gateway_subnet, l.network_kind,
         c.crashes_24h, b.boot_ms, bat.battery_health_pct AS battery_health
    FROM device_agent a
    LEFT JOIN LATERAL (
      SELECT count(*)::int AS samples, max(window_end) AS last_window_end, avg(cpu_avg_pct) AS cpu_avg, avg(mem_avg_pct) AS mem_avg,
             avg(disk_queue_avg) AS disk_queue, avg(gateway_rtt_ms) AS gateway_rtt, avg(gateway_loss_pct) AS gateway_loss,
             avg(dns_ms) FILTER (WHERE dns_ok) AS dns_ms, count(dns_ok)::int AS dns_checks,
             count(*) FILTER (WHERE dns_ok = false)::int AS dns_failures, avg(wifi_signal_pct) AS wifi_signal
        FROM experience_sample e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.window_end > now() - interval '1 hour') s ON true
    LEFT JOIN LATERAL (
      SELECT e.disk_used_pct, e.os_build, e.gateway_subnet, e.network_kind FROM experience_sample e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.window_end > now() - interval '7 days'
       ORDER BY e.window_end DESC LIMIT 1) l ON true
    LEFT JOIN LATERAL (
      SELECT sum(e.crashes + e.hangs)::int AS crashes_24h FROM experience_sample e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.window_end > now() - interval '24 hours') c ON true
    LEFT JOIN LATERAL (
      SELECT e.boot_ms FROM experience_sample e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.boot_ms IS NOT NULL AND e.window_end > now() - interval '7 days'
       ORDER BY e.window_end DESC LIMIT 1) b ON true
    LEFT JOIN LATERAL (
      SELECT e.battery_health_pct FROM experience_sample e
       WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id AND e.battery_health_pct IS NOT NULL AND e.window_end > now() - interval '30 days'
       ORDER BY e.window_end DESC LIMIT 1) bat ON true
   WHERE a.tenant_id = $1 AND a.status = 'active' AND ($2 = '' OR a.device_id = $2)
     AND ($3 = '' OR ($3 = '-' AND a.device_group IS NULL) OR a.device_group = $3)
     AND EXISTS (SELECT 1 FROM experience_sample x WHERE x.tenant_id = a.tenant_id AND x.device_id = a.device_id
                   AND x.window_end > now() - interval '7 days')
   ORDER BY a.device_id
   LIMIT 5000`;

/** Probe results per device and target in the last hour. $1 tenant, $2 device ('' = all). */
export const PROBE_INPUTS_SQL = `
  SELECT device_id, target_id, count(*)::int AS n, count(*) FILTER (WHERE ok)::int AS ok, count(*) FILTER (WHERE ok AND slow)::int AS slow
    FROM experience_probe_result
   WHERE tenant_id = $1 AND observed_at > now() - interval '1 hour' AND ($2 = '' OR device_id = $2)
   GROUP BY device_id, target_id`;

/** Each device's latest result per target in the last 15 minutes. $1 tenant. */
export const LATEST_PROBES_SQL = `
  SELECT DISTINCT ON (device_id, target_id) COALESCE(device_group, '') AS group_key, target_id, device_id, ok, slow, error, status
    FROM experience_probe_result
   WHERE tenant_id = $1 AND observed_at > now() - interval '15 minutes'
   ORDER BY device_id, target_id, observed_at DESC`;

/** Probe health per target, hourly. $1 tenant, $2 hours, $3 group ('' = all groups summed). */
export const PROBE_HOURLY_SQL = `
  SELECT target_id, hour, sum(n)::int AS n, sum(ok_n)::int AS ok, sum(slow_n)::int AS slow,
         CASE WHEN sum(ttfb_n) > 0 THEN sum(ttfb_sum) / sum(ttfb_n) END AS ttfb_avg_ms, max(ttfb_max) AS ttfb_max_ms
    FROM experience_probe_hour
   WHERE tenant_id = $1 AND hour > now() - make_interval(hours => $2::int) AND ($3 = '' OR group_key = $3)
   GROUP BY target_id, hour
   ORDER BY target_id, hour`;

/** Crashes and hangs per application, hourly. $1 tenant, $2 hours. */
export const APP_HOURLY_SQL = `
  SELECT app, hour, sum(crashes)::int AS crashes, sum(hangs)::int AS hangs, max(cardinality(devices))::int AS devices
    FROM experience_app_hour
   WHERE tenant_id = $1 AND hour > now() - make_interval(hours => $2::int)
   GROUP BY app, hour
   ORDER BY app, hour`;

/** Fleet device-health trend, hourly. $1 tenant, $2 hours. */
export const FLEET_HOURLY_SQL = `
  SELECT hour, count(DISTINCT device_id)::int AS devices,
         CASE WHEN sum(cpu_n) > 0 THEN sum(cpu_sum) / sum(cpu_n) END AS cpu_avg,
         CASE WHEN sum(mem_n) > 0 THEN sum(mem_sum) / sum(mem_n) END AS mem_avg,
         CASE WHEN sum(gw_n) > 0 THEN sum(gw_sum) / sum(gw_n) END AS gateway_rtt_ms,
         CASE WHEN sum(dns_n) > 0 THEN sum(dns_sum) / sum(dns_n) END AS dns_ms,
         sum(crashes)::int AS crashes, sum(hangs)::int AS hangs
    FROM experience_device_hour
   WHERE tenant_id = $1 AND hour > now() - make_interval(hours => $2::int)
   GROUP BY hour ORDER BY hour`;

/** One device: samples and probe results in the last $3 hours. */
export const DEVICE_SAMPLES_SQL = `
  SELECT event_key, window_start, window_end, os_build, cpu_avg_pct, cpu_max_pct, mem_avg_pct, mem_max_pct, disk_used_pct, disk_queue_avg,
         battery_health_pct, boot_ms, logon_ms, crashes, hangs, network_kind, gateway_subnet, gateway_rtt_ms, gateway_loss_pct, dns_ms, dns_ok,
         wifi_signal_pct, metrics
    FROM experience_sample
   WHERE tenant_id = $1 AND device_id = $2 AND window_end > now() - make_interval(hours => $3::int)
   ORDER BY window_end DESC LIMIT 500`;

export const DEVICE_PROBES_SQL = `
  SELECT target_id, host, via, ok, status, dns_ms, connect_ms, tls_ms, ttfb_ms, total_ms, slow, error, observed_at
    FROM experience_probe_result
   WHERE tenant_id = $1 AND device_id = $2 AND observed_at > now() - make_interval(hours => $3::int)
   ORDER BY observed_at DESC, target_id LIMIT 2000`;

export const OPEN_ALERTS_SQL = `
  SELECT id, kind, group_key, subject, opened_at, last_evaluated_at, detail FROM experience_alert
   WHERE tenant_id = $1 AND state = 'open'`;

/** $1 tenant, $2 kind, $3 group, $4 subject, $5 detail. */
export const UPSERT_ALERT_SQL = `
  INSERT INTO experience_alert (tenant_id, kind, group_key, subject, detail)
  VALUES ($1, $2, $3, $4, $5::jsonb)
  ON CONFLICT (tenant_id, kind, group_key, subject) WHERE state = 'open'
  DO UPDATE SET detail = EXCLUDED.detail, last_evaluated_at = now()
  RETURNING id, (xmax = 0) AS opened`;

/** $1 tenant, $2 id, $3 resolution. */
export const RESOLVE_ALERT_SQL = `
  UPDATE experience_alert SET state = 'resolved', resolved_at = now(), last_evaluated_at = now(), resolution = $3
   WHERE tenant_id = $1 AND id = $2::uuid AND state = 'open'
  RETURNING id`;

/** $1 tenant, $2 state ('' = all), $3 limit. */
export const LIST_ALERTS_SQL = `
  SELECT id, kind, group_key, subject, state, opened_at, last_evaluated_at, resolved_at, resolution, detail
    FROM experience_alert
   WHERE tenant_id = $1 AND ($2 = '' OR state = $2)
   ORDER BY (state = 'open') DESC, opened_at DESC LIMIT $3`;

/** Retention (EXPERIENCE.md section 6). $1 tenant. */
export const RETENTION_SQL = [
  `DELETE FROM experience_sample WHERE tenant_id = $1 AND window_end < now() - interval '7 days'`,
  `DELETE FROM experience_probe_result WHERE tenant_id = $1 AND observed_at < now() - interval '7 days'`,
  `DELETE FROM experience_device_hour WHERE tenant_id = $1 AND hour < now() - interval '90 days'`,
  `DELETE FROM experience_probe_hour WHERE tenant_id = $1 AND hour < now() - interval '90 days'`,
  `DELETE FROM experience_app_hour WHERE tenant_id = $1 AND hour < now() - interval '90 days'`,
  `DELETE FROM experience_alert WHERE tenant_id = $1 AND state = 'resolved' AND resolved_at < now() - interval '180 days'`,
];
