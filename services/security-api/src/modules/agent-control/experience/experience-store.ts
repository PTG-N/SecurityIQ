/**
 * Ingest of experience_sample and experience_probe (decision 14, batch D1):
 * validated rows go to the experience tables and hourly rollups in the
 * upload's transaction, never to security_event. Re-sent events (the
 * agent's spool delivers at least once) are stored and rolled up once.
 */
import { EntityManager } from 'typeorm';
import {
  DEVICE_GROUP_SQL, INSERT_PROBE_SQL, INSERT_SAMPLE_SQL, UPSERT_APP_HOUR_SQL, UPSERT_DEVICE_HOUR_SQL, UPSERT_PROBE_HOUR_SQL,
} from './experience-sql';
import { ProbeRow, SampleRow, groupKey, probeRows, sampleRow } from './experience-wire';

export type PreparedExperience =
  | { kind: 'sample'; eventKey: string; row: SampleRow }
  | { kind: 'probe'; eventKey: string; rows: ProbeRow[] };

/** Map one validated experience event, or return why it is rejected. */
export function prepareExperience(ev: { event_type?: unknown; event_key?: unknown; raw_event?: unknown; occurred_at?: unknown }): PreparedExperience | string {
  const key = String(ev.event_key);
  const at = String(ev.occurred_at ?? '');
  if (ev.event_type === 'experience_sample') {
    const row = sampleRow(ev.raw_event, at);
    return typeof row === 'string' ? row : { kind: 'sample', eventKey: key, row };
  }
  const rows = probeRows(ev.raw_event, at);
  return typeof rows === 'string' ? rows : { kind: 'probe', eventKey: key, rows };
}

const hourOf = (iso: string) => {
  const d = new Date(iso);
  d.setUTCMinutes(0, 0, 0);
  return d.toISOString();
};

export async function storeExperience(m: EntityManager, tenantId: string, deviceId: string, items: PreparedExperience[]): Promise<void> {
  if (!items.length) return;
  const [dev] = (await m.query(DEVICE_GROUP_SQL, [tenantId, deviceId])) ?? [];
  const group: string | null = dev?.device_group ?? null;
  const gk = groupKey(group);
  for (const it of items) {
    if (it.kind === 'sample') {
      const r = it.row;
      const inserted = await m.query(INSERT_SAMPLE_SQL, [
        tenantId, deviceId, it.eventKey, group, r.window_start, r.window_end, r.platform, r.os_build,
        r.cpu_avg_pct, r.cpu_max_pct, r.mem_avg_pct, r.mem_max_pct, r.disk_used_pct, r.disk_queue_avg, r.battery_health_pct,
        r.boot_ms, r.logon_ms, r.crashes, r.hangs, r.network_kind, r.gateway_subnet, r.gateway_rtt_ms, r.gateway_loss_pct,
        r.dns_ms, r.dns_ok, r.wifi_signal_pct, JSON.stringify(r.metrics),
      ]);
      if (!inserted?.length) continue; // re-sent: already rolled up
      const hour = hourOf(r.window_end);
      await m.query(UPSERT_DEVICE_HOUR_SQL, [
        tenantId, deviceId, hour, group, r.os_build, r.gateway_subnet, r.cpu_avg_pct, r.cpu_max_pct, r.mem_avg_pct, r.mem_max_pct,
        r.disk_queue_avg, r.gateway_rtt_ms, r.dns_ok === true ? r.dns_ms : null, r.dns_ok === false, r.crashes, r.hangs,
      ]);
      for (const a of r.crash_apps) {
        if (a.crashes + a.hangs > 0) await m.query(UPSERT_APP_HOUR_SQL, [tenantId, gk, a.app, hour, a.crashes, a.hangs, deviceId]);
      }
    } else {
      for (const p of it.rows) {
        const inserted = await m.query(INSERT_PROBE_SQL, [
          tenantId, deviceId, it.eventKey, group, p.target_id, p.host, p.via, p.ok, p.status, p.dns_ms, p.connect_ms, p.tls_ms,
          p.ttfb_ms, p.total_ms, p.slow, p.error, p.observed_at,
        ]);
        if (!inserted?.length) continue;
        await m.query(UPSERT_PROBE_HOUR_SQL, [tenantId, gk, p.target_id, hourOf(p.observed_at), p.ok, p.ok && p.slow, p.ok ? p.ttfb_ms : null]);
      }
    }
  }
}
