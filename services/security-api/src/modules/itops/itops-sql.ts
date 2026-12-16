/**
 * Read-only SQL over SecurityIQ's own agent data, shared by the itops
 * services. Every statement takes the tenant as $1 and also runs under
 * forced row-level security. Column and table names are fixed text; only
 * values are parameters.
 */
import { EntityManager } from 'typeorm';
import { AGENT_STATUS_CTE, moduleHealth, statusParams, thresholdsFromEnv } from '../endpoint-management/agent-status';

/** Latest posture snapshot per device: only the tables the itops views use. */
export const LATEST_POSTURE_SQL = `
  SELECT DISTINCT ON (device_id) device_id, collected_at,
         tables -> 'hardware' AS hardware, tables -> 'system_info' AS system_info,
         tables -> 'disk_encryption' AS disk_encryption, tables -> 'logged_in_users' AS logged_in_users,
         tables -> 'local_admins' AS local_admins, tables -> 'firewall' AS firewall
    FROM posture_snapshot
   WHERE tenant_id = $1 AND ($2::text IS NULL OR device_id = $2)
   ORDER BY device_id, collected_at DESC`;

/** Latest patch assessment per device (patch_status events, kind assessment). */
export const LATEST_ASSESSMENT_SQL = `
  SELECT DISTINCT ON (device_id) device_id, occurred_at, raw_event
    FROM security_event
   WHERE tenant_id = $1 AND event_type = 'patch_status' AND raw_event ->> 'kind' = 'assessment'
     AND ($2::text IS NULL OR device_id = $2)
   ORDER BY device_id, occurred_at DESC`;

/** Software inventory per device (vuln-intel's assembled inventory_snapshot). */
export const INVENTORY_SQL = `
  SELECT device_id, hostname, platform, os, rows, row_count, collected_at, complete
    FROM vuln_device_inventory
   WHERE tenant_id = $1 AND ($2::text IS NULL OR device_id = $2)`;

/** Open vulnerability findings per device. */
export const VULN_COUNTS_SQL = `
  SELECT device_id, count(*)::int AS open,
         count(*) FILTER (WHERE severity = 'critical')::int AS critical,
         count(*) FILTER (WHERE severity = 'high')::int AS high,
         count(*) FILTER (WHERE kev)::int AS kev
    FROM vuln_finding
   WHERE tenant_id = $1 AND state = 'open' AND ($2::text IS NULL OR device_id = $2)
   GROUP BY device_id`;

/** Fleet rows (endpoint FULL JOIN device_agent) with agent status. */
export const FLEET_SQL = `${AGENT_STATUS_CTE}
  SELECT * FROM fleet WHERE ($4::text IS NULL OR device_id = $4) ORDER BY hostname NULLS LAST, device_id`;

export interface Table { rows: Record<string, unknown>[]; supported: boolean; error: string | null }

/** A posture table as stored: {rows, supported, error}; null when absent. */
export function table(raw: unknown): Table | null {
  const t = typeof raw === 'string' ? safeJson(raw) : raw;
  if (!t || typeof t !== 'object') return null;
  const o = t as Record<string, any>;
  return {
    rows: Array.isArray(o.rows) ? o.rows.filter((r: unknown) => r && typeof r === 'object') : [],
    supported: o.supported !== false,
    error: typeof o.error === 'string' && o.error ? o.error.slice(0, 300) : null,
  };
}

export function firstRow(raw: unknown): Record<string, unknown> | null {
  return table(raw)?.rows[0] ?? null;
}

export function safeJson(s: string): unknown {
  try { return JSON.parse(s); } catch { return null; }
}

export function jsonOf<T = any>(v: unknown): T | null {
  return (typeof v === 'string' ? safeJson(v) : v) as T | null;
}

export async function byDevice<T extends { device_id: string }>(m: EntityManager, sql: string, tenantId: string, deviceId: string | null = null): Promise<Map<string, T>> {
  const rows: T[] = (await m.query(sql, [tenantId, deviceId])) ?? [];
  return new Map(rows.map((r) => [r.device_id, r]));
}

export async function fleet(m: EntityManager, tenantId: string, deviceId: string | null = null): Promise<any[]> {
  return (await m.query(FLEET_SQL, [...statusParams(tenantId, thresholdsFromEnv()), deviceId])) ?? [];
}

/** Hardware facts as the console shows them; nulls stay null (never guessed). */
export function hardwareView(posture: any | undefined) {
  const hw = firstRow(posture?.hardware) ?? {};
  const sys = firstRow(posture?.system_info) ?? {};
  const s = (v: unknown) => (typeof v === 'string' && v ? v : null);
  const n = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  return {
    manufacturer: s(hw.manufacturer), model: s(hw.model), serial: s(hw.serial) ?? s(sys.serial),
    biosVendor: s(hw.bios_vendor), biosVersion: s(hw.bios_version), cpuModel: s(hw.cpu_model),
    cpuCores: n(hw.cpu_cores), memoryMb: n(hw.memory_mb),
    os: { name: s(sys.product_name), version: s(sys.os_version), build: s(sys.build), arch: s(sys.arch), kernel: s(sys.kernel) },
    reported: !!table(posture?.hardware)?.rows.length,
    collectedAt: posture?.collected_at ?? null,
  };
}

/** 'on' | 'off' | 'unknown' from the disk_encryption posture table. */
export function encryptionState(posture: any | undefined): 'on' | 'off' | 'unknown' {
  const t = table(posture?.disk_encryption);
  if (!t || !t.supported || t.error || !t.rows.length) return 'unknown';
  return t.rows.some((r) => r.protected === true || r.status === 'on') ? 'on' : 'off';
}

export function agentView(f: any) {
  return {
    status: f.agent_status, version: f.agent_version ?? null, deviceGroup: f.device_group ?? null,
    enrolledAt: f.enrolled_at ?? null, heartbeatAt: f.heartbeat_at ?? null, online: !!f.online,
    isolated: !!f.isolated, modulesNotHealthy: Number(f.modules_not_healthy ?? 0),
    modules: moduleHealth(f.module_health),
  };
}

/** Software rows of one inventory, without Windows KB rows (those are patches). */
export function softwareRows(inv: any | undefined): Array<{ name: string; version: string; publisher: string; source: string }> {
  const rows = jsonOf<any[]>(inv?.rows) ?? [];
  return rows.filter((r) => r && typeof r.name === 'string' && r.source !== 'windows_kb')
    .map((r) => ({ name: r.name, version: String(r.version ?? ''), publisher: String(r.publisher ?? ''), source: String(r.source ?? '') }));
}

export function clampLimit(v: unknown, def = 200, max = 2000): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), max) : def;
}

export function iso(v: unknown): string | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** Rows of an UPDATE/DELETE ... RETURNING: TypeORM's postgres driver answers [rows, count] for those, rows for INSERT. */
export function returned<T = any>(res: unknown): T[] {
  if (Array.isArray(res) && res.length === 2 && Array.isArray(res[0]) && typeof res[1] === 'number') return res[0] as T[];
  return (Array.isArray(res) ? res : []) as T[];
}
