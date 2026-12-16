import { BadRequestException, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';

/**
 * Shared helpers of the detect lane (decision 15, docs/agent/scope/detect.md).
 * Every view here reads SecurityIQ data only: agent events (security_event,
 * source AGENT), agent-control tables and the detect tables.
 */

export const DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const NOT_AVAILABLE = 'not available';

export interface DeviceRow {
  device_id: string;
  hostname: string | null;
  platform: string | null;
  status: string | null;
  agent_version: string | null;
  device_group: string | null;
  last_heartbeat_at: Date | null;
  enrolled_at: Date | null;
}

/** The device's agent, or 404. A device id that is not well formed is a 400. */
export async function mustDevice(m: EntityManager, tenantId: string, deviceId: string): Promise<DeviceRow> {
  if (!DEVICE_ID_RE.test(String(deviceId ?? ''))) throw new BadRequestException('deviceId is not a valid device id.');
  const [row] = (await m.query(
    `SELECT a.device_id, coalesce(e.hostname, a.hostname) AS hostname, a.platform, a.status, a.agent_version,
            a.device_group, a.last_heartbeat_at, a.enrolled_at
       FROM device_agent a LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
      WHERE a.tenant_id = $1 AND a.device_id = $2`, [tenantId, deviceId])) ?? [];
  if (!row) throw new NotFoundException(`No SecurityIQ agent is enrolled as device ${deviceId}.`);
  return row;
}

/** Bounded integer from a query string; out-of-range values are clamped, garbage is the default. */
export function intParam(v: unknown, def: number, min: number, max: number): number {
  const n = typeof v === 'string' && /^\d{1,9}$/.test(v) ? Number(v) : typeof v === 'number' && Number.isInteger(v) ? v : def;
  return Math.min(Math.max(n, min), max);
}

/** `since` as an ISO time or a relative `<n>h` / `<n>d`; default `defHours` ago; at most 90 days back. */
export function sinceParam(v: unknown, defHours = 24 * 7): Date {
  const now = Date.now();
  const floor = now - 90 * 24 * 3600_000;
  let t = now - defHours * 3600_000;
  if (typeof v === 'string' && v) {
    const rel = /^(\d{1,4})([hd])$/.exec(v);
    if (rel) t = now - Number(rel[1]) * (rel[2] === 'h' ? 3600_000 : 86_400_000);
    else if (!Number.isNaN(Date.parse(v))) t = Date.parse(v);
    else throw new BadRequestException('since must be an ISO time or <n>h / <n>d.');
  }
  return new Date(Math.max(t, floor));
}

/** A required free-text reason, trimmed, 1–500 characters. */
export function reasonParam(v: unknown, what = 'reason'): string {
  const s = typeof v === 'string' ? v.trim() : '';
  if (!s) throw new BadRequestException(`${what} is required.`);
  if (s.length > 500) throw new BadRequestException(`${what} is at most 500 characters.`);
  return s;
}

export function newKey(prefix: string): string {
  return `${prefix}-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
}

export function num(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export function parseJson<T = any>(v: unknown): T | null {
  if (v === null || v === undefined) return null;
  if (typeof v !== 'string') return v as T;
  try { return JSON.parse(v) as T; } catch { return null; }
}

/** Minutes after which a device without heartbeat is offline (ENDPOINT_OFFLINE_AFTER_MINUTES). */
export function offlineAfterMinutes(env: Record<string, string | undefined> = process.env): number {
  const n = Number(env.ENDPOINT_OFFLINE_AFTER_MINUTES);
  return Number.isFinite(n) && n > 0 ? n : 10;
}

export interface ModuleHealth { module: string; state: string; detail?: string; since?: string }

export function moduleState(health: unknown, name: string): ModuleHealth | null {
  const list = parseJson<ModuleHealth[]>(health) ?? [];
  return Array.isArray(list) ? list.find((h) => h?.module === name) ?? null : null;
}

/** Hours since an ISO time, or null. */
export function ageHours(at: unknown, now = Date.now()): number | null {
  const t = at instanceof Date ? at.getTime() : typeof at === 'string' ? Date.parse(at) : NaN;
  return Number.isNaN(t) ? null : Math.max(0, Math.round(((now - t) / 3600_000) * 10) / 10);
}
