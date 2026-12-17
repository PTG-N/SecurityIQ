import { BadRequestException } from '@nestjs/common';
import { EntityManager } from 'typeorm';

/** Shared, dependency-free helpers for the soc module. */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Sev = (typeof SEVERITIES)[number];
export const SEV_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export const TLPS = ['clear', 'green', 'amber', 'amber+strict', 'red'] as const;
export type Tlp = (typeof TLPS)[number];
export const TLP_RANK: Record<string, number> = { clear: 0, green: 1, amber: 2, 'amber+strict': 3, red: 4 };

export async function bindTenant(m: EntityManager, tenantId: string) {
  await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
}

export function bad(detail: string): never {
  throw new BadRequestException({ type: 'https://securityiq/errors/validation', title: 'Invalid request', status: 400, detail });
}

export function optStr(v: unknown, field: string, max = 200): string | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string') bad(`${field} must be a string`);
  const s = v.trim();
  if (s.length > max) bad(`${field} must be at most ${max} characters`);
  return s || undefined;
}

export function reqStr(v: unknown, field: string, min: number, max: number): string {
  const s = optStr(v, field, max);
  if (!s || s.length < min) bad(`${field} is required (${min}–${max} characters)`);
  return s;
}

export function intIn(v: unknown, field: string, min: number, max: number, dflt: number): number {
  if (v === undefined || v === null || v === '') return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) bad(`${field} must be an integer from ${min} to ${max}`);
  return n;
}

export function oneOf<T extends string>(v: unknown, field: string, allowed: readonly T[], dflt?: T): T {
  if ((v === undefined || v === null || v === '') && dflt !== undefined) return dflt;
  if (typeof v !== 'string' || !allowed.includes(v as T)) bad(`${field} must be one of ${allowed.join(', ')}`);
  return v as T;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function uuid(v: unknown, field: string): string {
  if (typeof v !== 'string' || !UUID_RE.test(v)) bad(`${field} must be a UUID`);
  return v.toLowerCase();
}
export const isUuid = (v: unknown) => typeof v === 'string' && UUID_RE.test(v);

export function uuidList(v: unknown, field: string, max: number): string[] {
  if (!Array.isArray(v) || v.length === 0) bad(`${field} must be a non-empty array of alert ids`);
  if (v.length > max) bad(`${field} may hold at most ${max} ids`);
  return [...new Set(v.map((x, i) => uuid(x, `${field}[${i}]`)))];
}

/** A device id as the agent uses it (no SQL or path metacharacters needed). */
export function deviceId(v: unknown, field = 'deviceId'): string {
  if (typeof v !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(v)) bad(`${field} is not a valid device id`);
  return v;
}

export function tags(v: unknown): string[] {
  if (!Array.isArray(v)) bad('tags must be an array of strings');
  if (v.length > 20) bad('at most 20 tags');
  return [...new Set(v.map((t, i) => {
    if (typeof t !== 'string' || !/^[a-z0-9][a-z0-9:._ -]{0,39}$/i.test(t.trim())) bad(`tags[${i}] must be 1–40 letters, digits, space or :._-`);
    return t.trim().toLowerCase();
  }))];
}

export const num = (v: unknown) => (v === null || v === undefined ? 0 : Number(v));

/** Median and p90 of a list of numbers, or null. */
export function percentiles(values: number[]): { median: number | null; p90: number | null; n: number } {
  const s = values.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!s.length) return { median: null, p90: null, n: 0 };
  const at = (p: number) => s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))];
  return { median: at(0.5), p90: at(0.9), n: s.length };
}

/** TypeORM returns `[rows, rowCount]` for UPDATE and DELETE; the rows of any query result. */
export function rowsOf<T = any>(r: unknown): T[] {
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && typeof r[1] === 'number') return r[0] as T[];
  return (r as T[]) ?? [];
}
