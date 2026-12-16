import { EntityManager } from 'typeorm';

/**
 * TypeORM's postgres driver returns `[rows, affected]` for UPDATE and
 * DELETE (with or without RETURNING) and plain rows otherwise. Every query
 * of this module goes through here so callers always get rows.
 */
export function rows<T = any>(r: any): T[] {
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && typeof r[1] === 'number') return r[0];
  return Array.isArray(r) ? r : [];
}

export async function sq<T = any>(m: EntityManager, sql: string, params: unknown[] = []): Promise<T[]> {
  return rows<T>(await m.query(sql, params));
}
