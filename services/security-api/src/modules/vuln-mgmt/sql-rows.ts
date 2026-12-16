import { AUDIT_CHAIN_LOCK_SQL } from '../agent-control/serialised-audit.service';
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

/**
 * Takes agent-control's per-tenant audit-chain lock for the rest of the
 * transaction before any audited write (serialised-audit.service.ts): the
 * shared AuditService reads the head and inserts head + 1 without a lock,
 * so two writers in one tenant (an agent upload and a console request)
 * could otherwise collide on audit_log_sequence_uk.
 */
export async function lockAuditChain(m: EntityManager, tenantId: string): Promise<void> {
  await m.query(AUDIT_CHAIN_LOCK_SQL, [tenantId]);
}
