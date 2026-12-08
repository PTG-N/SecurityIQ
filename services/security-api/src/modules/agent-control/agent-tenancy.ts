import { DataSource, EntityManager } from 'typeorm';

/**
 * Agent requests carry no user principal, so the tenancy interceptor never
 * binds a tenant for them. Each unit of agent work binds its own tenant,
 * transaction-local (is_local = true), exactly as the v1 ingest path does —
 * forced RLS stays in force rather than being exempted.
 */
export async function bindTenant(manager: EntityManager, tenantId: string): Promise<void> {
  await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
}

export function withTenant<T>(ds: DataSource, tenantId: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
  return ds.transaction(async (manager) => {
    await bindTenant(manager, tenantId);
    return fn(manager);
  });
}

/** Which tenant a device belongs to (agent_device_route has no RLS by design). */
export async function tenantForDevice(q: DataSource | EntityManager, deviceId: string): Promise<string | null> {
  const rows = await q.query('SELECT tenant_id FROM agent_device_route WHERE device_id = $1', [deviceId]);
  return rows?.[0]?.tenant_id ?? null;
}

/**
 * TypeORM's postgres driver returns `[rows, rowCount]` for UPDATE/DELETE …
 * RETURNING and plain `rows` otherwise. Normalise to rows.
 */
export function returningRows<T = any>(result: any): T[] {
  if (Array.isArray(result) && result.length === 2 && Array.isArray(result[0]) && typeof result[1] === 'number') {
    return result[0];
  }
  return Array.isArray(result) ? result : [];
}

/** RFC 3339 UTC without milliseconds, as Go's time.Time JSON round-trips it. */
export function rfc3339(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface AgentDeviceContext {
  tenantId: string;
  deviceId: string;
  platform: string;
  certificateFingerprint?: string;
}
