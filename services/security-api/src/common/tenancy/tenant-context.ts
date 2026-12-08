import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { AsyncLocalStorage } from 'async_hooks';
import { DataSource, EntityManager } from 'typeorm';

export interface TenantStore {
  tenantId: string;
  manager: EntityManager;
}

/**
 * Request-scoped tenant context.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * Row-level security reads `current_setting('app.tenant_id')`, which is SESSION
 * state — and a session is a POOLED CONNECTION. Setting it outside a
 * transaction binds it to whichever connection happened to be borrowed, while
 * the next query in the same request may be served by a different connection
 * that still carries a PREVIOUS request's tenant. That is a cross-tenant read,
 * and it is the kind of defect that passes every code review because the code
 * looks correct.
 *
 * The fix is to pin one connection per request: the interceptor opens a
 * transaction, sets the tenant with is_local = true so it dies with the
 * transaction, and publishes that EntityManager here. Every service reads and
 * writes through it, so every query in a request is guaranteed to run on the
 * connection that carries the right tenant.
 */
export const tenantStorage = new AsyncLocalStorage<TenantStore>();

@Injectable()
export class TenantContext {
  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  /**
   * The tenant-bound EntityManager for this request.
   *
   * Falls back to the default manager for callers that legitimately run
   * without a user principal — the agent ingest path and scheduled jobs —
   * both of which bind their own tenant inside their own transaction.
   */
  get manager(): EntityManager {
    return tenantStorage.getStore()?.manager ?? this.dataSource.manager;
  }

  get tenantId(): string | undefined {
    return tenantStorage.getStore()?.tenantId;
  }

  get isBound(): boolean {
    return tenantStorage.getStore() !== undefined;
  }
}
