import { CallHandler, ExecutionContext, Injectable, NestInterceptor } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { Observable, firstValueFrom, from } from 'rxjs';
import { DataSource } from 'typeorm';
import { Principal } from '../auth/principal';
import { tenantStorage } from './tenant-context';

/**
 * Binds the request's tenant to a single database connection for the whole
 * request, so PostgreSQL row-level security enforces isolation in the database
 * rather than only in application code.
 *
 * ── IMPORTANT ────────────────────────────────────────────────────────────────
 * PostgreSQL exempts a table's OWNER from row-level security unless
 * FORCE ROW LEVEL SECURITY is set. Migration 001 creates a NON-OWNER
 * application role and forces RLS on every tenant-scoped table, so these
 * policies are load-bearing rather than decorative. Connect as securityiq_app,
 * never as the migration owner. `GET /health` reports `rlsForced` so a green
 * check cannot hide a broken configuration.
 *
 * The whole handler runs inside one transaction. `set_config(..., true)` makes
 * the setting transaction-local, so it is discarded on commit and can never
 * leak onto a pooled connection.
 */
@Injectable()
export class TenancyInterceptor implements NestInterceptor {
  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  intercept(ctx: ExecutionContext, next: CallHandler): Observable<any> {
    const principal: Principal | undefined = ctx.switchToHttp().getRequest().principal;

    // Unauthenticated routes (health, agent ingest, dev login) resolve and bind
    // their own tenant inside their own transaction.
    if (!principal?.tenantId) return next.handle();

    return from(
      this.dataSource.transaction(async (manager) => {
        await manager.query('SELECT set_config($1, $2, true)', [
          'app.tenant_id',
          principal.tenantId,
        ]);
        return tenantStorage.run(
          { tenantId: principal.tenantId, manager },
          () => firstValueFrom(next.handle()),
        );
      }),
    );
  }
}
