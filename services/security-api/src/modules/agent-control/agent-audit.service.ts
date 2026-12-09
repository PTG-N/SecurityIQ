import { Injectable, Logger } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { withTenant } from './agent-tenancy';
import { AuditThrottle } from './wire/audit-throttle';

export interface AgentAuditEntry {
  actor: string;
  action: string;
  targetType: string;
  targetId: string;
  payload: Record<string, unknown>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Audit records written outside a request's own transaction: refusals whose
 * transaction rolls back (enrolment), failures before any transaction
 * (agent authentication) and streamed downloads. Each record gets its own
 * tenant-bound transaction (forced RLS, as everywhere). A failure to audit
 * is logged and never changes the answer the caller gets.
 */
@Injectable()
export class AgentAuditService {
  private readonly logger = new Logger('agent-audit');
  private readonly throttle = new AuditThrottle(60_000);

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly audit: AuditService,
  ) {}

  async record(tenantId: string, entry: AgentAuditEntry): Promise<void> {
    if (!UUID_RE.test(tenantId)) return;
    try {
      await withTenant(this.dataSource, tenantId, (m) => this.audit.append(m, { tenantId, ...entry }));
    } catch (err) {
      this.logger.error(`audit ${entry.action} for tenant ${tenantId} not written: ${(err as Error)?.message ?? err}`);
    }
  }

  /**
   * At most one record per `key` a minute (see AuditThrottle); the record
   * carries `suppressedSinceLast`. For events unauthenticated callers can cause.
   */
  async recordThrottled(tenantId: string, key: string, entry: AgentAuditEntry): Promise<void> {
    const t = this.throttle.hit(`${tenantId}|${key}`);
    if (!t.emit) return;
    await this.record(tenantId, { ...entry, payload: { ...entry.payload, suppressedSinceLast: t.suppressed } });
  }
}
