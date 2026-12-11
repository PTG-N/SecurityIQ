import { Injectable, Logger } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AuditLog } from '../../entities/audit-log.entity';

/**
 * Per-tenant, transaction-scoped lock on the audit chain. Same key scheme as
 * the other agent-control advisory locks (`<table>/<tenant>`), so the common
 * AuditService can adopt the identical key later and every writer then
 * shares one lock (docs/agent/proposals/control-plane-audit-sequence-race.md).
 */
export const AUDIT_CHAIN_LOCK_SQL = `SELECT pg_advisory_xact_lock(hashtextextended('audit_log/' || $1::text, 0))`;
export const AUDIT_SEQUENCE_CONSTRAINT = 'audit_log_sequence_uk';
/** Retries against writers outside agent-control, which do not take the lock. */
export const AUDIT_APPEND_ATTEMPTS = 8;

type AuditEntry = Parameters<AuditService['append']>[1];

/** True only for the (tenant_id, sequence) unique violation of audit_log. */
export function isAuditSequenceConflict(err: unknown): boolean {
  const e = err as { code?: string; constraint?: string; driverError?: { code?: string; constraint?: string } } | null;
  const code = e?.code ?? e?.driverError?.code;
  const constraint = e?.constraint ?? e?.driverError?.constraint;
  return code === '23505' && constraint === AUDIT_SEQUENCE_CONSTRAINT;
}

/**
 * agent-control's AuditService (provided in AgentControlModule under the
 * AuditService token, not exported, so only this module's writers use it).
 *
 * Root cause it works around: AuditService.append reads the tenant's head
 * (max sequence) and inserts head + 1 with no lock. Two READ COMMITTED
 * transactions that read the same head both insert the same sequence; the
 * second blocks on audit_log_sequence_uk and fails with 23505 when the first
 * commits — rolling back an enrolment (500 to the agent) or, for records
 * written on their own (AgentAuditService), losing the record.
 *
 * Here, without changing the shared service (owned elsewhere, rule 8):
 * 1. `pg_advisory_xact_lock` per tenant before reading the head, held until
 *    commit: agent-control writers append one after another, and the head
 *    they read (a new READ COMMITTED snapshot after the lock) is the last
 *    committed record, so the chain never forks.
 * 2. Each append runs under a SAVEPOINT; on that one unique violation —
 *    caused by a writer outside this module, which does not take the lock —
 *    roll back to the savepoint and append again on the new head. AuditService
 *    documents this ("the unique index ... makes that a constraint violation
 *    rather than silent corruption, and the caller retries"). Any other error
 *    is rethrown untouched.
 * A manager with no open transaction gets one (the lock needs a transaction).
 */
@Injectable()
export class SerialisedAuditService extends AuditService {
  private readonly serialLogger = new Logger('agent-audit-chain');

  constructor(ctx: TenantContext) {
    super(ctx);
  }

  override async append(manager: EntityManager, entry: AuditEntry): Promise<AuditLog> {
    if (!manager.queryRunner?.isTransactionActive) {
      return manager.transaction((m) => this.append(m, entry));
    }
    await manager.query(AUDIT_CHAIN_LOCK_SQL, [entry.tenantId]);
    for (let attempt = 1; ; attempt++) {
      const savepoint = `siq_audit_append_${attempt}`;
      await manager.query(`SAVEPOINT ${savepoint}`);
      try {
        const row = await super.append(manager, entry);
        await manager.query(`RELEASE SAVEPOINT ${savepoint}`);
        return row;
      } catch (err) {
        if (!isAuditSequenceConflict(err) || attempt >= AUDIT_APPEND_ATTEMPTS) throw err;
        await manager.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
        this.serialLogger.warn(`audit ${entry.action} for tenant ${entry.tenantId}: sequence taken by a concurrent writer; appending on the new head (attempt ${attempt + 1})`);
      }
    }
  }
}
