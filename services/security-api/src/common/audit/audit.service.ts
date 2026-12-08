import { Injectable, Logger } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { v4 as uuid } from 'uuid';
import { AuditLog } from '../../entities/audit-log.entity';
import { TenantContext } from '../tenancy/tenant-context';
import { ChainableRecord, GENESIS_HASH, computeHash, verifyChain } from './hash-chain';

@Injectable()
export class AuditService {
  private readonly logger = new Logger('audit');

  constructor(private readonly ctx: TenantContext) {}

  /**
   * Append one audit record, chained to the tenant's current head.
   *
   * Serialisation matters here: two concurrent appends that both read the same
   * head would fork the chain. The unique index on (tenant_id, sequence) makes
   * that a constraint violation rather than silent corruption, and the caller
   * retries.
   */
  async append(
    manager: EntityManager,
    entry: {
      tenantId: string;
      actor: string;
      action: string;
      targetType: string;
      targetId: string;
      payload?: unknown;
      occurredAt?: Date;
    },
  ): Promise<AuditLog> {
    const head = await manager
      .createQueryBuilder(AuditLog, 'a')
      .where('a.tenantId = :tenantId', { tenantId: entry.tenantId })
      .orderBy('a.sequence', 'DESC')
      .limit(1)
      .getOne();

    const record: ChainableRecord = {
      id: uuid(),
      tenantId: entry.tenantId,
      occurredAt: entry.occurredAt ?? new Date(),
      actor: entry.actor,
      action: entry.action,
      targetType: entry.targetType,
      targetId: entry.targetId,
      payload: entry.payload ?? {},
      previousHash: head?.hash ?? GENESIS_HASH,
    };
    record.hash = computeHash(record);

    const row = manager.create(AuditLog, {
      id: record.id,
      tenantId: record.tenantId,
      sequence: (head?.sequence ?? 0) + 1,
      occurredAt: record.occurredAt,
      actor: record.actor,
      action: record.action,
      targetType: record.targetType,
      targetId: record.targetId,
      payload: record.payload as any,
      previousHash: record.previousHash,
      hash: record.hash,
    });
    return manager.save(AuditLog, row);
  }

  /** Verify the tenant's chain end-to-end. Exposed so an auditor can run it. */
  async verify(tenantId: string): Promise<{ valid: boolean; records: number; brokenAtIndex?: number; reason?: string }> {
    const rows = await this.ctx.manager.find(AuditLog, {
      where: { tenantId }, order: { sequence: 'ASC' },
    });
    const result = verifyChain(
      rows.map((r) => ({
        id: r.id, tenantId: r.tenantId, occurredAt: r.occurredAt, actor: r.actor,
        action: r.action, targetType: r.targetType, targetId: r.targetId,
        payload: r.payload, previousHash: r.previousHash, hash: r.hash,
      })),
    );
    if (!result.valid) {
      this.logger.error(`audit chain for tenant ${tenantId} failed verification: ${result.reason}`);
    }
    return { ...result, records: rows.length };
  }
}
