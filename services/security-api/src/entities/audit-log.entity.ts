import { Column, CreateDateColumn, Entity, Index, PrimaryColumn } from 'typeorm';

/**
 * Append-only, hash-chained audit record.
 *
 * There is no updatedAt and no service method that writes one. Migration 001
 * additionally revokes UPDATE and DELETE on this table from the application
 * role, so "append-only" is enforced by the database rather than by convention.
 */
@Entity('audit_log')
@Index(['tenantId', 'sequence'], { unique: true })
@Index(['tenantId', 'occurredAt'])
export class AuditLog {
  @PrimaryColumn({ type: 'uuid' })
  id: string;

  @Column({ name: 'tenant_id', type: 'uuid' })
  tenantId: string;

  /** Monotonic per tenant. The unique index turns a concurrent fork of the
   *  chain into a constraint violation instead of silent corruption. */
  @Column({ type: 'bigint', transformer: { to: (v: number) => v, from: (v: string) => Number(v) } })
  sequence: number;

  @Column({ name: 'occurred_at', type: 'timestamptz' })
  occurredAt: Date;

  @Column({ type: 'text' })
  actor: string;

  @Column({ type: 'text' })
  action: string;

  @Column({ name: 'target_type', type: 'text' })
  targetType: string;

  @Column({ name: 'target_id', type: 'text' })
  targetId: string;

  @Column({ type: 'jsonb' })
  payload: Record<string, unknown>;

  @Column({ name: 'previous_hash', type: 'text', nullable: true })
  previousHash: string | null;

  @Column({ type: 'text' })
  hash: string;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
