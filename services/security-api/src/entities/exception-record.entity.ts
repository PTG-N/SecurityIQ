import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Time-bound, auditable exception (p.19, p.33).
 *
 * `expiresAt` is NOT NULL and there is no renewal flag by design — p.19 shows
 * the expiring exception as "auto-expires (no renewal by default)". A permanent
 * exception is just an undocumented policy change, which is exactly what this
 * model exists to prevent.
 */
@Entity('exception_record')
@Index(['tenantId', 'exceptionKey'], { unique: true })
@Index(['tenantId', 'status', 'expiresAt'])
export class ExceptionRecord extends TenantEntity {
  @Column({ name: 'exception_key', type: 'text' })
  exceptionKey: string;

  @Column({ name: 'target_type', type: 'text' })
  targetType: 'policy' | 'guardrail' | 'detection_rule' | 'endpoint';

  @Column({ name: 'target_key', type: 'text' })
  targetKey: string;

  @Column({ type: 'text' })
  reason: string;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  scope: Record<string, unknown>;

  @Column({ name: 'requested_by', type: 'text' })
  requestedBy: string;

  @Column({ name: 'approved_by', type: 'text', nullable: true })
  approvedBy: string | null;

  @Column({ name: 'compensating_control', type: 'text', nullable: true })
  compensatingControl: string | null;

  @Column({ type: 'text', default: 'requested' })
  status: 'requested' | 'approved' | 'active' | 'expired' | 'revoked' | 'rejected';

  @Column({ name: 'starts_at', type: 'timestamptz', nullable: true })
  startsAt: Date | null;

  /** Required. An exception without an end date is a policy change. */
  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt: Date;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt: Date | null;
}
