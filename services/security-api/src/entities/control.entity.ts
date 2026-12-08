import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A mitigating control and its assurance state (p.28, p.29).
 *
 * `verified` and `lastVerifiedAt` exist because of one hard constraint:
 * "no credit for stale, expired, or unverified controls" (p.29). A control
 * nobody has checked is a belief, not a mitigation, and must not reduce a
 * residual risk score.
 */
@Entity('control')
@Index(['tenantId', 'controlKey'], { unique: true })
export class Control extends TenantEntity {
  @Column({ name: 'control_key', type: 'text' })
  controlKey: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ name: 'control_type', type: 'text', default: 'preventive' })
  controlType: 'preventive' | 'detective' | 'corrective' | 'compensating';

  /** Points of residual-risk reduction when verified and fresh. */
  @Column({ name: 'risk_reduction', type: 'numeric', precision: 5, scale: 2, default: 0 })
  riskReduction: number;

  @Column({ type: 'boolean', default: false })
  verified: boolean;

  @Column({ name: 'last_verified_at', type: 'timestamptz', nullable: true })
  lastVerifiedAt: Date | null;

  @Column({ name: 'max_age_hours', type: 'int', default: 24 })
  maxAgeHours: number;

  @Column({ type: 'text', default: 'medium' })
  assurance: 'high' | 'medium' | 'low';

  @Column({ name: 'applies_to_type', type: 'text', nullable: true })
  appliesToType: string | null;

  @Column({ name: 'applies_to_id', type: 'text', nullable: true })
  appliesToId: string | null;
}
