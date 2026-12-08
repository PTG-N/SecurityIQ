import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * D5 · a verified state delta (p.27, p.28).
 *
 * "Change intelligence requires a verified delta, its duration, its context,
 * and the controls still standing." Both prior and current state are stored:
 * a change record without the prior state cannot be reasoned about, only
 * reacted to.
 */
@Entity('change_event')
@Index(['tenantId', 'subjectId', 'firstObservedAt'])
export class ChangeEvent extends TenantEntity {
  @Column({ name: 'change_key', type: 'text' })
  changeKey: string;

  @Column({ name: 'subject_type', type: 'text' })
  subjectType: string;

  @Column({ name: 'subject_id', type: 'text' })
  subjectId: string;

  @Column({ name: 'change_type', type: 'text' })
  changeType: string;

  @Column({ name: 'field_name', type: 'text' })
  fieldName: string;

  @Column({ name: 'prior_state', type: 'jsonb', nullable: true })
  priorState: Record<string, unknown> | null;

  @Column({ name: 'current_state', type: 'jsonb', nullable: true })
  currentState: Record<string, unknown> | null;

  @Column({ name: 'prior_verified_at', type: 'timestamptz', nullable: true })
  priorVerifiedAt: Date | null;

  @Column({ name: 'first_observed_at', type: 'timestamptz' })
  firstObservedAt: Date;

  @Column({ name: 'last_observed_at', type: 'timestamptz', nullable: true })
  lastObservedAt: Date | null;

  /** Null means no change ticket — an unauthorized change, which is itself
   *  a strong risk signal (p.28 shows "None (No Change Ticket)"). */
  @Column({ name: 'authorized_change_ref', type: 'text', nullable: true })
  authorizedChangeRef: string | null;

  @Column({ type: 'boolean', default: true })
  reversible: boolean;

  @Column({ type: 'text', nullable: true })
  actor: string | null;

  @Column({ type: 'text' })
  source: string;
}
