import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A recorded policy evaluation.
 *
 * Every decision is persisted, including ALLOW. Recording only denials means
 * you can never answer "was this considered?" — and that is the question asked
 * after something gets through.
 */
@Entity('policy_decision')
@Index(['tenantId', 'decidedAt'])
@Index(['tenantId', 'decision'])
@Index(['tenantId', 'actorId'])
export class PolicyDecision extends TenantEntity {
  @Column({ name: 'decision_key', type: 'text' })
  decisionKey: string;

  /** data_movement | agent_tool | agent_data_access | agent_destination */
  @Column({ type: 'text' })
  kind: string;

  @Column({ type: 'text' })
  decision: 'ALLOW' | 'MONITOR' | 'WARN' | 'RESTRICT' | 'BLOCK';

  @Column({ name: 'actor_type', type: 'text' })
  actorType: string;

  @Column({ name: 'actor_id', type: 'text' })
  actorId: string;

  @Column({ name: 'device_id', type: 'text', nullable: true })
  deviceId: string | null;

  @Column({ name: 'resource_id', type: 'text', nullable: true })
  resourceId: string | null;

  @Column({ type: 'text', nullable: true })
  classification: string | null;

  @Column({ name: 'destination_id', type: 'text', nullable: true })
  destinationId: string | null;

  @Column({ name: 'trust_state', type: 'text', nullable: true })
  trustState: string | null;

  /** Every rule that matched, with its reason — not just the winner. */
  @Column({ name: 'matched_rules', type: 'jsonb', default: () => "'[]'" })
  matchedRules: unknown[];

  @Column({ type: 'text' })
  explanation: string;

  @Column({ name: 'recommended_actions', type: 'text', array: true, default: () => "'{}'" })
  recommendedActions: string[];

  /** Set once a response action has been raised from this decision. */
  @Column({ name: 'response_action_key', type: 'text', nullable: true })
  responseActionKey: string | null;

  @Column({ name: 'decided_at', type: 'timestamptz' })
  decidedAt: Date;
}
