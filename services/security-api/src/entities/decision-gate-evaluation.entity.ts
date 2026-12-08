import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * One row per gate per response action (p.36: "DECISION GATES — ALL MUST PASS").
 *
 * Storing the evaluation rather than just the verdict is what lets someone
 * answer, six months later, "why was this containment allowed to run?" — which
 * is the question that gets asked after the one time it should not have been.
 */
@Entity('decision_gate_evaluation')
@Index(['tenantId', 'responseActionId'])
export class DecisionGateEvaluation extends TenantEntity {
  @Column({ name: 'response_action_id', type: 'uuid' })
  responseActionId: string;

  @Column({ type: 'text' })
  gate:
    | 'identity_confidence' | 'evidence_threshold' | 'business_impact' | 'policy_authority'
    | 'blast_radius' | 'reversibility' | 'maintenance_window' | 'owner_review';

  @Column({ type: 'boolean' })
  passed: boolean;

  @Column({ type: 'text' })
  detail: string;

  @Column({ name: 'evaluated_at', type: 'timestamptz', default: () => 'now()' })
  evaluatedAt: Date;
}
