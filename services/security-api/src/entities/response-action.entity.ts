import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** Graded automation levels (p.36). */
export type AutomationLevel =
  | 'recommend_only' | 'one_click_approve' | 'pre_authorized' | 'automatic_low_impact' | 'break_glass';

/**
 * A response action and its authorization trail.
 *
 * Note `mode`: the default is mdm_delegate. SecurityIQ asks the customer's MDM
 * to make the change rather than mutating the endpoint itself — the MDM already
 * owns the enforcement rights, the change approval and the rollback, and an
 * agent that writes security config to every laptop is a fleet-wide RCE
 * capability nobody asked to buy.
 */
@Entity('response_action')
@Index(['tenantId', 'caseId'])
export class ResponseAction extends TenantEntity {
  @Column({ name: 'case_id', type: 'uuid', nullable: true })
  caseId: string | null;

  @Column({ name: 'action_key', type: 'text' })
  actionKey: string;

  @Column({ name: 'action_type', type: 'text' })
  actionType: string;

  @Column({ name: 'target_type', type: 'text' })
  targetType: string;

  @Column({ name: 'target_id', type: 'text' })
  targetId: string;

  @Column({ type: 'text', default: 'mdm_delegate' })
  mode: 'mdm_delegate' | 'edr_delegate' | 'network_delegate' | 'recommend';

  @Column({ name: 'automation_level', type: 'text', default: 'recommend_only' })
  automationLevel: AutomationLevel;

  @Column({ type: 'boolean', default: true })
  reversible: boolean;

  @Column({ name: 'blast_radius', type: 'text', default: 'device' })
  blastRadius: 'device' | 'user' | 'zone' | 'fleet';

  @Column({ type: 'text', default: 'proposed' })
  status: 'proposed' | 'awaiting_approval' | 'approved' | 'rejected' | 'executing' | 'completed' | 'failed' | 'rolled_back';

  @Column({ name: 'requested_by', type: 'text' })
  requestedBy: string;

  @Column({ name: 'approved_by', type: 'text', array: true, default: () => "'{}'" })
  approvedBy: string[];

  @Column({ name: 'executed_at', type: 'timestamptz', nullable: true })
  executedAt: Date | null;

  @Column({ type: 'jsonb', nullable: true })
  outcome: Record<string, unknown> | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  parameters: Record<string, unknown>;

  // ── §26 remediation record — AWX traceability ───────────────────────────
  @Column({ name: 'finding_id', type: 'uuid', nullable: true })
  findingId: string | null;

  @Column({ name: 'awx_job_id', type: 'text', nullable: true })
  awxJobId: string | null;

  @Column({ name: 'awx_job_template', type: 'text', nullable: true })
  awxJobTemplate: string | null;

  @Column({ name: 'requested_at', type: 'timestamptz', default: () => 'now()' })
  requestedAt: Date;

  @Column({ name: 'started_at', type: 'timestamptz', nullable: true })
  startedAt: Date | null;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt: Date | null;

  @Column({ name: 'failure_reason', type: 'text', nullable: true })
  failureReason: string | null;

  /** §29 — never set to 'verified' from an AWX success alone. */
  @Column({ name: 'verification_status', type: 'text', nullable: true })
  verificationStatus: 'pending' | 'verified' | 'still_present' | 'failed' | null;

  @Column({ name: 'verified_at', type: 'timestamptz', nullable: true })
  verifiedAt: Date | null;
}
