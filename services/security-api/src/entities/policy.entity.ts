import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Policy metadata model (p.31): discoverable, scoped, versioned, testable,
 * enforceable, auditable. The author/approver split is enforced by
 * common/auth/separation-of-duties.ts, not by process.
 */
@Entity('policy')
@Index(['tenantId', 'policyKey'], { unique: true })
export class Policy extends TenantEntity {
  @Column({ name: 'policy_key', type: 'text' })
  policyKey: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text', nullable: true })
  description: string | null;

  @Column({ type: 'text' })
  dimension: string;

  @Column({ type: 'text', default: 'draft' })
  status: 'draft' | 'review' | 'approved' | 'active' | 'superseded' | 'retired';

  @Column({ type: 'text', default: '1.0.0' })
  version: string;

  @Column({ name: 'business_owner', type: 'text', nullable: true })
  businessOwner: string | null;

  @Column({ name: 'technical_owner', type: 'text', nullable: true })
  technicalOwner: string | null;

  @Column({ name: 'created_by', type: 'text' })
  createdBy: string;

  @Column({ name: 'approved_by', type: 'text', nullable: true })
  approvedBy: string | null;

  @Column({ name: 'enforcement_mode', type: 'text', default: 'monitor' })
  enforcementMode: 'monitor' | 'warn' | 'block';

  @Column({ type: 'text', default: 'medium' })
  severity: string;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  scope: Record<string, unknown>;

  @Column({ name: 'normative_content', type: 'jsonb', default: () => "'{}'" })
  normativeContent: Record<string, unknown>;

  @Column({ name: 'effective_from', type: 'timestamptz', nullable: true })
  effectiveFrom: Date | null;

  @Column({ name: 'next_review_at', type: 'timestamptz', nullable: true })
  nextReviewAt: Date | null;
}
