import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * D5 · Risk case (p.26-p.30). The synthesis object an analyst actually works.
 *
 * All three scores are stored — inherent, confidence-adjusted, residual —
 * because collapsing them loses the two facts that matter most: how bad it
 * would be without controls, and how much the controls actually bought.
 */
@Entity('risk_case')
@Index(['tenantId', 'caseKey'], { unique: true })
@Index(['tenantId', 'priority', 'status'])
export class RiskCase extends TenantEntity {
  @Column({ name: 'case_key', type: 'text' })
  caseKey: string;

  @Column({ type: 'text' })
  title: string;

  @Column({ name: 'subject_type', type: 'text' })
  subjectType: 'endpoint' | 'ai_agent' | 'session' | 'connection';

  @Column({ name: 'subject_id', type: 'text' })
  subjectId: string;

  @Column({ name: 'inherent_score', type: 'numeric', precision: 5, scale: 2, default: 0 })
  inherentScore: number;

  @Column({ name: 'identity_confidence', type: 'numeric', precision: 5, scale: 2, default: 0 })
  identityConfidence: number;

  @Column({ name: 'residual_score', type: 'numeric', precision: 5, scale: 2, default: 0 })
  residualScore: number;

  @Column({ type: 'text', default: 'LOW' })
  band: string;

  @Column({ type: 'text', default: 'P4' })
  priority: 'P1' | 'P2' | 'P3' | 'P4';

  /** Component contributions, waterfall steps, rationale and constraints. */
  @Column({ name: 'score_breakdown', type: 'jsonb', nullable: true })
  scoreBreakdown: Record<string, unknown> | null;

  @Column({ type: 'text', default: 'open' })
  status: 'open' | 'investigating' | 'contained' | 'remediated' | 'closed';

  @Column({ name: 'assigned_to', type: 'text', nullable: true })
  assignedTo: string | null;

  @Column({ name: 'evidence_ids', type: 'text', array: true, default: () => "'{}'" })
  evidenceIds: string[];

  // ── SLA clocks (p.36) ─────────────────────────────────────────────────────
  @Column({ name: 'opened_at', type: 'timestamptz', default: () => 'now()' })
  openedAt: Date;

  @Column({ name: 'acknowledged_at', type: 'timestamptz', nullable: true })
  acknowledgedAt: Date | null;

  @Column({ name: 'closed_at', type: 'timestamptz', nullable: true })
  closedAt: Date | null;

  // ── §34 incident composition and lifecycle ──────────────────────────────
  @Column({ name: 'alert_ids', type: 'uuid', array: true, default: () => "'{}'" })
  alertIds: string[];

  @Column({ name: 'event_ids', type: 'uuid', array: true, default: () => "'{}'" })
  eventIds: string[];

  @Column({ name: 'contained_at', type: 'timestamptz', nullable: true })
  containedAt: Date | null;

  @Column({ name: 'resolved_at', type: 'timestamptz', nullable: true })
  resolvedAt: Date | null;
}
