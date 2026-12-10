import { Column, Entity, Index } from 'typeorm';
import { BitemporalTenantEntity } from './base.entity';

/**
 * Evidence is the substrate of the whole platform: every entity, score, edge
 * and decision references it (p.4, p.34, p.35).
 *
 * ── NO HARD DELETE ───────────────────────────────────────────────────────────
 * p.29 states the constraint plainly: "preserve audit evidence - do not delete
 * or alter raw events or artifacts". Retention expiry sets `expired_at` and
 * moves the body to cold storage; the row itself stays as a tombstone so
 * anything referencing it still resolves.
 */
@Entity('evidence')
@Index(['tenantId', 'subjectType', 'subjectId'])
@Index(['tenantId', 'observedAt'])
export class Evidence extends BitemporalTenantEntity {
  @Column({ name: 'evidence_type', type: 'text' })
  evidenceType: string;

  @Column({ name: 'subject_type', type: 'text' })
  subjectType: string;

  @Column({ name: 'subject_id', type: 'text' })
  subjectId: string;

  @Column({ name: 'source_system', type: 'text' })
  sourceSystem: string;

  /**
   * authoritative | corroborating | inferred - drives source_authority in D1.
   * `self_reported` (SR-24, additive): a subject's own unconfirmed report,
   * such as an agent's command result; never independent verification and
   * never written with subject_type 'endpoint', so D1 does not read it.
   */
  @Column({ type: 'text', default: 'corroborating' })
  authority: 'authoritative' | 'corroborating' | 'inferred' | 'self_reported';

  @Column({ type: 'jsonb' })
  body: Record<string, unknown>;

  @Column({ type: 'text', default: 'internal' })
  sensitivity: 'restricted' | 'confidential' | 'internal' | 'public';

  @Column({ name: 'retention_days', type: 'int', default: 365 })
  retentionDays: number;

  /** Set when retention expires. The row is NEVER deleted. */
  @Column({ name: 'expired_at', type: 'timestamptz', nullable: true })
  expiredAt: Date | null;

  @Column({ name: 'cold_storage_ref', type: 'text', nullable: true })
  coldStorageRef: string | null;
}
