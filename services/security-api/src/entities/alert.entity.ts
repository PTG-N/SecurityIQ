import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';
import { EventSource, Severity } from './security-event.entity';

export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'closed';

/**
 * The unified alert surface (§33).
 *
 * Separate from `detection` deliberately. `detection` records what SecurityIQ's
 * own rule engine concluded; `alert` is what an analyst works, regardless of
 * which system reached the conclusion. A Wazuh alert arrives pre-adjudicated
 * and has no internal detection row, so `detection` alone could not represent
 * the multi-source view Part 2 requires.
 *
 * `detectionId` links back when the alert did come from the internal engine.
 */
@Entity('alert')
@Index(['tenantId', 'status', 'severity'])
@Index(['tenantId', 'lastSeenAt'])
@Index(['tenantId', 'deviceId'])
export class Alert extends TenantEntity {
  @Column({ name: 'alert_key', type: 'text' })
  alertKey: string;

  @Column({ type: 'text' })
  title: string;

  @Column({ type: 'text', nullable: true })
  description: string | null;

  @Column({ type: 'text' })
  source: EventSource;

  @Column({ name: 'source_event_id', type: 'text', nullable: true })
  sourceEventId: string | null;

  @Column({ name: 'source_rule_id', type: 'text', nullable: true })
  sourceRuleId: string | null;

  @Column({ name: 'detection_id', type: 'uuid', nullable: true })
  detectionId: string | null;

  @Column({ type: 'text', default: 'medium' })
  severity: Severity;

  @Column({ type: 'numeric', precision: 4, scale: 3, default: 1.0 })
  confidence: number;

  @Column({ name: 'device_id', type: 'text', nullable: true })
  deviceId: string | null;

  @Column({ name: 'user_name', type: 'text', nullable: true })
  userName: string | null;

  @Column({ name: 'mitre_technique', type: 'text', nullable: true })
  mitreTechnique: string | null;

  @Column({ name: 'mitre_tactic', type: 'text', nullable: true })
  mitreTactic: string | null;

  @Column({ name: 'event_ids', type: 'uuid', array: true, default: () => "'{}'" })
  eventIds: string[];

  @Column({ name: 'evidence_ids', type: 'text', array: true, default: () => "'{}'" })
  evidenceIds: string[];

  @Column({ type: 'text', default: 'new' })
  status: AlertStatus;

  @Column({ name: 'assigned_to', type: 'text', nullable: true })
  assignedTo: string | null;

  @Column({ name: 'risk_case_id', type: 'uuid', nullable: true })
  riskCaseId: string | null;

  @Column({ name: 'first_seen_at', type: 'timestamptz' })
  firstSeenAt: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz' })
  lastSeenAt: Date;

  @Column({ name: 'acknowledged_at', type: 'timestamptz', nullable: true })
  acknowledgedAt: Date | null;

  @Column({ name: 'resolved_at', type: 'timestamptz', nullable: true })
  resolvedAt: Date | null;

  @Column({ name: 'closed_at', type: 'timestamptz', nullable: true })
  closedAt: Date | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;

  // ── Zscaler Part 1 §13 ───────────────────────────────────────────────────
  @Column({ name: 'source_product', type: 'text', nullable: true })
  sourceProduct: string | null;

  @Column({ type: 'text', nullable: true })
  category: string | null;

  @Column({ name: 'application_id', type: 'uuid', nullable: true })
  applicationId: string | null;

  @Column({ name: 'location_id', type: 'uuid', nullable: true })
  locationId: string | null;

  @Column({ name: 'principal_id', type: 'uuid', nullable: true })
  principalId: string | null;

  @Column({ name: 'policy_ref', type: 'text', nullable: true })
  policyRef: string | null;
}
