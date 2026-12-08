import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Detection / decision rule metadata model (p.32).
 *
 * "A rule is trustworthy when its inputs, logic, version, tests, evidence and
 * operating quality are visible." The lifecycle column is the load-bearing
 * part: a rule reaches `active` only after `shadow` has measured its real
 * false-positive rate on the actual fleet.
 */
@Entity('detection_rule')
@Index(['tenantId', 'ruleKey'], { unique: true })
export class DetectionRule extends TenantEntity {
  @Column({ name: 'rule_key', type: 'text' })
  ruleKey: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text' })
  version: string;

  @Column({ type: 'text', default: 'draft' })
  status: 'draft' | 'simulate' | 'shadow' | 'active' | 'review' | 'deprecated';

  @Column({ type: 'text' })
  domain: string;

  @Column({ name: 'rule_type', type: 'text', default: 'atomic' })
  ruleType: 'atomic' | 'sequence' | 'threshold' | 'rarity' | 'baseline_deviation' | 'policy_violation' | 'contextual';

  @Column({ type: 'text', default: 'medium' })
  severity: string;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  platforms: string[];

  @Column({ type: 'jsonb', default: () => "'{}'" })
  definition: Record<string, unknown>;

  @Column({ type: 'text', nullable: true })
  explanation: string | null;

  @Column({ name: 'linked_policy_key', type: 'text', nullable: true })
  linkedPolicyKey: string | null;

  @Column({ name: 'created_by', type: 'text' })
  createdBy: string;

  @Column({ name: 'approved_by', type: 'text', nullable: true })
  approvedBy: string | null;

  // ── Operating quality (p.32) ──────────────────────────────────────────────
  @Column({ name: 'shadow_fpr', type: 'numeric', precision: 6, scale: 4, nullable: true })
  shadowFpr: number | null;

  @Column({ name: 'tests_passing', type: 'int', default: 0 })
  testsPassing: number;

  @Column({ name: 'tests_total', type: 'int', default: 0 })
  testsTotal: number;

  @Column({ name: 'p95_latency_ms', type: 'int', nullable: true })
  p95LatencyMs: number | null;
}
