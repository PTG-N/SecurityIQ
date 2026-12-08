import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * One rule evaluated against one device at one time.
 *
 * `state` has four values, not two. An agent that could not READ the control
 * has not proven non-compliance - collapsing error into fail is the fastest
 * way for a compliance product to lose its credibility with an auditor.
 */
@Entity('rule_result')
@Index(['tenantId', 'deviceId', 'evaluatedAt'])
@Index(['tenantId', 'ruleId', 'state'])
export class RuleResult extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'rule_id', type: 'text' })
  ruleId: string;

  @Column({ name: 'rule_version', type: 'text' })
  ruleVersion: string;

  @Column({ name: 'rule_status', type: 'text' })
  ruleStatus: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text' })
  severity: string;

  @Column({ type: 'text' })
  domain: string;

  @Column({ type: 'text' })
  state: 'pass' | 'fail' | 'error' | 'not_applicable';

  @Column({ type: 'text', nullable: true })
  reason: string | null;

  @Column({ type: 'jsonb', default: () => "'[]'" })
  evidence: unknown[];

  /** False for shadow rules: evaluated and measured, never actioned. */
  @Column({ type: 'boolean', default: false })
  actionable: boolean;

  @Column({ name: 'evaluated_at', type: 'timestamptz' })
  evaluatedAt: Date;

  @Column({ name: 'duration_ms', type: 'int', default: 0 })
  durationMs: number;
}
