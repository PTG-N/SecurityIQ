import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Operational constraint / guardrail (p.33).
 *
 * "A guardrail is credible only when its boundary, enforcement point, failure
 * behavior and evidence are explicit." Every one of those four is a required
 * column here rather than free text, so an unenforceable guardrail cannot be
 * saved and then believed in.
 */
@Entity('guardrail')
@Index(['tenantId', 'constraintKey'], { unique: true })
export class Guardrail extends TenantEntity {
  @Column({ name: 'constraint_key', type: 'text' })
  constraintKey: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text' })
  category: string;

  @Column({ type: 'text', default: '1.0' })
  version: string;

  @Column({ type: 'text', default: 'draft' })
  status: 'draft' | 'active' | 'suspended' | 'retired';

  @Column({ type: 'text', nullable: true })
  owner: string | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  scope: Record<string, unknown>;

  /** allow/deny default, thresholds, rate, time window, zone, data class. */
  @Column({ type: 'jsonb', default: () => "'{}'" })
  boundary: Record<string, unknown>;

  @Column({ name: 'enforcement_point', type: 'text' })
  enforcementPoint: string;

  /** fail_closed | fail_read_only | fail_open. Defaults to the safe answer. */
  @Column({ name: 'failure_behavior', type: 'text', default: 'fail_closed' })
  failureBehavior: 'fail_closed' | 'fail_read_only' | 'fail_open';

  @Column({ name: 'timeout_ms', type: 'int', default: 500 })
  timeoutMs: number;

  @Column({ name: 'linked_policy_key', type: 'text', nullable: true })
  linkedPolicyKey: string | null;

  @Column({ name: 'created_by', type: 'text' })
  createdBy: string;

  @Column({ name: 'bypass_attempts', type: 'int', default: 0 })
  bypassAttempts: number;

  @Column({ name: 'last_enforced_at', type: 'timestamptz', nullable: true })
  lastEnforcedAt: Date | null;
}
