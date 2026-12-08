import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Append-only version lineage (p.31: "immutable history stored WORM").
 *
 * There is deliberately no update path in the service layer — a superseded
 * version is a new row, never an edit. The whole value of a policy history is
 * that it cannot be quietly revised after an incident.
 */
@Entity('policy_version')
@Index(['tenantId', 'policyKey', 'version'], { unique: true })
export class PolicyVersion extends TenantEntity {
  @Column({ name: 'policy_key', type: 'text' })
  policyKey: string;

  @Column({ type: 'text' })
  version: string;

  @Column({ name: 'parent_version', type: 'text', nullable: true })
  parentVersion: string | null;

  @Column({ name: 'change_summary', type: 'text' })
  changeSummary: string;

  @Column({ type: 'jsonb' })
  snapshot: Record<string, unknown>;

  @Column({ name: 'published_at', type: 'timestamptz', default: () => 'now()' })
  publishedAt: Date;

  @Column({ name: 'published_by', type: 'text' })
  publishedBy: string;

  @Column({ name: 'content_hash', type: 'text' })
  contentHash: string;
}
