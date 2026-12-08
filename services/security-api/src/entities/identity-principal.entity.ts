import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';
import { EventSource } from './security-event.entity';

export type PrincipalType = 'user' | 'group' | 'department' | 'service';

/**
 * A principal from an external directory (Zscaler Part 1 §7).
 *
 * Deliberately NOT called `user`, and deliberately not folded into `app_user`.
 * `app_user` is someone who signs in to SecurityIQ — a handful of operators.
 * This is the population an external platform enforces policy on, which may be
 * every employee. Conflating the two would put thousands of non-operators into
 * the table that RBAC reads from.
 */
@Entity('identity_principal')
@Index(['tenantId', 'email'])
@Index(['tenantId', 'principalType'])
export class IdentityPrincipal extends TenantEntity {
  @Column({ name: 'principal_key', type: 'text' })
  principalKey: string;

  @Column({ type: 'text' })
  source: EventSource;

  @Column({ name: 'source_product', type: 'text', nullable: true })
  sourceProduct: string | null;

  @Column({ name: 'source_id', type: 'text', nullable: true })
  sourceId: string | null;

  @Column({ name: 'principal_type', type: 'text', default: 'user' })
  principalType: PrincipalType;

  @Column({ name: 'display_name', type: 'text' })
  displayName: string;

  @Column({ type: 'text', nullable: true })
  email: string | null;

  @Column({ type: 'text', nullable: true })
  department: string | null;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  groups: string[];

  @Column({ type: 'text', default: 'unknown' })
  status: 'active' | 'disabled' | 'deleted' | 'unknown';

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;

  @Column({ name: 'first_seen_at', type: 'timestamptz', default: () => 'now()' })
  firstSeenAt: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz', default: () => 'now()' })
  lastSeenAt: Date;
}
