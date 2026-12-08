import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';
import { EventSource } from './security-event.entity';

/** Internet, SaaS, network and private applications share one shape (§10). */
export type ApplicationType = 'internet' | 'saas' | 'network' | 'private';

/**
 * An application (Zscaler Part 1 §10).
 *
 * One table rather than four. A private application and a SaaS application
 * differ in `appType` and which optional columns they fill, not in structure —
 * and "which applications did this user reach" is a question that should not
 * require a four-way union to answer.
 */
@Entity('application')
@Index(['tenantId', 'appType'])
@Index(['tenantId', 'source', 'sourceId'])
export class Application extends TenantEntity {
  @Column({ name: 'application_key', type: 'text' })
  applicationKey: string;

  @Column({ type: 'text' })
  source: EventSource;

  @Column({ name: 'source_product', type: 'text', nullable: true })
  sourceProduct: string | null;

  @Column({ name: 'source_id', type: 'text', nullable: true })
  sourceId: string | null;

  @Column({ type: 'text' })
  name: string;

  @Column({ name: 'app_type', type: 'text', default: 'internet' })
  appType: ApplicationType;

  @Column({ type: 'text', nullable: true })
  category: string | null;

  @Column({ type: 'text', nullable: true })
  vendor: string | null;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  domains: string[];

  /** The source's own rating. Null when the source did not supply one — never
   *  defaulted, because a guessed risk rating is worse than none. */
  @Column({ name: 'risk_rating', type: 'text', nullable: true })
  riskRating: 'critical' | 'high' | 'medium' | 'low' | 'unknown' | null;

  /** Null means "not known", distinct from false meaning "explicitly not sanctioned". */
  @Column({ type: 'boolean', nullable: true })
  sanctioned: boolean | null;

  @Column({ name: 'segment_group', type: 'text', nullable: true })
  segmentGroup: string | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;

  @Column({ name: 'first_seen_at', type: 'timestamptz', default: () => 'now()' })
  firstSeenAt: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz', default: () => 'now()' })
  lastSeenAt: Date;
}
