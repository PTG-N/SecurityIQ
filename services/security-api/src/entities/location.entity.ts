import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';
import { EventSource } from './security-event.entity';

/**
 * A network location (Zscaler Part 1 §9).
 *
 * Vendor-neutral: Zscaler locations and sublocations land here, but so would a
 * site from any other source. `parentLocationId` models the sublocation
 * relationship without needing a second table.
 */
@Entity('location')
@Index(['tenantId', 'source', 'sourceId'])
export class Location extends TenantEntity {
  @Column({ name: 'location_key', type: 'text' })
  locationKey: string;

  @Column({ type: 'text' })
  source: EventSource;

  /** Which product within the source — ZIA, ZPA, ZDX. */
  @Column({ name: 'source_product', type: 'text', nullable: true })
  sourceProduct: string | null;

  @Column({ name: 'source_id', type: 'text', nullable: true })
  sourceId: string | null;

  @Column({ type: 'text' })
  name: string;

  @Column({ name: 'location_type', type: 'text', nullable: true })
  locationType: string | null;

  @Column({ name: 'parent_location_id', type: 'uuid', nullable: true })
  parentLocationId: string | null;

  @Column({ name: 'ip_ranges', type: 'text', array: true, default: () => "'{}'" })
  ipRanges: string[];

  @Column({ type: 'text', nullable: true })
  country: string | null;

  @Column({ type: 'text', nullable: true })
  region: string | null;

  @Column({ type: 'text', nullable: true })
  timezone: string | null;

  @Column({ type: 'text', default: 'unknown' })
  status: 'active' | 'inactive' | 'unknown';

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;

  @Column({ name: 'first_seen_at', type: 'timestamptz', default: () => 'now()' })
  firstSeenAt: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz', default: () => 'now()' })
  lastSeenAt: Date;
}
