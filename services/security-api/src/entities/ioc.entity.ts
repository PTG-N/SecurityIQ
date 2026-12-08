import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';
import { EventSource, Severity } from './security-event.entity';

export type IocType = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cve';

/**
 * A provider-neutral threat indicator (§36).
 *
 * `valueHash` exists because a URL or a long hash makes a poor index key and an
 * even worse unique constraint. Lookups match on the hash; `value` stays for
 * display and export.
 */
@Entity('ioc')
@Index(['tenantId', 'iocType', 'valueHash'])
export class Ioc extends TenantEntity {
  @Column({ name: 'ioc_type', type: 'text' })
  iocType: IocType;

  @Column({ type: 'text' })
  value: string;

  @Column({ name: 'value_hash', type: 'text' })
  valueHash: string;

  @Column({ type: 'text' })
  source: EventSource;

  @Column({ name: 'source_ref', type: 'text', nullable: true })
  sourceRef: string | null;

  @Column({ type: 'numeric', precision: 4, scale: 3, default: 0.5 })
  confidence: number;

  @Column({ type: 'text', default: 'medium' })
  severity: Severity;

  @Column({ name: 'threat_actor', type: 'text', nullable: true })
  threatActor: string | null;

  @Column({ type: 'text', nullable: true })
  malware: string | null;

  @Column({ type: 'text', nullable: true })
  campaign: string | null;

  @Column({ type: 'text', nullable: true })
  description: string | null;

  @Column({ name: 'first_seen', type: 'timestamptz' })
  firstSeen: Date;

  @Column({ name: 'last_seen', type: 'timestamptz' })
  lastSeen: Date;

  @Column({ name: 'expires_at', type: 'timestamptz', nullable: true })
  expiresAt: Date | null;

  @Column({ type: 'boolean', default: true })
  active: boolean;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;
}
