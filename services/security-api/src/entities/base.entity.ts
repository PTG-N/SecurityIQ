import { CreateDateColumn, PrimaryGeneratedColumn, UpdateDateColumn, Column, Index } from 'typeorm';

/** Base for every tenant-scoped table. tenantId is indexed because every RLS
 *  policy and every query filters on it. */
export abstract class TenantEntity {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Index()
  @Column({ name: 'tenant_id', type: 'uuid' })
  tenantId: string;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}

/**
 * Bitemporal columns, required by the graph metadata model (p.34).
 *
 * VALID time  — when the fact was true in the real world.
 * KNOWLEDGE time — when SecurityIQ learned it.
 *
 * Keeping both is what lets an investigation answer "what did we know, and
 * when did we know it" — which is the question every post-incident review and
 * every regulator actually asks.
 */
export abstract class BitemporalTenantEntity extends TenantEntity {
  @Column({ name: 'valid_from', type: 'timestamptz' })
  validFrom: Date;

  @Column({ name: 'valid_to', type: 'timestamptz', nullable: true })
  validTo: Date | null;

  @Column({ name: 'observed_at', type: 'timestamptz' })
  observedAt: Date;

  @Column({ name: 'asserted_at', type: 'timestamptz', default: () => 'now()' })
  assertedAt: Date;

  @Column({ name: 'source', type: 'text' })
  source: string;

  @Column({ name: 'confidence', type: 'numeric', precision: 4, scale: 3, default: 1.0 })
  confidence: number;
}
