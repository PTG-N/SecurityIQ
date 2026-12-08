import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** One agent sweep. The raw fact tables are kept verbatim so a later rule
 *  change can be replayed against historical evidence without re-collection. */
@Entity('posture_snapshot')
@Index(['tenantId', 'deviceId', 'collectedAt'])
export class PostureSnapshot extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'collected_at', type: 'timestamptz' })
  collectedAt: Date;

  @Column({ name: 'ingested_at', type: 'timestamptz', default: () => 'now()' })
  ingestedAt: Date;

  @Column({ name: 'agent_version', type: 'text' })
  agentVersion: string;

  @Column({ name: 'schema_version', type: 'text' })
  schemaVersion: string;

  /** Reported, not corrected (p.13). A device whose clock cannot be trusted
   *  produces telemetry whose ordering cannot be trusted, and the score must
   *  know that. */
  @Column({ name: 'clock_skew_ms', type: 'int', default: 0 })
  clockSkewMs: number;

  @Column({ type: 'jsonb' })
  tables: Record<string, unknown>;

  /** Telemetry quality (p.13): completeness, tables errored, tables unsupported. */
  @Column({ type: 'jsonb', nullable: true })
  quality: Record<string, unknown> | null;

  /**
   * Whether this snapshot arrived with a valid agent signature.
   *
   * Signature enforcement on /agent/report is deliberately off for the demo.
   * Recording the state anyway is what makes the later cleanup of
   * unauthenticated rows a WHERE clause instead of a guess.
   */
  @Column({ name: 'ingest_verified', type: 'boolean', default: false })
  ingestVerified: boolean;

  @Column({ name: 'ingest_signature_state', type: 'text', default: 'unverified' })
  ingestSignatureState: 'verified' | 'unverified' | 'absent' | 'invalid';
}
