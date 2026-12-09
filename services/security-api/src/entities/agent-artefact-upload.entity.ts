import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

export type AgentArtefactUploadState = 'receiving' | 'complete' | 'rejected' | 'abandoned' | 'expired';

/** Postgres bigint arrives as a string; sizes stay far below 2^53. */
const bigintNumber = { to: (v: number) => v, from: (v: string | number | null) => (v === null ? null : Number(v)) };

/**
 * One COLLECT_ARTEFACT bundle uploaded by an agent (docs/agent/WIRE.md
 * "Artefact upload"; migration 1735910000000). One per command. The bytes
 * live in the artefact upload store under `storage_key`; this row is the
 * record of what arrived, from which device, for which command, and until
 * when it is kept.
 */
@Entity('agent_artefact_upload')
@Index(['commandId'], { unique: true })
export class AgentArtefactUpload extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'command_id', type: 'uuid' })
  commandId: string;

  /** The `artefact_ref` the agent receives; set when complete. */
  @Column({ name: 'artefact_id', type: 'uuid', nullable: true, unique: true })
  artefactId: string | null;

  /** Lower-case hex SHA-256 of the whole bundle. */
  @Column({ type: 'text' })
  sha256: string;

  @Column({ type: 'bigint', transformer: bigintNumber })
  size: number;

  @Column({ type: 'int' })
  chunks: number;

  @Column({ type: 'text', nullable: true })
  format: string | null;

  @Column({ type: 'text', default: 'receiving' })
  state: AgentArtefactUploadState;

  @Column({ name: 'storage_key', type: 'text', nullable: true })
  storageKey: string | null;

  @Column({ type: 'text', nullable: true })
  detail: string | null;

  @Column({ name: 'stored_at', type: 'timestamptz', nullable: true })
  storedAt: Date | null;

  @Column({ name: 'expires_at', type: 'timestamptz', nullable: true })
  expiresAt: Date | null;

  @Column({ name: 'deleted_at', type: 'timestamptz', nullable: true })
  deletedAt: Date | null;
}
