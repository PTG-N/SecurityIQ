import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * An enrolment token: single-use, or reusable for a fleet roll-out
 * (decision 9). Only SHA-256 of the token is stored; the plaintext is
 * returned once, at creation, and never again. Every use is recorded in
 * agent_enrolment_token_use.
 */
@Entity('agent_enrolment_token')
@Index(['tenantId', 'tokenHash'], { unique: true })
export class AgentEnrolmentToken extends TenantEntity {
  @Column({ name: 'token_hash', type: 'text' })
  tokenHash: string;

  @Column({ type: 'text', nullable: true })
  label: string | null;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt: Date;

  @Column({ name: 'used_at', type: 'timestamptz', nullable: true })
  usedAt: Date | null;

  @Column({ name: 'used_by_device_id', type: 'text', nullable: true })
  usedByDeviceId: string | null;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt: Date | null;

  @Column({ name: 'created_by', type: 'text' })
  createdBy: string;

  /** 'single_use' (burned by its one enrolment) or 'reusable' (fleet token). */
  @Column({ type: 'text', default: 'single_use' })
  kind: 'single_use' | 'reusable';

  /** Device group the enrolled devices join; NULL = none. */
  @Column({ name: 'device_group', type: 'text', nullable: true })
  deviceGroup: string | null;

  /** Reusable tokens only: most devices it may enrol; NULL = no limit. */
  @Column({ name: 'max_devices', type: 'int', nullable: true })
  maxDevices: number | null;

  /** Distinct devices enrolled with the token. */
  @Column({ name: 'use_count', type: 'int', default: 0 })
  useCount: number;

  @Column({ name: 'last_used_at', type: 'timestamptz', nullable: true })
  lastUsedAt: Date | null;

  @Column({ name: 'revoked_by', type: 'text', nullable: true })
  revokedBy: string | null;
}
