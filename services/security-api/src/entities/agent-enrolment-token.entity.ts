import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A single-use enrolment token. Only SHA-256 of the token is stored; the
 * plaintext is returned once, at creation, and never again.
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
}
