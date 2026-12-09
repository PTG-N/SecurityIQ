import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * One use of an enrolment token (decision 9): which device enrolled with
 * which token, into which device group, and which command key it was given.
 * Append-only (the application may not UPDATE or DELETE rows), so revoking a
 * leaked fleet token can list exactly the devices to review.
 */
@Entity('agent_enrolment_token_use')
@Index(['tenantId', 'tokenId', 'deviceId'])
export class AgentEnrolmentTokenUse extends TenantEntity {
  @Column({ name: 'token_id', type: 'uuid' })
  tokenId: string;

  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'device_group', type: 'text', nullable: true })
  deviceGroup: string | null;

  @Column({ type: 'text', nullable: true })
  hostname: string | null;

  @Column({ type: 'text', nullable: true })
  platform: string | null;

  /** The device had already used this token: no new device slot was taken. */
  @Column({ type: 'boolean', default: false })
  reenrolment: boolean;

  /** SHA-256 (hex) of the command_public_key returned to the device. */
  @Column({ name: 'command_key_sha256', type: 'text', nullable: true })
  commandKeySha256: string | null;

  @Column({ name: 'used_at', type: 'timestamptz' })
  usedAt: Date;
}
