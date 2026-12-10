import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * An enrolled endpoint agent installation.
 *
 * A heartbeat GAP is the most valuable tamper signal available without
 * OS-enforced anti-tamper: assume a local admin can stop the agent, and make
 * the silence loud rather than pretending it cannot happen.
 */
@Entity('device_agent')
@Index(['tenantId', 'deviceId'], { unique: true })
export class DeviceAgent extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'public_key', type: 'text' })
  publicKey: string;

  @Column({ type: 'text' })
  hostname: string;

  @Column({ type: 'text' })
  platform: string;

  @Column({ name: 'agent_version', type: 'text' })
  agentVersion: string;

  /** software | tpm2 | secure_enclave - feeds verification_strength in D1. */
  @Column({ name: 'key_backend', type: 'text', default: 'software' })
  keyBackend: string;

  @Column({ name: 'enrolled_at', type: 'timestamptz' })
  enrolledAt: Date;

  @Column({ name: 'last_heartbeat_at', type: 'timestamptz', nullable: true })
  lastHeartbeatAt: Date | null;

  @Column({ name: 'rule_bundle_version', type: 'text', nullable: true })
  ruleBundleVersion: string | null;

  @Column({ type: 'text', default: 'active' })
  status: 'active' | 'silent' | 'revoked';

  /**
   * Device group of the enrolment token the device last enrolled with
   * (migration 1735980000000). Selects the group's policy, if it has one.
   */
  @Column({ name: 'device_group', type: 'text', nullable: true })
  deviceGroup?: string | null;
}
