import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** D4 · one attributed communication (p.21-p.25). */
@Entity('connection_event')
@Index(['tenantId', 'occurredAt'])
@Index(['tenantId', 'deviceId'])
export class ConnectionEvent extends TenantEntity {
  @Column({ name: 'connection_key', type: 'text' })
  connectionKey: string;

  @Column({ name: 'occurred_at', type: 'timestamptz' })
  occurredAt: Date;

  @Column({ name: 'device_id', type: 'text', nullable: true })
  deviceId: string | null;

  @Column({ name: 'process_name', type: 'text', nullable: true })
  processName: string | null;

  @Column({ name: 'agent_key', type: 'text', nullable: true })
  agentKey: string | null;

  @Column({ name: 'user_principal', type: 'text', nullable: true })
  userPrincipal: string | null;

  @Column({ type: 'text' })
  direction: 'inbound' | 'outbound';

  @Column({ name: 'destination', type: 'text' })
  destination: string;

  @Column({ name: 'destination_ip', type: 'text', nullable: true })
  destinationIp: string | null;

  @Column({ type: 'int', nullable: true })
  port: number | null;

  @Column({ type: 'text', nullable: true })
  protocol: string | null;

  @Column({ name: 'bytes_sent', type: 'bigint', default: 0 })
  bytesSent: string;

  @Column({ name: 'bytes_received', type: 'bigint', default: 0 })
  bytesReceived: string;

  /** APPROVED | KNOWN | CONDITIONAL | UNVERIFIED | DENIED | EXPIRED (p.24).
   *  Trust is contextual permission, not a permanent label on a destination. */
  @Column({ name: 'trust_state', type: 'text', default: 'UNVERIFIED' })
  trustState: string;

  @Column({ name: 'first_seen', type: 'boolean', default: false })
  firstSeen: boolean;

  @Column({ type: 'text', default: 'allow' })
  outcome: 'allow' | 'allow_monitor' | 'block' | 'isolate' | 'rate_limit';

  @Column({ name: 'relationship_risk', type: 'numeric', precision: 5, scale: 2, nullable: true })
  relationshipRisk: number | null;

  @Column({ name: 'risk_breakdown', type: 'jsonb', nullable: true })
  riskBreakdown: Record<string, unknown> | null;
}
