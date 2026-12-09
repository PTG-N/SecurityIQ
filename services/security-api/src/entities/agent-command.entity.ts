import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

export type AgentCommandStatus =
  | 'queued' | 'delivered' | 'accepted' | 'succeeded' | 'failed' | 'rejected' | 'unsupported' | 'expired';

/**
 * One signed instruction for one device, from the closed agent catalogue.
 *
 * `id` IS the command id the agent sees and signs over, so the row and the
 * signature cannot disagree about which command they describe. `signature`
 * is stored so a delivered command can be shown, byte for byte, as it was
 * sent — and re-sent unchanged under at-least-once delivery.
 */
@Entity('agent_command')
@Index(['tenantId', 'deviceId', 'status'])
export class AgentCommand extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text' })
  type: string;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  params: Record<string, string>;

  /** decision_gate_evaluation id for response actions; '' when not required. */
  @Column({ name: 'approval_ref', type: 'text', default: '' })
  approvalRef: string;

  @Column({ name: 'response_action_id', type: 'uuid', nullable: true })
  responseActionId: string | null;

  @Column({ name: 'issued_by', type: 'text' })
  issuedBy: string;

  @Column({ name: 'issued_at', type: 'timestamptz' })
  issuedAt: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt: Date;

  /** Base64 signature over the canonical signing bytes: Ed25519, or ES256 r||s (decision 8). */
  @Column({ type: 'text' })
  signature: string;

  @Column({ type: 'text', default: 'queued' })
  status: AgentCommandStatus;

  @Column({ type: 'jsonb', nullable: true })
  result: Record<string, unknown> | null;

  @Column({ name: 'delivered_at', type: 'timestamptz', nullable: true })
  deliveredAt: Date | null;

  @Column({ name: 'delivery_count', type: 'int', default: 0 })
  deliveryCount: number;

  @Column({ name: 'finished_at', type: 'timestamptz', nullable: true })
  finishedAt: Date | null;

  /** Decision 3: when the agent answered `accepted` (work started, outcome later). */
  @Column({ name: 'accepted_at', type: 'timestamptz', nullable: true })
  acceptedAt: Date | null;

  /** Decision 3: an accepted command with no final result by then is failed. */
  @Column({ name: 'final_deadline_at', type: 'timestamptz', nullable: true })
  finalDeadlineAt: Date | null;
}
