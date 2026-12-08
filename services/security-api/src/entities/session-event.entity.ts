import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** D2 · An observed logon session. */
@Entity('session_event')
@Index(['tenantId', 'deviceId', 'observedAt'])
export class SessionEvent extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'user_name', type: 'text' })
  userName: string;

  @Column({ type: 'text', nullable: true })
  tty: string | null;

  /** interactive | local | remote — remote sessions carry different risk. */
  @Column({ name: 'session_type', type: 'text', default: 'local' })
  sessionType: string;

  @Column({ name: 'remote_host', type: 'text', nullable: true })
  remoteHost: string | null;

  @Column({ name: 'observed_at', type: 'timestamptz' })
  observedAt: Date;

  @Column({ name: 'first_observed_at', type: 'timestamptz' })
  firstObservedAt: Date;

  @Column({ name: 'last_observed_at', type: 'timestamptz' })
  lastObservedAt: Date;
}
