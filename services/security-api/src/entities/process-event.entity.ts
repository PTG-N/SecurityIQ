import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * D2 · An observed process, with its parent link.
 *
 * Sampled, not streamed: a userspace agent cannot see a process that started
 * and exited between sweeps. `firstObservedAt`/`lastObservedAt` bound what we
 * can honestly claim, and detections that depend on catching short-lived
 * processes must come from Wazuh rather than from this table.
 */
@Entity('process_event')
@Index(['tenantId', 'deviceId', 'observedAt'])
@Index(['tenantId', 'deviceId', 'pid'])
export class ProcessEvent extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'int' })
  pid: number;

  @Column({ type: 'int', nullable: true })
  ppid: number | null;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text', nullable: true })
  path: string | null;

  /** Retained for detection; classified and hashed, never surfaced raw to
   *  users without the capability to see it. */
  @Column({ type: 'text', nullable: true })
  cmdline: string | null;

  @Column({ name: 'cmdline_hash', type: 'text', nullable: true })
  cmdlineHash: string | null;

  @Column({ name: 'parent_name', type: 'text', nullable: true })
  parentName: string | null;

  @Column({ name: 'parent_path', type: 'text', nullable: true })
  parentPath: string | null;

  @Column({ name: 'parent_known', type: 'boolean', default: true })
  parentKnown: boolean;

  @Column({ name: 'user_name', type: 'text', nullable: true })
  userName: string | null;

  @Column({ type: 'int', nullable: true })
  uid: number | null;

  @Column({ name: 'observed_at', type: 'timestamptz' })
  observedAt: Date;

  @Column({ name: 'first_observed_at', type: 'timestamptz' })
  firstObservedAt: Date;

  @Column({ name: 'last_observed_at', type: 'timestamptz' })
  lastObservedAt: Date;
}
