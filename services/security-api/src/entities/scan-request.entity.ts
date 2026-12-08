import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A vulnerability scan SecurityIQ asked GVM to run.
 *
 * SecurityIQ decides WHAT to scan and WHEN; GVM does the scanning. Credentials
 * are never stored here — only a reference to the credential GVM already holds
 * in its own encrypted store.
 */
@Entity('scan_request')
@Index(['tenantId', 'status'])
export class ScanRequest extends TenantEntity {
  @Column({ name: 'request_key', type: 'text' })
  requestKey: string;

  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text', nullable: true })
  target: string | null;

  /** discovery | full_and_fast | full_and_deep */
  @Column({ name: 'scan_profile', type: 'text', default: 'full_and_fast' })
  scanProfile: string;

  /**
   * Reference to a credential held in GVM's encrypted store — NEVER the
   * credential itself. SecurityIQ has no business holding scan credentials.
   */
  @Column({ name: 'credential_ref', type: 'text', nullable: true })
  credentialRef: string | null;

  /** validation | scheduled | ad_hoc */
  @Column({ type: 'text', default: 'ad_hoc' })
  purpose: string;

  /** Set when this scan exists to validate a specific remediation. */
  @Column({ name: 'validates_finding_key', type: 'text', nullable: true })
  validatesFindingKey: string | null;

  @Column({ name: 'external_task_id', type: 'text', nullable: true })
  externalTaskId: string | null;

  @Column({ name: 'external_report_id', type: 'text', nullable: true })
  externalReportId: string | null;

  @Column({ type: 'text', default: 'requested' })
  status: 'requested' | 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

  @Column({ name: 'requested_by', type: 'text' })
  requestedBy: string;

  @Column({ name: 'started_at', type: 'timestamptz', nullable: true })
  startedAt: Date | null;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt: Date | null;

  @Column({ name: 'findings_count', type: 'int', default: 0 })
  findingsCount: number;

  @Column({ name: 'last_error', type: 'text', nullable: true })
  lastError: string | null;

  @Column({ name: 'scanner', type: 'text', default: 'gvm' })
  scanner: string;
}
