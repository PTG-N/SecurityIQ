import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** How much of an integration is actually working, per §37. */
export type IntegrationStatus = 'not_configured' | 'configured' | 'partial' | 'functional';
export type IntegrationHealth =
  | 'healthy' | 'degraded' | 'unreachable' | 'not_configured'
  /** Reachable but rejected our credentials — a different fix from 'unreachable'. */
  | 'auth_failed';
export type SyncStatus = 'success' | 'partial' | 'failed';

/**
 * A configured external system.
 *
 * Replaces the hardcoded connector Map that was built from process.env at
 * construction time. Persisting this is what allows health, sync state and
 * honest status reporting to survive a restart.
 *
 * `credentialRef` is a POINTER to a secret — an env var name or vault path —
 * never the secret itself. Nothing in this table is safe to expose to the
 * frontend except via the redacted projection in IntegrationsService.
 */
@Entity('integration')
@Index(['tenantId', 'provider'])
export class Integration extends TenantEntity {
  @Column({ name: 'integration_key', type: 'text' })
  integrationKey: string;

  /** wazuh | gvm | awx | nvd | cisa_kev | epss | mitre */
  @Column({ type: 'text' })
  provider: string;

  @Column({ type: 'text' })
  name: string;

  /** detection | vulnerability | automation | threat_intel */
  @Column({ type: 'text' })
  category: string;

  @Column({ type: 'boolean', default: true })
  enabled: boolean;

  @Column({ type: 'text', nullable: true })
  endpoint: string | null;

  @Column({ name: 'auth_type', type: 'text', default: 'none' })
  authType: string;

  @Column({ name: 'credential_ref', type: 'text', nullable: true })
  credentialRef: string | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  configuration: Record<string, unknown>;

  @Column({ type: 'text', default: 'not_configured' })
  status: IntegrationStatus;

  @Column({ type: 'text', default: 'not_configured' })
  health: IntegrationHealth;

  @Column({ name: 'health_detail', type: 'text', nullable: true })
  healthDetail: string | null;

  @Column({ name: 'health_checked_at', type: 'timestamptz', nullable: true })
  healthCheckedAt: Date | null;

  @Column({ name: 'last_sync_at', type: 'timestamptz', nullable: true })
  lastSyncAt: Date | null;

  @Column({ name: 'last_sync_status', type: 'text', nullable: true })
  lastSyncStatus: SyncStatus | null;

  @Column({ name: 'last_sync_error', type: 'text', nullable: true })
  lastSyncError: string | null;

  @Column({ name: 'last_sync_records', type: 'int', default: 0 })
  lastSyncRecords: number;

  // ── Zscaler Part 1 §3 ────────────────────────────────────────────────────
  /** ZIA | ZPA | ZDX. Null for single-product providers such as Wazuh. */
  @Column({ type: 'text', nullable: true })
  product: string | null;

  /** The vendor cloud an org is homed on, e.g. zscalertwo. */
  @Column({ type: 'text', nullable: true })
  cloud: string | null;

  /**
   * The customer org in the EXTERNAL platform.
   *
   * Not called `tenant`: `tenantId` on this same row already means the
   * SecurityIQ customer, and two adjacent columns called tenant-something
   * meaning different customers is a defect waiting to happen.
   */
  @Column({ name: 'external_org', type: 'text', nullable: true })
  externalOrg: string | null;

  @Column({ name: 'api_version', type: 'text', nullable: true })
  apiVersion: string | null;

  @Column({ name: 'last_latency_ms', type: 'int', nullable: true })
  lastLatencyMs: number | null;

  @Column({ name: 'last_success_at', type: 'timestamptz', nullable: true })
  lastSuccessAt: Date | null;
}
