import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** Which backend answered. These are not interchangeable — see the column comment. */
export type LiveQueryBackend = 'osquery' | 'velociraptor' | 'wazuh';

export type LiveQueryStatus =
  | 'pending' | 'running' | 'completed' | 'partial' | 'failed'
  /** The backend this query needs is not configured in this deployment. */
  | 'unavailable';

/**
 * One question asked of one endpoint.
 *
 * ── WHY THIS IS NOT AN `evidence` ROW ────────────────────────────────────────
 * `Evidence` asserts a fact that was observed. A live query has a lifecycle in
 * which no fact exists yet: it is requested, it may be running, it may fail,
 * and it may come back partial because the machine was asleep. Writing a
 * pending collection into `evidence` would assert something that has not been
 * established. Once a run completes, its findings can be promoted to evidence.
 *
 * ── WHY `requestedBy` AND `reason` ARE NOT NULLABLE / ARE RETAINED ───────────
 * Asking an endpoint what processes it is running is an investigative act
 * against a real person's machine. §19 requires every security action to name
 * WHO and WHY, and a query surface where those are optional is one where they
 * will be absent exactly when they matter.
 */
@Entity('live_query_run')
@Index(['tenantId', 'deviceId', 'requestedAt'])
export class LiveQueryRun extends TenantEntity {
  @Column({ name: 'run_key', type: 'text' })
  runKey: string;

  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text', nullable: true })
  hostname: string | null;

  @Column({ type: 'text' })
  backend: LiveQueryBackend;

  /** Key into the approved-query catalogue. Never raw SQL or VQL from a caller. */
  @Column({ name: 'query_key', type: 'text' })
  queryKey: string;

  @Column({ name: 'query_title', type: 'text' })
  queryTitle: string;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  parameters: Record<string, unknown>;

  @Column({ type: 'text', default: 'pending' })
  status: LiveQueryStatus;

  /** NULL means "not known yet" — never conflated with zero rows. */
  @Column({ name: 'row_count', type: 'int', nullable: true })
  rowCount: number | null;

  @Column({ type: 'jsonb', nullable: true })
  rows: unknown[] | null;

  @Column({ type: 'text', nullable: true })
  error: string | null;

  /** Velociraptor flow id, or a Fleet campaign id. */
  @Column({ name: 'external_ref', type: 'text', nullable: true })
  externalRef: string | null;

  @Column({ name: 'requested_by', type: 'text' })
  requestedBy: string;

  @Column({ type: 'text', nullable: true })
  reason: string | null;

  @Column({ name: 'correlation_id', type: 'text', nullable: true })
  correlationId: string | null;

  @Column({ name: 'requested_at', type: 'timestamptz', default: () => 'now()' })
  requestedAt: Date;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt: Date | null;
}
