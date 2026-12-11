import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * The LATEST self-report of each agent (one row per device): module health,
 * spool depth, resource use, isolation, clock skew, what it said in Hello,
 * and which policy version it has applied.
 *
 * Latest-only on purpose: the history of agent health is telemetry and goes
 * to security_event as `agent_health` events; this row answers "can this
 * device take a response action right now?".
 */
@Entity('agent_heartbeat')
@Index(['tenantId', 'deviceId'], { unique: true })
export class AgentHeartbeat extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ name: 'sent_at', type: 'timestamptz', nullable: true })
  sentAt: Date | null;

  @Column({ name: 'received_at', type: 'timestamptz', nullable: true })
  receivedAt: Date | null;

  /** [{ module, state, detail, since }] as reported. */
  @Column({ name: 'module_health', type: 'jsonb', default: () => "'[]'" })
  moduleHealth: Array<{ module: string; state: string; detail?: string; since?: string }>;

  @Column({ name: 'spool_depth', type: 'int', default: 0 })
  spoolDepth: number;

  @Column({ name: 'events_dropped', type: 'bigint', default: 0 })
  eventsDropped: string;

  @Column({ name: 'cpu_percent', type: 'double precision', default: 0 })
  cpuPercent: number;

  @Column({ name: 'rss_bytes', type: 'bigint', default: 0 })
  rssBytes: string;

  /**
   * Isolated as last reported. With `isolationReported` false the agent
   * sent no isolation report: use wire/isolation.ts, which falls back to
   * the newest isolate / release command.
   */
  @Column({ type: 'boolean', default: false })
  isolated: boolean;

  /** The latest heartbeat carried `isolation` (migration 1736000000000). */
  @Column({ name: 'isolation_reported', type: 'boolean', default: false })
  isolationReported: boolean;

  @Column({ name: 'isolated_since', type: 'timestamptz', nullable: true })
  isolatedSince: Date | null;

  /** wfp, netsh, nft or pf; NULL when not isolated or unknown. */
  @Column({ name: 'isolation_method', type: 'text', nullable: true })
  isolationMethod: string | null;

  @Column({ name: 'clock_skew_ms', type: 'bigint', default: 0 })
  clockSkewMs: string;

  // ── From Hello ──────────────────────────────────────────────────────────
  @Column({ name: 'agent_version', type: 'text', nullable: true })
  agentVersion: string | null;

  @Column({ name: 'event_schema_version', type: 'text', nullable: true })
  eventSchemaVersion: string | null;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  modules: string[];

  /** NULL until a Hello arrives — and NULL means "unknown", never "all". */
  @Column({ name: 'supported_commands', type: 'text', array: true, nullable: true })
  supportedCommands: string[] | null;

  @Column({ name: 'hello_at', type: 'timestamptz', nullable: true })
  helloAt: Date | null;

  // ── Policy ──────────────────────────────────────────────────────────────
  @Column({ name: 'policy_version_applied', type: 'bigint', nullable: true })
  policyVersionApplied: string | null;

  @Column({ name: 'policy_errors', type: 'jsonb', nullable: true })
  policyErrors: Record<string, string> | null;

  @Column({ name: 'policy_acked_at', type: 'timestamptz', nullable: true })
  policyAckedAt: Date | null;

  @Column({ name: 'policy_version_sent', type: 'bigint', nullable: true })
  policyVersionSent: string | null;

  @Column({ name: 'policy_sent_at', type: 'timestamptz', nullable: true })
  policySentAt: Date | null;

  /** Latest UpdateStatus per artefact kind. */
  @Column({ name: 'update_status', type: 'jsonb', default: () => "'{}'" })
  updateStatus: Record<string, unknown>;

  /**
   * Per pushed artefact kind, the release version last announced to the
   * device by an UpdateNotice and when (migration 1735950000000); re-sent
   * after UPDATE_NOTICE_RESEND_MS without a status for it.
   */
  @Column({ name: 'update_notices', type: 'jsonb', nullable: true })
  updateNotices: Record<string, { version: string; at: string }> | null;

  /**
   * Per pushed artefact kind, the version the device holds: last reported
   * `applied` (or `downloaded` for a staged agent binary), never lowered by
   * a failure (migration 1735970000000). Re-signed after a command-key
   * switch (SR-22, wire/key-resign.ts).
   */
  @Column({ name: 'artifacts_held', type: 'jsonb', nullable: true })
  artifactsHeld: Record<string, { version: string; at: string }> | null;
}
