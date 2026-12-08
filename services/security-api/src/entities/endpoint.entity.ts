import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

export type IdentityState =
  | 'discovered' | 'provisional' | 'attributed' | 'managed' | 'trusted' | 'stale' | 'retired';

/** Is this device under security management, and to what degree? */
export type ManagementState =
  | 'managed' | 'unmanaged' | 'unsupported' | 'decommissioned'
  /** Not yet assessed. Distinct from `unmanaged`, which is a measured finding. */
  | 'unknown';

export type EnrollmentStatus =
  | 'not_enrolled' | 'pending' | 'enrolled' | 'failed' | 'revoked';

/**
 * Agent lifecycle (§6).
 *
 * DERIVED from observed agent state on every sync, never hand-set — a state
 * an operator can type is a state that drifts from the fleet it describes.
 */
export type AgentLifecycleState =
  | 'ENROLL' | 'ACTIVE' | 'OFFLINE' | 'UPGRADE_REQUIRED' | 'DISABLED' | 'DECOMMISSIONED';

/**
 * D1 · Endpoint Identity (p.6-p.10).
 *
 * "A usable endpoint identity is a time-stamped, evidence-backed profile - not
 * a hostname." The confidence score and its component breakdown are stored on
 * the record because an unexplainable score is not actionable.
 */
@Entity('endpoint')
@Index(['tenantId', 'deviceId'], { unique: true })
export class Endpoint extends TenantEntity {
  /** Stable, key-derived identifier from the agent. Survives a rename. */
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text' })
  hostname: string;

  @Column({ type: 'text' })
  platform: string;

  @Column({ name: 'os_version', type: 'text', nullable: true })
  osVersion: string | null;

  @Column({ type: 'text', nullable: true })
  serial: string | null;

  @Column({ name: 'primary_owner', type: 'text', nullable: true })
  primaryOwner: string | null;

  @Column({ name: 'business_unit', type: 'text', nullable: true })
  businessUnit: string | null;

  @Column({ name: 'business_criticality', type: 'text', default: 'medium' })
  businessCriticality: 'high' | 'medium' | 'low';

  @Column({ name: 'data_classification', type: 'text', default: 'internal' })
  dataClassification: 'restricted' | 'confidential' | 'internal' | 'public';

  @Column({ name: 'network_zone', type: 'text', nullable: true })
  networkZone: string | null;

  @Column({ name: 'management_system', type: 'text', nullable: true })
  managementSystem: string | null;

  @Column({ name: 'device_class', type: 'text', default: 'laptop' })
  deviceClass: string;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  tags: string[];

  // ── Identity confidence (p.10) ────────────────────────────────────────────
  @Column({ name: 'identity_confidence', type: 'numeric', precision: 5, scale: 2, default: 0 })
  identityConfidence: number;

  @Column({ name: 'confidence_band', type: 'text', default: 'UNRESOLVED' })
  confidenceBand: string;

  /** Full component breakdown so the explainability card can be rendered
   *  without recomputation, and so a historical score stays explainable even
   *  after the model weights change. */
  @Column({ name: 'confidence_breakdown', type: 'jsonb', nullable: true })
  confidenceBreakdown: Record<string, unknown> | null;

  @Column({ name: 'identity_state', type: 'text', default: 'discovered' })
  identityState: IdentityState;

  @Column({ name: 'first_seen_at', type: 'timestamptz', nullable: true })
  firstSeenAt: Date | null;

  @Column({ name: 'last_seen_at', type: 'timestamptz', nullable: true })
  lastSeenAt: Date | null;

  /** Latest agent-reported compliance summary, for list views. */
  @Column({ name: 'compliance_summary', type: 'jsonb', nullable: true })
  complianceSummary: Record<string, unknown> | null;

  // ══════════════════════════════════════════════════════════════════════════
  // Central endpoint management.
  //
  // `endpoint` is the ONE device record — for all ~5,000 devices, not only the
  // ~1,500 that carry an agent. An unmanaged phone is an endpoint with
  // `deviceClass: 'mobile'`, `managementState: 'unmanaged'` and no agent. A
  // separate Device or Asset table would split the inventory in half and leave
  // every later query guessing which half to read.
  // ══════════════════════════════════════════════════════════════════════════

  /**
   * The employee this device belongs to.
   *
   * Resolvable, unlike `primaryOwner` above, which stays as the free-text
   * fallback label so nothing reading it today breaks. One employee may own
   * many devices; the cardinality lives on this side of the relationship.
   *
   * ON DELETE SET NULL — retiring an employee must not delete the device
   * record. The device outlives the employment, and its security history with it.
   */
  @Column({ name: 'owner_principal_id', type: 'uuid', nullable: true })
  ownerPrincipalId: string | null;

  @Column({ name: 'location_id', type: 'uuid', nullable: true })
  locationId: string | null;

  /**
   * `unknown` is the default rather than `unmanaged`.
   *
   * A device nobody has assessed has not been shown to be unmanaged, and
   * defaulting to `unmanaged` would manufacture a coverage gap that was never
   * measured — then report it on a dashboard as fact.
   */
  @Column({ name: 'management_state', type: 'text', default: 'unknown' })
  managementState: ManagementState;

  @Column({ name: 'enrollment_status', type: 'text', default: 'not_enrolled' })
  enrollmentStatus: EnrollmentStatus;

  /** NULL means no agent — a different state from any lifecycle value. */
  @Column({ name: 'agent_lifecycle_state', type: 'text', nullable: true })
  agentLifecycleState: AgentLifecycleState | null;

  @Column({ name: 'ip_address', type: 'inet', nullable: true })
  ipAddress: string | null;

  /**
   * Scanner-reachable address, deliberately separate from observed endpoint
   * identity.  A Docker-hosted scanner cannot use an endpoint's loopback IP;
   * this can be an IP address or a scanner-resolvable DNS name.
   */
  @Column({ name: 'scan_target', type: 'text', nullable: true })
  scanTarget: string | null;

  @Column({ name: 'mac_address', type: 'text', nullable: true })
  macAddress: string | null;

  // ── Wazuh agent projection ────────────────────────────────────────────────
  // Wazuh runs one agent per endpoint, so this is a 1:1 fact about an endpoint.
  // A separate `wazuh_agent` table would be these columns plus a join.
  // Agent IDENTITY and STATUS are domain state; the process, FIM and alert
  // streams stay in the Wazuh indexer and are never copied here.

  @Column({ name: 'wazuh_agent_id', type: 'text', nullable: true })
  wazuhAgentId: string | null;

  @Column({ name: 'wazuh_agent_version', type: 'text', nullable: true })
  wazuhAgentVersion: string | null;

  @Column({ name: 'wazuh_agent_status', type: 'text', nullable: true })
  wazuhAgentStatus: string | null;

  @Column({ name: 'wazuh_last_keepalive', type: 'timestamptz', nullable: true })
  wazuhLastKeepalive: Date | null;

  @Column({ name: 'wazuh_groups', type: 'text', array: true, default: () => "'{}'" })
  wazuhGroups: string[];

  /** NULL means never synced — NOT the same as "synced and found nothing". */
  @Column({ name: 'wazuh_synced_at', type: 'timestamptz', nullable: true })
  wazuhSyncedAt: Date | null;
}
