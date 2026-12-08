import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/** Every system a security record can originate from, per §41. */
export type EventSource =
  | 'WAZUH' | 'GVM' | 'AWX' | 'NVD' | 'CISA_KEV' | 'EPSS' | 'MITRE' | 'AGENT' | 'MANUAL'
  | 'ZSCALER'
  // Endpoint-security sources. Added to the EXISTING vocabulary rather than
  // given a parallel event model — see migration 1735830000000.
  | 'VELOCIRAPTOR' | 'OSQUERY' | 'CLAMAV';

/**
 * What the enforcing layer did about this event, where anything did.
 *
 * `none` and NULL are different: NULL means no response layer was consulted,
 * `none` means one was and it chose not to act.
 */
export type EventResponseStatus =
  | 'none' | 'detected' | 'blocked' | 'quarantined' | 'isolated' | 'allowed' | 'failed';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * The canonical event shape (§31).
 *
 * Almost everything is nullable by design: a Wazuh authentication event has no
 * process, and a process event has no destination IP. Forcing every source into
 * every field would mean inventing values, which is the one thing normalisation
 * must never do.
 *
 * `rawEvent` retains the source payload verbatim so no evidence is lost in
 * translation.
 */
@Entity('security_event')
@Index(['tenantId', 'occurredAt'])
@Index(['tenantId', 'deviceId', 'occurredAt'])
@Index(['tenantId', 'source', 'occurredAt'])
export class SecurityEvent extends TenantEntity {
  @Column({ name: 'event_key', type: 'text' })
  eventKey: string;

  @Column({ type: 'text' })
  source: EventSource;

  @Column({ name: 'source_event_id', type: 'text', nullable: true })
  sourceEventId: string | null;

  @Column({ name: 'source_rule_id', type: 'text', nullable: true })
  sourceRuleId: string | null;

  @Column({ name: 'event_type', type: 'text' })
  eventType: string;

  @Column({ type: 'text', default: 'info' })
  severity: Severity;

  @Column({ name: 'occurred_at', type: 'timestamptz' })
  occurredAt: Date;

  @Column({ name: 'received_at', type: 'timestamptz', default: () => 'now()' })
  receivedAt: Date;

  @Column({ name: 'device_id', type: 'text', nullable: true })
  deviceId: string | null;

  @Column({ type: 'text', nullable: true })
  hostname: string | null;

  @Column({ name: 'user_name', type: 'text', nullable: true })
  userName: string | null;

  @Column({ name: 'source_ip', type: 'inet', nullable: true })
  sourceIp: string | null;

  @Column({ name: 'destination_ip', type: 'inet', nullable: true })
  destinationIp: string | null;

  @Column({ name: 'source_port', type: 'int', nullable: true })
  sourcePort: number | null;

  @Column({ name: 'destination_port', type: 'int', nullable: true })
  destinationPort: number | null;

  @Column({ name: 'process_name', type: 'text', nullable: true })
  processName: string | null;

  @Column({ name: 'process_path', type: 'text', nullable: true })
  processPath: string | null;

  @Column({ name: 'command_line', type: 'text', nullable: true })
  commandLine: string | null;

  @Column({ name: 'file_path', type: 'text', nullable: true })
  filePath: string | null;

  @Column({ name: 'file_hash', type: 'text', nullable: true })
  fileHash: string | null;

  @Column({ name: 'rule_id', type: 'text', nullable: true })
  ruleId: string | null;

  @Column({ name: 'rule_description', type: 'text', nullable: true })
  ruleDescription: string | null;

  @Column({ name: 'mitre_technique', type: 'text', nullable: true })
  mitreTechnique: string | null;

  @Column({ name: 'mitre_tactic', type: 'text', nullable: true })
  mitreTactic: string | null;

  @Column({ name: 'raw_event', type: 'jsonb', nullable: true })
  rawEvent: Record<string, unknown> | null;

  @Column({ type: 'jsonb', default: () => "'{}'" })
  metadata: Record<string, unknown>;

  // ── Zscaler Part 1 §12 — product, actor and target context ───────────────
  /** Which product within the source: ZIA, ZPA, ZDX. */
  @Column({ name: 'source_product', type: 'text', nullable: true })
  sourceProduct: string | null;

  @Column({ name: 'application_id', type: 'uuid', nullable: true })
  applicationId: string | null;

  @Column({ name: 'location_id', type: 'uuid', nullable: true })
  locationId: string | null;

  @Column({ name: 'principal_id', type: 'uuid', nullable: true })
  principalId: string | null;

  /** What the enforcing platform did: allowed, blocked, quarantined, isolated. */
  @Column({ type: 'text', nullable: true })
  action: string | null;

  @Column({ type: 'text', nullable: true })
  url: string | null;

  /** The policy or rule the source attributed this to. */
  @Column({ name: 'policy_ref', type: 'text', nullable: true })
  policyRef: string | null;

  // ── Endpoint security — the three fields the canonical shape lacked ───────
  /** Registry path, for Windows persistence and defence-evasion telemetry. */
  @Column({ name: 'registry_key', type: 'text', nullable: true })
  registryKey: string | null;

  @Column({ name: 'registry_value', type: 'text', nullable: true })
  registryValue: string | null;

  @Column({ name: 'response_status', type: 'text', nullable: true })
  responseStatus: EventResponseStatus | null;
}
