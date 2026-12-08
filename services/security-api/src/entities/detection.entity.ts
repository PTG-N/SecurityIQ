import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A detection produced by the deterministic EDR engine.
 *
 * Detection confidence is NOT risk. p.14 states the distinction: confidence
 * reflects how well the behaviour matched the rule, not the impact or the
 * certainty of malicious intent. Risk is computed separately, with business
 * context and control state.
 */
@Entity('detection')
@Index(['tenantId', 'deviceId', 'detectedAt'])
@Index(['tenantId', 'ruleId'])
export class Detection extends TenantEntity {
  @Column({ name: 'detection_key', type: 'text' })
  detectionKey: string;

  @Column({ name: 'rule_id', type: 'text' })
  ruleId: string;

  @Column({ name: 'rule_version', type: 'text' })
  ruleVersion: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text' })
  severity: 'critical' | 'high' | 'medium' | 'low';

  /** Behaviour category: process_behavior, script_abuse, privilege_escalation,
   *  persistence, credential_access, defense_evasion, suspicious_file,
   *  network_anomaly, lateral_movement, ransomware_behavior */
  @Column({ type: 'text' })
  technique: string;

  /** MITRE ATT&CK technique id, e.g. T1059.001 */
  @Column({ name: 'mitre_technique', type: 'text', nullable: true })
  mitreTechnique: string | null;

  @Column({ name: 'mitre_tactic', type: 'text', nullable: true })
  mitreTactic: string | null;

  /** 0..1 — how well the behaviour matched the rule. Not risk. */
  @Column({ type: 'numeric', precision: 4, scale: 3 })
  confidence: number;

  @Column({ type: 'text' })
  explanation: string;

  /** The observed facts that triggered it, so a verdict is never unevidenced. */
  @Column({ type: 'jsonb', default: () => "'[]'" })
  evidence: unknown[];

  /** Process chain, when the detection is tree-based. */
  @Column({ name: 'process_chain', type: 'jsonb', nullable: true })
  processChain: unknown[] | null;

  /** False for shadow rules — measured, never actioned. */
  @Column({ type: 'boolean', default: false })
  actionable: boolean;

  @Column({ type: 'text', default: 'new' })
  status: 'new' | 'triaged' | 'investigating' | 'resolved' | 'false_positive' | 'suppressed';

  @Column({ name: 'detected_at', type: 'timestamptz' })
  detectedAt: Date;

  @Column({ name: 'risk_case_key', type: 'text', nullable: true })
  riskCaseKey: string | null;
}
