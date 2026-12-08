import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * Tamper-evident AI audit receipt (p.35).
 *
 * Every reasoning run produces one. Without it, an AI recommendation is an
 * assertion nobody can audit; with it, you can answer which model version,
 * which rules version, which evidence, which policy decisions and which human
 * stood behind a conclusion.
 */
@Entity('ai_reasoning_receipt')
@Index(['tenantId', 'subjectId'])
export class AiReasoningReceipt extends TenantEntity {
  @Column({ name: 'session_id', type: 'text' })
  sessionId: string;

  @Column({ name: 'subject_type', type: 'text' })
  subjectType: string;

  @Column({ name: 'subject_id', type: 'text' })
  subjectId: string;

  @Column({ name: 'model_version', type: 'text' })
  modelVersion: string;

  @Column({ name: 'rules_engine_version', type: 'text' })
  rulesEngineVersion: string;

  @Column({ name: 'prompt_hash', type: 'text', nullable: true })
  promptHash: string | null;

  @Column({ name: 'evidence_ids', type: 'text', array: true, default: () => "'{}'" })
  evidenceIds: string[];

  @Column({ name: 'source_count', type: 'int', default: 0 })
  sourceCount: number;

  @Column({ type: 'jsonb', default: () => "'[]'" })
  hypotheses: unknown[];

  @Column({ type: 'text', nullable: true })
  recommendation: string | null;

  /** rules_v1 when the grounding gate rejected the model's answer. */
  @Column({ name: 'answer_mode', type: 'text', default: 'rules_v1' })
  answerMode: 'rules_v1' | 'llm_v1';

  @Column({ name: 'degraded_reason', type: 'text', nullable: true })
  degradedReason: string | null;

  @Column({ name: 'policy_decisions', type: 'jsonb', default: () => "'{}'" })
  policyDecisions: Record<string, unknown>;

  @Column({ name: 'approved_by', type: 'text', nullable: true })
  approvedBy: string | null;

  @Column({ name: 'receipt_hash', type: 'text' })
  receiptHash: string;
}
