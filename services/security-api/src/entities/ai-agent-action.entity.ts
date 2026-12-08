import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * One agent action with its policy decision (p.18).
 *
 * Prompts and outputs are stored as HASHES and classifications, never as
 * content. p.18 is explicit: "raw prompts and outputs are minimized or hashed;
 * secrets, API keys and credentials are never displayed." Storing the content
 * would make this table the largest sensitive-data honeypot in the product.
 */
@Entity('ai_agent_action')
@Index(['tenantId', 'agentKey', 'occurredAt'])
export class AiAgentAction extends TenantEntity {
  @Column({ name: 'agent_key', type: 'text' })
  agentKey: string;

  @Column({ name: 'trace_id', type: 'text', nullable: true })
  traceId: string | null;

  @Column({ name: 'initiating_actor', type: 'text', nullable: true })
  initiatingActor: string | null;

  @Column({ name: 'occurred_at', type: 'timestamptz' })
  occurredAt: Date;

  @Column({ name: 'action_type', type: 'text' })
  actionType: 'prompt' | 'tool_call' | 'api_call' | 'data_access' | 'delegation';

  @Column({ type: 'text', nullable: true })
  tool: string | null;

  @Column({ name: 'prompt_hash', type: 'text', nullable: true })
  promptHash: string | null;

  @Column({ name: 'input_classification', type: 'text', nullable: true })
  inputClassification: string | null;

  @Column({ name: 'output_classification', type: 'text', nullable: true })
  outputClassification: string | null;

  /** allow | allow_with_logging | transform | require_approval | block | suspend (p.19) */
  @Column({ name: 'policy_decision', type: 'text' })
  policyDecision: string;

  @Column({ name: 'guardrail_id', type: 'text', nullable: true })
  guardrailId: string | null;

  @Column({ name: 'decision_reason', type: 'text', nullable: true })
  decisionReason: string | null;

  @Column({ name: 'latency_ms', type: 'int', nullable: true })
  latencyMs: number | null;

  @Column({ name: 'in_scope', type: 'boolean', default: true })
  inScope: boolean;
}
