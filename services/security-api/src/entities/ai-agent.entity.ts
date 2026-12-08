import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

export type AgentInventoryState = 'known' | 'unowned' | 'shadow' | 'inactive' | 'constrained';

/**
 * D3 · AI Agent identity and passport (p.16-p.20).
 *
 * "An AI agent must be treated as an accountable, observable actor - not merely
 * another process." The declared/authorized/observed triple is what makes
 * intent verifiable; storing only the observed side would make drift invisible.
 */
@Entity('ai_agent')
@Index(['tenantId', 'agentKey'], { unique: true })
export class AiAgent extends TenantEntity {
  @Column({ name: 'agent_key', type: 'text' })
  agentKey: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text', nullable: true })
  owner: string | null;

  @Column({ name: 'declared_purpose', type: 'text', nullable: true })
  declaredPurpose: string | null;

  @Column({ type: 'text', nullable: true })
  version: string | null;

  @Column({ type: 'text', nullable: true })
  model: string | null;

  @Column({ type: 'text', nullable: true })
  runtime: string | null;

  @Column({ name: 'endpoint_device_id', type: 'text', nullable: true })
  endpointDeviceId: string | null;

  /** Declared capability set: tools, APIs, data scopes, credential scopes. */
  @Column({ name: 'declared_capabilities', type: 'jsonb', default: () => "'{}'" })
  declaredCapabilities: Record<string, unknown>;

  /** Maximum delegation depth (p.19 "autonomy ceiling"). */
  @Column({ name: 'autonomy_ceiling', type: 'int', default: 1 })
  autonomyCeiling: number;

  @Column({ name: 'inventory_state', type: 'text', default: 'shadow' })
  inventoryState: AgentInventoryState;

  @Column({ name: 'agent_risk', type: 'numeric', precision: 5, scale: 2, default: 0 })
  agentRisk: number;

  @Column({ name: 'risk_band', type: 'text', default: 'NORMAL' })
  riskBand: string;

  @Column({ name: 'risk_breakdown', type: 'jsonb', nullable: true })
  riskBreakdown: Record<string, unknown> | null;

  @Column({ name: 'guardrail_failures_7d', type: 'int', default: 0 })
  guardrailFailures7d: number;

  @Column({ name: 'last_seen_at', type: 'timestamptz', nullable: true })
  lastSeenAt: Date | null;
}
