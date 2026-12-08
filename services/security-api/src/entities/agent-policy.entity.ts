import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A signed agent policy document (one per version per tenant).
 *
 * `sections` maps module name → the section's raw JSON TEXT, stored as a JSON
 * string rather than as nested jsonb: the signature covers the exact bytes,
 * and jsonb would reorder keys and normalise whitespace under it.
 * Which version each device has applied lives on `agent_heartbeat`.
 */
@Entity('agent_policy')
@Index(['tenantId', 'version'], { unique: true })
export class AgentPolicy extends TenantEntity {
  /** Monotonically increasing per tenant; sent to agents as a decimal string. */
  @Column({ type: 'bigint' })
  version: string;

  @Column({ type: 'jsonb' })
  sections: Record<string, string>;

  /** Base64 Ed25519 over the policy signing bytes. */
  @Column({ type: 'text' })
  signature: string;

  @Column({ name: 'created_by', type: 'text' })
  createdBy: string;
}
