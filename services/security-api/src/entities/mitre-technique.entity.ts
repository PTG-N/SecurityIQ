import { Column, Entity, Index, PrimaryColumn, CreateDateColumn } from 'typeorm';

/**
 * ATT&CK reference data (§35).
 *
 * Deliberately NOT tenant-scoped and NOT extending TenantEntity: ATT&CK is
 * public reference data, identical for every tenant, and the app role holds
 * SELECT only. Mappings are seeded from the published catalogue — §35 says
 * mappings must never be invented, and a read-only table enforces that
 * structurally rather than by convention.
 */
@Entity('mitre_technique')
@Index(['tacticId'])
export class MitreTechnique {
  @PrimaryColumn({ name: 'technique_id', type: 'text' })
  techniqueId: string;

  @Column({ type: 'text' })
  name: string;

  @Column({ name: 'tactic_id', type: 'text' })
  tacticId: string;

  @Column({ name: 'tactic_name', type: 'text' })
  tacticName: string;

  @Column({ name: 'parent_technique_id', type: 'text', nullable: true })
  parentTechniqueId: string | null;

  @Column({ name: 'is_subtechnique', type: 'boolean', default: false })
  isSubtechnique: boolean;

  @Column({ type: 'text', nullable: true })
  description: string | null;

  @Column({ type: 'text', nullable: true })
  url: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
