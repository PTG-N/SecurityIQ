import { Column, CreateDateColumn, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity('tenant')
export class Tenant {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ type: 'text', unique: true })
  slug: string;

  @Column({ type: 'text' })
  name: string;

  /** Data residency region, required by the graph governance model (p.34). */
  @Column({ name: 'residency_region', type: 'text', default: 'eu-west' })
  residencyRegion: string;

  @Column({ name: 'enrolment_secret_hash', type: 'text', nullable: true })
  enrolmentSecretHash: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
