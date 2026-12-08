import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

@Entity('app_user')
@Index(['tenantId', 'email'], { unique: true })
export class AppUser extends TenantEntity {
  @Column({ type: 'text' })
  email: string;

  @Column({ name: 'display_name', type: 'text' })
  displayName: string;

  /** Entra ID object id, once AUTH_MODE=entra is in use. */
  @Column({ name: 'external_id', type: 'text', nullable: true })
  externalId: string | null;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  roles: string[];

  @Column({ type: 'boolean', default: true })
  active: boolean;
}
