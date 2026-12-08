import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A discovered data asset.
 *
 * Deliberately metadata-only: path, classification, owner, scope and a content
 * FINGERPRINT — never content. Storing the data this platform exists to protect
 * would make the security tool the largest concentration of sensitive material
 * in the estate.
 *
 * Deep content inspection is an extension point (`inspectionRef`), not
 * something implemented here.
 */
@Entity('data_asset')
@Index(['tenantId', 'assetKey'], { unique: true })
@Index(['tenantId', 'classification'])
export class DataAsset extends TenantEntity {
  @Column({ name: 'asset_key', type: 'text' })
  assetKey: string;

  @Column({ type: 'text' })
  name: string;

  /** file | database | object_store | saas_object | dataset */
  @Column({ name: 'asset_type', type: 'text', default: 'file' })
  assetType: string;

  @Column({ type: 'text', nullable: true })
  location: string | null;

  @Column({ name: 'device_id', type: 'text', nullable: true })
  deviceId: string | null;

  @Column({ type: 'text', default: 'internal' })
  classification: 'restricted' | 'confidential' | 'internal' | 'public';

  /** How the classification was reached — a classification nobody can justify
   *  cannot be appealed, and every one of these will eventually be appealed. */
  @Column({ name: 'classification_source', type: 'text', default: 'inferred' })
  classificationSource: 'declared' | 'pattern' | 'inherited' | 'inferred' | 'external_dlp';

  @Column({ name: 'classification_confidence', type: 'numeric', precision: 4, scale: 3, default: 0.5 })
  classificationConfidence: number;

  @Column({ type: 'text', nullable: true })
  owner: string | null;

  @Column({ name: 'business_unit', type: 'text', nullable: true })
  businessUnit: string | null;

  /** Logical data scope, matched against an AI agent's authorized scopes. */
  @Column({ type: 'text', nullable: true })
  scope: string | null;

  /** Non-reversible fingerprint for identity across locations. Never content. */
  @Column({ name: 'content_fingerprint', type: 'text', nullable: true })
  contentFingerprint: string | null;

  /** Extension point: reference into an external DLP/inspection system. */
  @Column({ name: 'inspection_ref', type: 'text', nullable: true })
  inspectionRef: string | null;

  @Column({ name: 'size_bytes', type: 'bigint', nullable: true })
  sizeBytes: string | null;

  @Column({ name: 'first_seen_at', type: 'timestamptz' })
  firstSeenAt: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz' })
  lastSeenAt: Date;
}
