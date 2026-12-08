import { Column, Entity, Index } from 'typeorm';
import { TenantEntity } from './base.entity';

/**
 * A client certificate issued to an enrolled agent by the tenant's device CA
 * (docs/agent/WIRE.md). The certificate itself is public; what matters for
 * authentication is the SHA-256 fingerprint, which the API (or the TLS proxy,
 * via X-Client-Cert-Sha256) matches on every call.
 *
 * `status = 'pending'` records a CSR that arrived while no CA was configured:
 * the CSR is kept so issuance can happen later, and nothing authenticates
 * against a pending row (no fingerprint).
 */
@Entity('agent_certificate')
@Index(['tenantId', 'deviceId'])
export class AgentCertificate extends TenantEntity {
  @Column({ name: 'device_id', type: 'text' })
  deviceId: string;

  @Column({ type: 'text', default: 'issued' })
  status: 'pending' | 'issued' | 'revoked';

  /** Hex serial number; NULL while pending. */
  @Column({ type: 'text', nullable: true })
  serial: string | null;

  /** Lowercase hex SHA-256 over the DER certificate; NULL while pending. */
  @Column({ name: 'fingerprint_sha256', type: 'text', nullable: true })
  fingerprintSha256: string | null;

  @Column({ name: 'certificate_pem', type: 'text', nullable: true })
  certificatePem: string | null;

  @Column({ name: 'csr_pem', type: 'text', nullable: true })
  csrPem: string | null;

  @Column({ name: 'not_before', type: 'timestamptz', nullable: true })
  notBefore: Date | null;

  @Column({ name: 'not_after', type: 'timestamptz', nullable: true })
  notAfter: Date | null;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt: Date | null;

  @Column({ name: 'revocation_reason', type: 'text', nullable: true })
  revocationReason: string | null;
}
