import { Inject, Injectable, Logger } from '@nestjs/common';
import { KeyObject } from 'crypto';
import { readFileSync } from 'fs';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import { loadPrivateKeyPem, rawPublicKey } from '../wire/ed25519';
import { IssuedCertificate, ParsedCaCert, issueClientCertificate, parseCaCertificate } from '../wire/x509';

export interface DeviceCa {
  issue(spki: Buffer, deviceId: string, tenantId: string, now: Date): Promise<IssuedCertificate & { chainPem: string }>;
}

/**
 * The tenant's device CA, which issues mTLS client certificates.
 *
 * Returns NULL when no CA can be used. Enrolment then still binds the device
 * key and returns the command key, records the CSR as `pending`, and says
 * plainly that no certificate was issued — it never invents one.
 *
 * - `file` (development): Ed25519 CA key + certificate from
 *   AGENT_DEVICE_CA_KEY_FILE / AGENT_DEVICE_CA_CERT_FILE, shared by every
 *   tenant. Refused when NODE_ENV=production.
 * - `kms`: TODO(control-plane) per-tenant CA key in KMS/HSM. issueClientCertificate
 *   needs a sign callback instead of a KeyObject for that; until then NULL.
 */
@Injectable()
export class DeviceCaService {
  private readonly logger = new Logger('agent-device-ca');
  private loaded: { ca: ParsedCaCert; key: KeyObject } | null = null;

  constructor(@Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig) {}

  async caFor(tenantId: string): Promise<DeviceCa | null> {
    const cfg = this.config.deviceCa;
    if (cfg.provider === 'kms') {
      this.logger.error(`KMS device CA is not implemented yet (tenant ${tenantId}); certificates stay pending.`);
      return null;
    }
    if (cfg.provider !== 'file') return null;
    if (this.config.production) {
      this.logger.error('AGENT_DEVICE_CA_KEY_FILE is refused when NODE_ENV=production; certificates stay pending.');
      return null;
    }
    if (!this.loaded) {
      try {
        const key = loadPrivateKeyPem(readFileSync(cfg.keyFile));
        const ca = parseCaCertificate(readFileSync(cfg.certFile));
        if (!rawPublicKey(key).equals(ca.publicKey)) throw new Error('CA key does not match CA certificate');
        this.loaded = { ca, key };
        this.logger.warn('Using the DEVELOPMENT device CA key file. Never use this outside development.');
      } catch (err) {
        this.logger.error(`device CA unavailable: ${(err as Error).message}`);
        return null;
      }
    }
    const { ca, key } = this.loaded;
    const lifetime = this.config.certificateLifetimeSeconds;
    return {
      issue: async (spki, deviceId, tenant, now) => {
        const cert = issueClientCertificate({ ca, caKey: key, spki, deviceId, tenantId: tenant, now, lifetimeSeconds: lifetime });
        // PEM chain: leaf then issuing CA, so the proxy can build the path.
        const caPem = ca.x509.toString();
        return { ...cert, chainPem: cert.pem + (caPem.endsWith('\n') ? caPem : `${caPem}\n`) };
      },
    };
  }
}
