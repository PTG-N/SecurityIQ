import {
  BadRequestException, ConflictException, ForbiddenException, Inject, Injectable, Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager, IsNull, MoreThan } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCertificate, AgentEnrolmentToken, DeviceAgent, Endpoint } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentDeviceContext, bindTenant, returningRows, rfc3339, withTenant } from './agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import { DeviceCaService } from './keys/device-ca.service';
import { deviceIdFromPublicKey, fromBase64, verifyEd25519, fromHex } from './wire/ed25519';
import { generateEnrolmentToken, hashEnrolmentToken, parseEnrolmentToken } from './wire/tokens';
import { parseAndVerifyCsr, pemOrDer } from './wire/x509';
import { DEVICE_ID_RE, SignatureInput } from './wire/request-auth';

export interface EnrolResponse {
  accepted: boolean;
  message: string;
  tenant_id: string;
  client_certificate: string;
  command_public_key: string;
  certificate_expires_at: string | null;
}

const PLATFORMS = ['windows', 'darwin', 'linux'];
const KEY_BACKENDS: Record<string, string> = {
  KEY_BACKEND_SOFTWARE: 'software', KEY_BACKEND_TPM2: 'tpm2',
  KEY_BACKEND_SECURE_ENCLAVE: 'secure_enclave', KEY_BACKEND_OS_KEYSTORE: 'os_keystore',
  software: 'software', tpm2: 'tpm2', secure_enclave: 'secure_enclave', os_keystore: 'os_keystore',
};

/** One generic refusal for every token problem: no token oracle. */
/** Renewal refusal: re-enrol. Same shape for every reason. */
const REFUSED_RENEWAL = {
  type: 'https://securityiq/errors/renewal-refused',
  title: 'Renewal refused', status: 403,
  detail: 'This device has no current certificate to renew. Re-enrol with a new token.',
};

const REFUSED = {
  type: 'https://securityiq/errors/enrolment-refused',
  title: 'Enrolment refused', status: 403,
  detail: 'The enrolment token was not accepted.',
};

function text(v: unknown, max: number): string {
  return typeof v === 'string' ? v.slice(0, max) : '';
}

function toPem(der: Buffer, label: string): string {
  return `-----BEGIN ${label}-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END ${label}-----\n`;
}

/**
 * Enrolment and certificate renewal (docs/agent/WIRE.md).
 *
 * Enrol proves three things before anything is written:
 *  1. the device id is derived from the public key (as the agent derives it);
 *  2. the CSR is signed by that same key (proof of possession) — and, when the
 *     agent signs the request body too, that signature verifies;
 *  3. a command key exists to give the agent, because an agent that cannot
 *     verify commands must not be enrolled.
 * Then, in ONE transaction under the token's tenant: the token is burned
 * (single use, atomically), the device key is bound, the certificate is
 * issued (or the CSR kept as pending when no CA is configured), and the
 * enrolment is audited. Any failure rolls the whole thing back, so a refused
 * enrolment never consumes the token.
 */
@Injectable()
export class AgentEnrolmentService {
  private readonly logger = new Logger('agent-enrolment');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly keys: CommandKeyService,
    private readonly ca: DeviceCaService,
    private readonly audit: AuditService,
  ) {}

  async enrol(body: unknown, sig: SignatureInput): Promise<EnrolResponse> {
    const req = (typeof body === 'object' && body !== null ? body : {}) as Record<string, any>;
    const deviceId = text(req.device_id, 32);
    const publicKey = fromBase64(req.public_key);
    if (!DEVICE_ID_RE.test(deviceId) || !publicKey || publicKey.length !== 32) {
      throw new BadRequestException('device_id and a 32-byte Ed25519 public_key are required.');
    }
    if (deviceIdFromPublicKey(publicKey) !== deviceId) throw new BadRequestException('device_id is not derived from public_key.');

    // If the agent signed the body (it does), the signature must verify.
    // Possession of the key is proven by the CSR self-signature below in any
    // case; the body signature additionally binds hostname, token and the rest
    // to that key. It can be checked only when the raw bytes were kept (see
    // docs/agent/proposals/control-plane-raw-body.md) — and when they were, a
    // bad signature is a refusal.
    if ((sig.headerSignature !== undefined || sig.headerPublicKey !== undefined) && sig.rawBody) {
      const presented = fromHex(sig.headerPublicKey, 32);
      const signature = fromHex(sig.headerSignature, 64);
      if (!presented || !presented.equals(publicKey) || !signature
        || !verifyEd25519(publicKey, sig.rawBody, signature)) {
        throw new ForbiddenException(REFUSED);
      }
    }

    const csrBytes = fromBase64(req.csr);
    if (!csrBytes || csrBytes.length === 0) throw new BadRequestException('csr is required (PKCS#10, PEM or DER).');
    let csr: ReturnType<typeof parseAndVerifyCsr>;
    try {
      csr = parseAndVerifyCsr(csrBytes);
    } catch (err) {
      throw new BadRequestException(`csr rejected: ${(err as Error).message}`);
    }
    if (!csr.publicKey.equals(publicKey)) throw new BadRequestException('csr key does not match public_key.');

    const platform = text(req.platform, 16).toLowerCase();
    if (!PLATFORMS.includes(platform)) throw new BadRequestException(`platform must be one of ${PLATFORMS.join(', ')}.`);
    const hostname = text(req.hostname, 255);
    if (!hostname) throw new BadRequestException('hostname is required.');

    const claim = parseEnrolmentToken(req.enrolment_token);
    if (!claim) throw new ForbiddenException(REFUSED);
    const tenantId = claim.tenantId;

    let commandPublicKey: Buffer;
    try {
      commandPublicKey = (await this.keys.signerFor(tenantId)).publicKeyBytes();
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) {
        this.logger.error(`enrolment of ${deviceId} refused: ${err.message}`);
        throw new ServiceUnavailableException('The control plane has no command key; enrolment is refused until one is configured.');
      }
      throw err;
    }

    const publicKeyHex = publicKey.toString('hex');
    const csrPem = toPem(pemOrDer(csrBytes, 'CERTIFICATE REQUEST'), 'CERTIFICATE REQUEST');

    return this.dataSource.transaction(async (manager) => {
      await bindTenant(manager, tenantId);

      const burned = returningRows<{ id: string }>(await manager.query(
        `UPDATE agent_enrolment_token
            SET used_at = now(), used_by_device_id = $3, updated_at = now()
          WHERE tenant_id = $1 AND token_hash = $2
            AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
          RETURNING id`,
        [tenantId, hashEnrolmentToken(req.enrolment_token), deviceId],
      ));
      if (burned.length !== 1) throw new ForbiddenException(REFUSED);

      let agent = await manager.findOne(DeviceAgent, { where: { tenantId, deviceId } });
      if (agent && agent.publicKey.toLowerCase() !== publicKeyHex) {
        // The device id is derived from the key, so this cannot be a rename.
        throw new ForbiddenException({
          type: 'https://securityiq/errors/key-mismatch', title: 'Device key mismatch', status: 403,
          detail: `Device ${deviceId} is already enrolled with a different public key.`,
        });
      }
      if (agent?.status === 'revoked') throw new ForbiddenException(REFUSED);

      const keyBackend = KEY_BACKENDS[text(req.key_backend, 64)] ?? 'software';
      if (!agent) {
        agent = manager.create(DeviceAgent, {
          tenantId, deviceId, publicKey: publicKeyHex, hostname, platform,
          agentVersion: text(req.agent_version, 64) || 'unknown',
          keyBackend, enrolledAt: new Date(), status: 'active',
        });
      } else {
        agent.hostname = hostname;
        agent.agentVersion = text(req.agent_version, 64) || agent.agentVersion;
        agent.keyBackend = keyBackend;
        agent.status = 'active';
      }
      await manager.save(DeviceAgent, agent);

      // Route the device to this tenant. A device already routed elsewhere is
      // not moved by an enrolment request.
      await manager.query(
        `INSERT INTO agent_device_route (device_id, tenant_id) VALUES ($1, $2) ON CONFLICT (device_id) DO NOTHING`,
        [deviceId, tenantId],
      );
      const [route] = await manager.query('SELECT tenant_id FROM agent_device_route WHERE device_id = $1', [deviceId]);
      if (route?.tenant_id !== tenantId) {
        throw new ConflictException({
          type: 'https://securityiq/errors/device-in-other-tenant', title: 'Device belongs to another tenant', status: 409,
          detail: 'This device is enrolled in a different tenant. An operator must move it.',
        });
      }

      await this.upsertEndpoint(manager, tenantId, deviceId, hostname, platform, text(req.os_version, 128) || null,
        text(req.hardware_serial, 128) || null);

      const issued = await this.issueOrPend(manager, tenantId, deviceId, csr.spki, csrPem);

      await this.audit.append(manager, {
        tenantId, actor: `device:${deviceId}`, action: 'agent.enrolled',
        targetType: 'device_agent', targetId: deviceId,
        payload: {
          via: 'agent-control', hostname, platform, keyBackend, tokenId: burned[0].id,
          certificate: issued ? { serial: issued.serial, notAfter: issued.notAfter.toISOString() } : 'pending',
        },
      });
      this.logger.log(`enrolled ${deviceId} (${hostname}) into tenant ${tenantId}${issued ? '' : ' — certificate pending'}`);

      return {
        accepted: true,
        message: issued
          ? 'enrolled'
          : 'enrolled; NO client certificate was issued because no device CA is configured (the CSR is kept as pending). mTLS calls will be refused until one is.',
        tenant_id: tenantId,
        client_certificate: issued ? Buffer.from(issued.chainPem, 'utf8').toString('base64') : '',
        command_public_key: commandPublicKey.toString('base64'),
        certificate_expires_at: issued ? rfc3339(issued.notAfter) : null,
      };
    });
  }

  /**
   * Renew the client certificate (docs/agent/WIRE.md "POST renew").
   *
   * By the time this runs AgentRequestGuard has verified the request
   * signature with the ENROLLED key and, when a client certificate was
   * presented, that it is a live certificate of this device. Renewal then
   * requires:
   *  1. a CSR signed by the enrolled key (proof of possession) whose subject
   *     CN is the device id — the certificate keeps the same CN;
   *  2. a CURRENT certificate: the one presented, or (where no certificate is
   *     forwarded, development only) the device's newest live one. A device
   *     with none must re-enrol;
   *  3. that renewal is due: less than 30% of that certificate's lifetime left
   *     (the agent asks after 70%).
   * The new certificate is recorded; the one it supersedes stays valid for
   * AGENT_CERT_SUPERSEDE_GRACE_HOURS (so a lost response can be retried with
   * the old certificate) and is then revoked by revokeSuperseded().
   */
  async renew(device: AgentDeviceContext, body: unknown, now = new Date()): Promise<{ client_certificate: string; certificate_expires_at: string }> {
    const req = (typeof body === 'object' && body !== null ? body : {}) as Record<string, any>;
    const csrBytes = fromBase64(req.csr);
    if (!csrBytes || csrBytes.length === 0) throw new BadRequestException('csr is required.');
    let csr: ReturnType<typeof parseAndVerifyCsr>;
    try {
      csr = parseAndVerifyCsr(csrBytes);
    } catch (err) {
      throw new BadRequestException(`csr rejected: ${(err as Error).message}`);
    }
    if (csr.commonName !== device.deviceId) {
      throw new BadRequestException('csr subject CN must be the device id.');
    }
    return withTenant(this.dataSource, device.tenantId, async (manager) => {
      const agent = await manager.findOne(DeviceAgent, { where: { tenantId: device.tenantId, deviceId: device.deviceId } });
      if (!agent || agent.status !== 'active') throw new ForbiddenException(REFUSED_RENEWAL);
      if (agent.publicKey.toLowerCase() !== csr.publicKey.toString('hex')) {
        throw new BadRequestException('csr key does not match the enrolled device key.');
      }

      const liveWhere = { tenantId: device.tenantId, deviceId: device.deviceId, status: 'issued', revokedAt: IsNull(), notAfter: MoreThan(now) };
      const current = device.certificateFingerprint
        ? await manager.findOne(AgentCertificate, { where: { ...liveWhere, fingerprintSha256: device.certificateFingerprint } })
        : await manager.findOne(AgentCertificate, { where: liveWhere, order: { notAfter: 'DESC' } });
      if (!current?.notBefore || !current.notAfter) {
        this.logger.warn(`renewal refused for ${device.deviceId}: no current certificate`);
        throw new ForbiddenException(REFUSED_RENEWAL);
      }
      const total = current.notAfter.getTime() - current.notBefore.getTime();
      const left = current.notAfter.getTime() - now.getTime();
      if (left > 0.3 * total) {
        throw new ConflictException(`Renewal is not due: ${Math.round((left / total) * 100)}% of the certificate lifetime remains.`);
      }

      const ca = await this.ca.caFor(device.tenantId);
      if (!ca) {
        throw new ServiceUnavailableException('No device CA is available; the certificate was not renewed. The current certificate stays valid.');
      }
      const csrPem = toPem(pemOrDer(csrBytes, 'CERTIFICATE REQUEST'), 'CERTIFICATE REQUEST');
      const cert = await ca.issue(csr.spki, device.deviceId, device.tenantId, now);
      await manager.insert(AgentCertificate, manager.create(AgentCertificate, {
        tenantId: device.tenantId, deviceId: device.deviceId, status: 'issued', serial: cert.serialHex,
        fingerprintSha256: cert.fingerprintSha256, certificatePem: cert.pem, csrPem,
        notBefore: cert.notBefore, notAfter: cert.notAfter, revokedAt: null, revocationReason: null,
      }));
      const graceUntil = new Date(now.getTime() + this.config.certificateSupersedeGraceSeconds * 1000);
      await this.audit.append(manager, {
        tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.certificate_renewed',
        targetType: 'agent_certificate', targetId: cert.serialHex,
        payload: {
          previousSerial: current.serial, previousFingerprint: current.fingerprintSha256,
          previousRevokedAfter: graceUntil.toISOString(), notAfter: cert.notAfter.toISOString(),
        },
      });
      this.logger.log(`renewed ${device.deviceId}: ${current.serial} → ${cert.serialHex} (old one revoked after ${graceUntil.toISOString()})`);
      return {
        client_certificate: Buffer.from(cert.chainPem, 'utf8').toString('base64'),
        certificate_expires_at: rfc3339(cert.notAfter),
      };
    });
  }

  /**
   * Revoke certificates superseded by a renewal more than `graceSeconds` ago
   * (revoke-on-supersede). A certificate is superseded when a newer issued
   * certificate exists for the same device. Audited per certificate.
   */
  async revokeSuperseded(manager: EntityManager, tenantId: string, graceSeconds = this.config.certificateSupersedeGraceSeconds): Promise<number> {
    const revoked = returningRows<{ id: string; device_id: string; serial: string }>(await manager.query(
      `UPDATE agent_certificate AS old
          SET status = 'revoked', revoked_at = now(), revocation_reason = 'superseded', updated_at = now()
        WHERE old.tenant_id = $1 AND old.status = 'issued' AND old.revoked_at IS NULL
          AND EXISTS (SELECT 1 FROM agent_certificate n
                       WHERE n.tenant_id = old.tenant_id AND n.device_id = old.device_id
                         AND n.status = 'issued' AND n.revoked_at IS NULL
                         AND n.created_at > old.created_at
                         AND n.created_at <= now() - make_interval(secs => $2::double precision))
        RETURNING old.id, old.device_id, old.serial`,
      [tenantId, graceSeconds],
    ));
    for (const row of revoked) {
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.certificate_revoked', targetType: 'agent_certificate', targetId: row.id,
        payload: { deviceId: row.device_id, serial: row.serial, reason: 'superseded' },
      });
    }
    return revoked.length;
  }

  /** Every ten minutes: revoke-on-supersede for every tenant (RLS forces the walk). */
  @Cron('0 */10 * * * *')
  async revokeSupersededAllTenants(): Promise<void> {
    const tenants: Array<{ id: string }> = await this.dataSource.query('SELECT id FROM tenant');
    for (const tenant of tenants) {
      try {
        await withTenant(this.dataSource, tenant.id, (m) => this.revokeSuperseded(m, tenant.id));
      } catch (err) {
        this.logger.error(`supersede sweep for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }

  /** Issue from the tenant CA, or record the CSR as pending. */
  private async issueOrPend(
    manager: EntityManager, tenantId: string, deviceId: string, spki: Buffer, csrPem: string,
  ): Promise<{ serial: string; notAfter: Date; chainPem: string } | null> {
    const ca = await this.ca.caFor(tenantId);
    if (!ca) {
      await manager.insert(AgentCertificate, manager.create(AgentCertificate, {
        tenantId, deviceId, status: 'pending', csrPem,
        serial: null, fingerprintSha256: null, certificatePem: null, notBefore: null, notAfter: null,
        revokedAt: null, revocationReason: null,
      }));
      return null;
    }
    const cert = await ca.issue(spki, deviceId, tenantId, new Date());
    await manager.insert(AgentCertificate, manager.create(AgentCertificate, {
      tenantId, deviceId, status: 'issued', serial: cert.serialHex, fingerprintSha256: cert.fingerprintSha256,
      certificatePem: cert.pem, csrPem, notBefore: cert.notBefore, notAfter: cert.notAfter,
      revokedAt: null, revocationReason: null,
    }));
    return { serial: cert.serialHex, notAfter: cert.notAfter, chainPem: cert.chainPem };
  }

  private async upsertEndpoint(
    manager: EntityManager, tenantId: string, deviceId: string, hostname: string, platform: string,
    osVersion: string | null, serial: string | null,
  ): Promise<void> {
    let endpoint = await manager.findOne(Endpoint, { where: { tenantId, deviceId } });
    if (!endpoint) {
      endpoint = manager.create(Endpoint, { tenantId, deviceId, hostname, platform, enrollmentStatus: 'enrolled' } as any);
    } else {
      endpoint.hostname = hostname;
      endpoint.platform = platform;
      (endpoint as any).enrollmentStatus = 'enrolled';
    }
    if (osVersion) (endpoint as any).osVersion = osVersion;
    if (serial) (endpoint as any).serial = serial;
    await manager.save(Endpoint, endpoint);
  }

  // ── Operator side ──────────────────────────────────────────────────────

  async createToken(
    manager: EntityManager, tenantId: string, actor: string, label: string | null, ttlHours: number,
  ): Promise<{ id: string; token: string; expires_at: string }> {
    const hours = Number.isFinite(ttlHours) ? ttlHours : 24;
    if (hours <= 0 || hours > this.config.enrolmentTokenMaxTtlHours) {
      throw new BadRequestException(`ttl_hours must be between 1 and ${this.config.enrolmentTokenMaxTtlHours}.`);
    }
    const { token, hash } = generateEnrolmentToken(tenantId);
    const expiresAt = new Date(Date.now() + hours * 3600_000);
    const row = manager.create(AgentEnrolmentToken, {
      tenantId, tokenHash: hash, label: label ? label.slice(0, 200) : null, expiresAt,
      usedAt: null, usedByDeviceId: null, revokedAt: null, createdBy: actor,
    });
    const saved = await manager.save(AgentEnrolmentToken, row);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.enrolment_token_created', targetType: 'agent_enrolment_token', targetId: saved.id,
      payload: { label: saved.label, expiresAt: expiresAt.toISOString() },
    });
    // The plaintext leaves the server exactly once, here.
    return { id: saved.id, token, expires_at: expiresAt.toISOString() };
  }

  async revokeToken(manager: EntityManager, tenantId: string, actor: string, id: string): Promise<void> {
    const res = await manager.update(AgentEnrolmentToken, { id, tenantId, usedAt: IsNull(), revokedAt: IsNull() }, { revokedAt: new Date() });
    if (!res.affected) throw new BadRequestException('Token not found, already used or already revoked.');
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.enrolment_token_revoked', targetType: 'agent_enrolment_token', targetId: id,
    });
  }

  async revokeCertificate(manager: EntityManager, tenantId: string, actor: string, deviceId: string, id: string, reason: string): Promise<void> {
    const res = await manager.update(AgentCertificate, { id, tenantId, deviceId, status: 'issued' },
      { status: 'revoked', revokedAt: new Date(), revocationReason: (reason || 'unspecified').slice(0, 500) });
    if (!res.affected) throw new BadRequestException('Certificate not found or not currently issued.');
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.certificate_revoked', targetType: 'agent_certificate', targetId: id,
      payload: { deviceId, reason },
    });
  }
}
