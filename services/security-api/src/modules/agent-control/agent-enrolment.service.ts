import {
  BadRequestException, ConflictException, ForbiddenException, Inject, Injectable, Logger, NotFoundException, Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { createHash } from 'crypto';
import { DataSource, EntityManager, FindOptionsWhere, IsNull, MoreThan } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCertificate, AgentEnrolmentToken, AgentEnrolmentTokenUse, DeviceAgent, Endpoint } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentAuditService } from './agent-audit.service';
import { AgentDeviceContext, bindTenant, returningRows, rfc3339, withTenant } from './agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import { DeviceCaService } from './keys/device-ca.service';
import { deviceIdFromPublicKey, fromBase64, verifyEd25519, fromHex } from './wire/ed25519';
import { generateEnrolmentToken, hashEnrolmentToken, parseEnrolmentToken } from './wire/tokens';
import {
  CONSUME_TOKEN_SQL, CREATE_TOKEN_SQL, LOCK_USABLE_TOKEN_SQL, PRIOR_USE_SQL, RECORD_USE_SQL, REVOKE_TOKEN_SQL,
  TokenRequestError, parseTokenRequest, tokenStatus,
} from './wire/enrolment-tokens';
import { parseAndVerifyCsr, pemOrDer } from './wire/x509';
import { DEVICE_ID_RE, SignatureInput } from './wire/request-auth';
import { validHostname } from './wire/hostname';
import { normaliseKeyBackend } from './wire/key-backend';

export interface EnrolResponse {
  accepted: boolean;
  message: string;
  tenant_id: string;
  client_certificate: string;
  command_public_key: string;
  certificate_expires_at: string | null;
}

const PLATFORMS = ['windows', 'darwin', 'linux'];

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

/** SR-09: a certificate of this device revoked by an operator (not superseded by renewal). */
export const OPERATOR_REVOKED_CERT_SQL = `SELECT 1 FROM agent_certificate
  WHERE tenant_id = $1 AND device_id = $2 AND status = 'revoked' AND coalesce(revocation_reason, '') <> 'superseded' LIMIT 1`;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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
 * Then, in ONE transaction under the token's tenant: the token is consumed
 * (row locked; a single-use token is burned, a reusable one counts the
 * device against its max_devices — decision 9), the device key is bound, the
 * certificate is issued (or the CSR kept as pending when no CA is
 * configured), the token use is recorded with the device id, and the
 * enrolment is audited. Any failure rolls the whole thing back, so a refused
 * enrolment never consumes the token or a device slot.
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
    @Optional() private readonly agentAudit?: AgentAuditService,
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
      // The parser's reason stays in the log: it describes our ASN.1 code, not the caller's mistake.
      this.logger.warn(`enrolment of ${deviceId}: CSR rejected: ${(err as Error)?.message ?? err}`);
      throw new BadRequestException('csr rejected: not a valid PKCS#10 request self-signed by public_key.');
    }
    if (!csr.publicKey.equals(publicKey)) throw new BadRequestException('csr key does not match public_key.');

    const platform = text(req.platform, 16).toLowerCase();
    if (!PLATFORMS.includes(platform)) throw new BadRequestException(`platform must be one of ${PLATFORMS.join(', ')}.`);
    // SR-20: stored, logged and shown in the console: host-name characters only.
    if (!validHostname(req.hostname)) {
      throw new BadRequestException('hostname is required: letters, digits, \'-\', \'_\' and \'.\' only, at most 253 characters.');
    }
    const hostname: string = req.hostname;

    const claim = parseEnrolmentToken(req.enrolment_token);
    if (!claim) throw new ForbiddenException(REFUSED);
    const tenantId = claim.tenantId;

    const publicKeyHex = publicKey.toString('hex');
    const csrPem = toPem(pemOrDer(csrBytes, 'CERTIFICATE REQUEST'), 'CERTIFICATE REQUEST');

    try {
      return await this.enrolInTenant(tenantId, deviceId, req, publicKeyHex, hostname, platform, csr, csrPem);
    } catch (err) {
      if (err instanceof ForbiddenException || err instanceof ConflictException) {
        // The transaction rolled back, so the refusal is audited on its own
        // (throttled: the tenant id comes from an unauthenticated token).
        const r = err.getResponse() as { title?: string; detail?: string } | string;
        void this.agentAudit?.recordThrottled(tenantId, `enrol|${deviceId}`, {
          actor: `device:${deviceId}`, action: 'agent.enrolment_refused', targetType: 'device_agent', targetId: deviceId,
          payload: { reason: typeof r === 'string' ? r : (r?.title ?? 'refused'), hostname, platform, status: err.getStatus() },
        });
      }
      throw err;
    }
  }

  private enrolInTenant(
    tenantId: string, deviceId: string, req: Record<string, any>, publicKeyHex: string, hostname: string, platform: string,
    csr: ReturnType<typeof parseAndVerifyCsr>, csrPem: string,
  ): Promise<EnrolResponse> {
    return this.dataSource.transaction(async (manager) => {
      await bindTenant(manager, tenantId);

      // The tenant's key as of now (SR-22: the rotation's new key from
      // not_before on). Resolved first, so no key means nothing is spent.
      let commandPublicKey: Buffer;
      try {
        commandPublicKey = (await this.keys.tenantSigner(manager, tenantId)).publicKeyBytes();
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) {
          this.logger.error(`enrolment of ${deviceId} refused: ${err.message}`);
          throw new ServiceUnavailableException('The control plane has no command key; enrolment is refused until one is configured.');
        }
        throw err;
      }

      // SR-09: a revoked device, or one with a certificate an operator
      // revoked (anything but renewal's 'superseded'), never comes back with
      // the same key — not with a reusable fleet token, not with a new one.
      // Checked before the token is touched, so it spends nothing.
      const prior = await manager.findOne(DeviceAgent, { where: { tenantId, deviceId } });
      if (prior?.status === 'revoked') throw new ForbiddenException(REFUSED);
      const revokedCert = await manager.query(OPERATOR_REVOKED_CERT_SQL, [tenantId, deviceId]);
      if (revokedCert?.length) throw new ForbiddenException(REFUSED);

      const token = await this.consumeToken(manager, tenantId, hashEnrolmentToken(req.enrolment_token), deviceId);
      if (!token) throw new ForbiddenException(REFUSED);

      let agent = await manager.findOne(DeviceAgent, { where: { tenantId, deviceId } });
      if (agent && agent.publicKey.toLowerCase() !== publicKeyHex) {
        // The device id is derived from the key, so this cannot be a rename.
        throw new ForbiddenException({
          type: 'https://securityiq/errors/key-mismatch', title: 'Device key mismatch', status: 403,
          detail: `Device ${deviceId} is already enrolled with a different public key.`,
        });
      }
      if (agent?.status === 'revoked') throw new ForbiddenException(REFUSED);

      // Unknown values are stored as 'software' (wire/key-backend.ts; DPAPI machine = 5).
      const keyBackend = normaliseKeyBackend(req.key_backend);
      if (!agent) {
        agent = manager.create(DeviceAgent, {
          tenantId, deviceId, publicKey: publicKeyHex, hostname, platform,
          agentVersion: text(req.agent_version, 64) || 'unknown',
          keyBackend, enrolledAt: new Date(), status: 'active', deviceGroup: token.deviceGroup ?? null,
        });
      } else {
        agent.hostname = hostname;
        // The token's group is the operator's latest intent for the device.
        agent.deviceGroup = token.deviceGroup ?? null;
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

      // SR-22: the device's command key is the one it pins now; clears any re-enrolment flag.
      await this.keys.recordEnrolledKey(manager, tenantId, deviceId, commandPublicKey);

      // Every use of a token, with the device id (decision 9). Append-only.
      await manager.query(RECORD_USE_SQL, [
        tenantId, token.id, deviceId, token.deviceGroup, hostname, platform, token.reenrolment,
        createHash('sha256').update(commandPublicKey).digest('hex'),
      ]);
      await this.audit.append(manager, {
        tenantId, actor: `device:${deviceId}`, action: 'agent.enrolled',
        targetType: 'device_agent', targetId: deviceId,
        payload: {
          via: 'agent-control', hostname, platform, keyBackend, tokenId: token.id, tokenKind: token.kind,
          deviceGroup: token.deviceGroup, reenrolment: token.reenrolment,
          tokenUses: token.useCount, tokenMaxDevices: token.maxDevices,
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
   * Consume an enrolment token for `deviceId` inside the enrolment
   * transaction (decision 9). The usable row is locked FOR UPDATE, so
   * concurrent enrolments with the same token run one after another; the
   * counter then moves by a conditional UPDATE that cannot pass max_devices
   * (and the table CHECK refuses it as a last line). A device that already
   * enrolled with this reusable token re-enrols without taking a new slot.
   * Returns null for every refusal: unknown, revoked, expired, spent or full.
   */
  async consumeToken(manager: EntityManager, tenantId: string, tokenHash: string, deviceId: string): Promise<{
    id: string; kind: string; deviceGroup: string | null; useCount: number; maxDevices: number | null; reenrolment: boolean;
  } | null> {
    const [row] = await manager.query(LOCK_USABLE_TOKEN_SQL, [tenantId, tokenHash]);
    if (!row) return null;
    const reenrolment = row.kind === 'reusable'
      && (await manager.query(PRIOR_USE_SQL, [tenantId, row.id, deviceId])).length > 0;
    const consumed = returningRows<{ id: string; kind: string; device_group: string | null; use_count: number; max_devices: number | null }>(
      await manager.query(CONSUME_TOKEN_SQL, [tenantId, row.id, deviceId, reenrolment ? 0 : 1]),
    );
    if (consumed.length !== 1) {
      this.logger.warn(`enrolment of ${deviceId} refused: token ${row.id} has no device slot left (${row.use_count}/${row.max_devices})`);
      return null;
    }
    const c = consumed[0];
    return {
      id: c.id, kind: c.kind, deviceGroup: c.device_group, useCount: Number(c.use_count),
      maxDevices: c.max_devices === null ? null : Number(c.max_devices), reenrolment,
    };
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
      // The parser's reason stays in the log: it describes our ASN.1 code, not the caller's mistake.
      this.logger.warn(`renewal of ${device.deviceId}: CSR rejected: ${(err as Error)?.message ?? err}`);
      throw new BadRequestException('csr rejected: not a valid self-signed PKCS#10 request.');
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

      const liveWhere: FindOptionsWhere<AgentCertificate> = { tenantId: device.tenantId, deviceId: device.deviceId, status: 'issued', revokedAt: IsNull(), notAfter: MoreThan(now) };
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

  /**
   * Create an enrolment token (decision 9). The plaintext leaves the server
   * exactly once, in this response; only its SHA-256 is stored. Expiry is
   * mandatory (default 30 days, at most 90; longer is refused) and computed
   * from the database clock, which the table CHECK also uses.
   */
  async createToken(manager: EntityManager, tenantId: string, actor: string, body: unknown): Promise<{
    id: string; token: string; kind: string; device_group: string | null; max_devices: number | null; expires_at: string;
  }> {
    let req: ReturnType<typeof parseTokenRequest>;
    try {
      req = parseTokenRequest(body, this.config.enrolmentTokenMaxTtlHours);
    } catch (err) {
      if (err instanceof TokenRequestError) throw new BadRequestException(err.message);
      throw err;
    }
    const { token, hash } = generateEnrolmentToken(tenantId);
    const [row] = returningRows<{ id: string; expires_at: Date | string }>(await manager.query(CREATE_TOKEN_SQL, [
      tenantId, req.kind, hash, req.label, req.deviceGroup, req.maxDevices, req.ttlHours, actor,
    ]));
    const expiresAt = new Date(row.expires_at);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.enrolment_token_created', targetType: 'agent_enrolment_token', targetId: row.id,
      payload: { kind: req.kind, label: req.label, deviceGroup: req.deviceGroup, maxDevices: req.maxDevices, expiresAt: expiresAt.toISOString() },
    });
    return {
      id: row.id, token, kind: req.kind, device_group: req.deviceGroup, max_devices: req.maxDevices,
      expires_at: expiresAt.toISOString(),
    };
  }

  /** Tokens of the tenant, newest first. Never the token, never its hash. */
  async listTokens(manager: EntityManager, tenantId: string, opts: { includeInactive?: boolean; limit?: number } = {}) {
    const rows = await manager.find(AgentEnrolmentToken, {
      where: { tenantId }, order: { createdAt: 'DESC' }, take: Math.min(Math.max(opts.limit ?? 200, 1), 1000),
    });
    const now = new Date();
    return rows
      .map((t) => ({
        id: t.id, kind: t.kind ?? 'single_use', label: t.label, device_group: t.deviceGroup ?? null,
        max_devices: t.maxDevices ?? null, use_count: t.useCount ?? 0,
        status: tokenStatus({ kind: t.kind ?? 'single_use', revokedAt: t.revokedAt, usedAt: t.usedAt,
          expiresAt: new Date(t.expiresAt), maxDevices: t.maxDevices ?? null, useCount: t.useCount ?? 0 }, now),
        expires_at: t.expiresAt, created_by: t.createdBy, created_at: t.createdAt,
        last_used_at: t.lastUsedAt ?? t.usedAt ?? null, revoked_at: t.revokedAt, revoked_by: t.revokedBy ?? null,
      }))
      .filter((t) => opts.includeInactive || t.status === 'active');
  }

  /** Every device that enrolled with a token (for review after a leak). */
  async listTokenUses(manager: EntityManager, tenantId: string, tokenId: string) {
    if (!UUID_RE.test(tokenId)) return [];
    const uses = await manager.find(AgentEnrolmentTokenUse, {
      where: { tenantId, tokenId }, order: { usedAt: 'DESC' }, take: 5000,
    });
    return uses.map((u) => ({
      device_id: u.deviceId, device_group: u.deviceGroup, hostname: u.hostname, platform: u.platform,
      reenrolment: u.reenrolment, command_key_sha256: u.commandKeySha256, used_at: u.usedAt,
    }));
  }

  /** Revoke a token: no further enrolments. Devices already enrolled stay enrolled. */
  async revokeToken(manager: EntityManager, tenantId: string, actor: string, id: string): Promise<void> {
    if (!UUID_RE.test(id)) throw new BadRequestException('Token not found, already used or already revoked.');
    const rows = returningRows<{ id: string; kind: string; use_count: number }>(await manager.query(REVOKE_TOKEN_SQL, [tenantId, id, actor]));
    if (rows.length !== 1) throw new BadRequestException('Token not found, already used or already revoked.');
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.enrolment_token_revoked', targetType: 'agent_enrolment_token', targetId: id,
      payload: { kind: rows[0].kind, devicesEnrolled: Number(rows[0].use_count) },
    });
  }

  /**
   * SR-09: revoke a device. Its agent row becomes `revoked` (the request
   * guard then refuses every call), every live certificate is revoked, and
   * enrolment refuses the device's key from now on with any token. The
   * device's tenant route stays on purpose (the app cannot delete it, and it
   * keeps the key from being enrolled into another tenant). Audited.
   */
  async revokeDevice(manager: EntityManager, tenantId: string, actor: string, deviceId: string, reason: string): Promise<{ certificates: number }> {
    const why = (reason || 'unspecified').slice(0, 500);
    const res = await manager.update(DeviceAgent, { tenantId, deviceId }, { status: 'revoked' });
    if (!res.affected) throw new NotFoundException(`Device ${String(deviceId).slice(0, 32)} has no enrolled agent.`);
    const certs = await manager.update(AgentCertificate, { tenantId, deviceId, status: 'issued' },
      { status: 'revoked', revokedAt: new Date(), revocationReason: `device revoked: ${why}`.slice(0, 500) });
    const pending = await manager.update(AgentCertificate, { tenantId, deviceId, status: 'pending' },
      { status: 'revoked', revokedAt: new Date(), revocationReason: `device revoked: ${why}`.slice(0, 500) });
    const certificates = (certs.affected ?? 0) + (pending.affected ?? 0);
    // The inventory row stops showing the device as enrolled. A re-enrolment
    // of the same machine has a new key, so a new device id and endpoint row.
    await manager.update(Endpoint, { tenantId, deviceId }, { enrollmentStatus: 'revoked' } as any);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.device_revoked', targetType: 'device_agent', targetId: deviceId,
      payload: { reason: why, certificatesRevoked: certificates },
    });
    this.logger.warn(`device ${deviceId} (tenant ${tenantId}) revoked by ${actor}: ${certificates} certificate(s) revoked`);
    return { certificates };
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
