import {
  CanActivate, ExecutionContext, HttpException, Inject, Injectable, Logger, SetMetadata, UnauthorizedException,
  createParamDecorator,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, IsNull, MoreThan } from 'typeorm';
import { AgentCertificate, DeviceAgent } from '../../entities';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentRateClass, AgentRateLimitService } from './agent-rate-limit.service';
import { AgentDeviceContext, tenantForDevice, withTenant } from './agent-tenancy';
import { RawBodyError, readBoundedBody } from './wire/raw-body';
import { SignatureInput, precheckSignature, presentedKeyIsEnrolled, resolveClientCert, verifyRequestSignature } from './wire/request-auth';

export const AGENT_RATE_CLASS_KEY = 'securityiq:agent-rate-class';
/** Which per-device rate bucket a handler draws from. */
export const AgentRate = (cls: AgentRateClass) => SetMetadata(AGENT_RATE_CLASS_KEY, cls);

export const AGENT_RAW_BODY_KEY = 'securityiq:agent-raw-body';
/**
 * The route takes a raw (non-JSON) body whose request signature covers the
 * raw bytes (artefact upload chunks). The guard reads at most `maxBytes`
 * into `req.rawBody` once the device, its enrolled key and its client
 * certificate check out, then verifies the signature over exactly those
 * bytes. Routes without this marker never have a raw body read for them, so
 * a non-JSON body there has no rawBody and is refused (401).
 */
export const AgentRawBody = (maxBytes: number) => SetMetadata(AGENT_RAW_BODY_KEY, maxBytes);

/** The authenticated device, set by AgentRequestGuard. */
export const AgentDevice = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AgentDeviceContext => ctx.switchToHttp().getRequest().agentDevice,
);

/** Collect the signature inputs from an Express request. */
export function signatureInput(req: any): SignatureInput {
  return {
    method: req.method,
    pathWithQuery: req.originalUrl ?? req.url,
    rawBody: Buffer.isBuffer(req.rawBody) ? req.rawBody : undefined,
    headerDevice: req.headers['x-securityiq-device'],
    headerPublicKey: req.headers['x-securityiq-publickey'],
    headerSignature: req.headers['x-securityiq-signature'],
  };
}

/** Fingerprint of a verified peer certificate when Node terminates TLS itself. */
export function socketFingerprint(req: any): string | undefined {
  const socket = req.socket;
  if (!socket || typeof socket.getPeerCertificate !== 'function' || !socket.authorized) return undefined;
  const cert = socket.getPeerCertificate();
  return cert?.fingerprint256 || undefined;
}

/**
 * Authenticates every agent call after enrolment (docs/agent/WIRE.md):
 * request signature with the ENROLLED key, plus the client certificate when
 * one is presented or required. Any failure is a bare 401; the reason goes to
 * the server log with the request id, never to the caller.
 *
 * Routes using this guard are also `@Public()` for the user-capability guard:
 * a device is not a user, and it authenticates here instead.
 */
@Injectable()
export class AgentRequestGuard implements CanActivate {
  private readonly logger = new Logger('agent-auth');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly limits: AgentRateLimitService,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const req = ctx.switchToHttp().getRequest();
    const input = signatureInput(req);

    const pre = precheckSignature(input);
    if (!pre.ok) return this.deny(req, pre.reason);
    const deviceId = pre.deviceId as string;

    const cls = this.reflector.getAllAndOverride<AgentRateClass>(AGENT_RATE_CLASS_KEY, [ctx.getHandler(), ctx.getClass()]) ?? 'other';
    this.limits.consume(cls, deviceId, ctx.switchToHttp().getResponse());

    const cert = resolveClientCert({
      remoteAddress: req.socket?.remoteAddress,
      forwardedFingerprint: req.headers['x-client-cert-sha256'],
      socketFingerprint: socketFingerprint(req),
      trustedProxies: this.config.trustedProxies,
      required: this.config.requireClientCert,
    });
    if (!cert.ok) return this.deny(req, cert.reason, deviceId);

    const tenantId = await tenantForDevice(this.dataSource, deviceId);
    if (!tenantId) return this.deny(req, 'device has no tenant route (not enrolled through agent-control)', deviceId);

    // Device, enrolled key and certificate first; the signature itself is
    // checked after any raw body is read, outside the transaction, so a slow
    // upload never holds a database connection.
    const verdict = await withTenant(this.dataSource, tenantId, async (manager) => {
      const agent = await manager.findOne(DeviceAgent, { where: { tenantId, deviceId } });
      if (!agent || agent.status === 'revoked') return { ok: false, reason: 'device is not enrolled or is revoked' } as const;
      if (!presentedKeyIsEnrolled(input, agent.publicKey)) return { ok: false, reason: 'public key does not match the enrolled key' } as const;
      if (cert.fingerprint) {
        const live = await manager.findOne(AgentCertificate, {
          where: {
            tenantId, deviceId, fingerprintSha256: cert.fingerprint, status: 'issued',
            revokedAt: IsNull(), notAfter: MoreThan(new Date()),
          },
        });
        if (!live) return { ok: false, reason: 'client certificate is unknown, revoked, expired or not this device\'s' } as const;
      }
      return { ok: true, platform: agent.platform, publicKey: agent.publicKey } as const;
    });
    if (!verdict.ok) return this.deny(req, verdict.reason, deviceId);

    const rawMax = this.reflector.getAllAndOverride<number>(AGENT_RAW_BODY_KEY, [ctx.getHandler(), ctx.getClass()]);
    if (rawMax && !Buffer.isBuffer(req.rawBody) && req.method !== 'GET' && req.method !== 'HEAD') {
      try {
        req.rawBody = await readBoundedBody(req, rawMax);
      } catch (err) {
        if (err instanceof RawBodyError) {
          this.logger.warn(`${err.status} ${req.method} ${req.originalUrl} request=${req.id ?? '-'} device=${deviceId}: ${err.message}`);
          throw new HttpException({ type: 'https://securityiq/errors/agent-body', title: err.message, status: err.status }, err.status);
        }
        throw err;
      }
      input.rawBody = req.rawBody;
    }
    const sig = verifyRequestSignature(input, verdict.publicKey);
    if (!sig.ok) return this.deny(req, sig.reason, deviceId);

    const device: AgentDeviceContext = {
      tenantId, deviceId, platform: verdict.platform, certificateFingerprint: cert.fingerprint,
    };
    req.agentDevice = device;
    return true;
  }

  private deny(req: any, reason: string, deviceId?: string): never {
    this.logger.warn(`401 ${req.method} ${req.originalUrl} request=${req.id ?? '-'} device=${deviceId ?? '-'}: ${reason}`);
    throw new UnauthorizedException({ type: 'https://securityiq/errors/agent-unauthorized', title: 'Unauthorized', status: 401 });
  }
}
