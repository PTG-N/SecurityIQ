import {
  Body, Controller, ForbiddenException, Get, HttpCode, Inject, Logger, NotFoundException, Optional, Param, Post, Query, Req, Res,
  ServiceUnavailableException, UnsupportedMediaTypeException, UseGuards,
} from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { Response } from 'express';
import { Public } from '../../common/auth/capabilities.guard';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { AgentEventsService } from './agent-events.service';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { AgentArtefactUploadService } from './agent-artefact-upload.service';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRawBody, AgentRequestGuard, signatureInput } from './agent-request.guard';
import { AgentPostureService } from './agent-posture.service';
import { AgentSoftwareCatalogService } from './agent-software-catalog.service';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { releaseToServe } from './artifacts/artifact-release';
import { isPushedKind } from './artifacts/artifact-ref';
import { parseSoftwareManifest } from './wire/software-manifest';
import { POSTURE_MAX_BYTES } from './wire/posture';
import { MAX_BATCH_BYTES } from './wire/events';
import { PipelineUnavailableError } from '../event-store/ingest-publisher';

/** JSON bodies of session polls (heartbeat + up to 200 command results): the documented 5 MiB. */
const AGENT_JSON_BYTES = 5 * 1024 * 1024;
/** renew (a CSR) and artefact complete (four fields). */
const AGENT_SMALL_JSON_BYTES = 64 * 1024;
import { AgentSessionService } from './agent-session.service';
import { AgentDeviceContext } from './agent-tenancy';
import { ArtifactStore, artifactToSign, parseArtifactRef, prepareSoftwarePackage, sendSoftwarePackage } from './artifacts/artifact-store';
import { CommandKeyService, CommandKeyUnavailableError, CommandSigner, DeviceKeyRefusedError } from './keys/command-key.service';
import { ARTEFACT_CHUNK_BYTES } from './wire/artefact-upload';
import { clientAddress } from './wire/request-auth';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentAuditService } from './agent-audit.service';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';

/**
 * Agent-facing endpoints of the v1 wire protocol (docs/agent/WIRE.md).
 *
 * `@Public()` opts these out of the USER capability guard only: a device is
 * not a user. Every route except `enrol` is then authenticated by
 * AgentRequestGuard (request signature with the enrolled key + client
 * certificate), and enrol by its single-use token and CSR proof of possession.
 *
 * Bodies are typed `unknown` on purpose: the global ValidationPipe skips
 * them, and the services validate the proto-JSON shapes themselves.
 */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control')
export class AgentControlController {
  private readonly logger = new Logger('agent-control');

  constructor(
    private readonly enrolment: AgentEnrolmentService,
    private readonly sessions: AgentSessionService,
    private readonly events: AgentEventsService,
    private readonly artifacts: ArtifactStore,
    private readonly keys: CommandKeyService,
    private readonly limits: AgentRateLimitService,
    private readonly uploads: AgentArtefactUploadService,
    @Optional() @Inject(AGENT_CONTROL_CONFIG) private readonly config?: AgentControlConfig,
    @Optional() private readonly settings?: AgentTenantSettingsService,
    @Optional() private readonly agentAudit?: AgentAuditService,
    @Optional() private readonly postureService?: AgentPostureService,
    @Optional() private readonly catalog?: AgentSoftwareCatalogService,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
  ) {}

  @Post('enrol')
  @HttpCode(200)
  enrol(@Body() body: unknown, @Req() req: any, @Res({ passthrough: true }) res: Response) {
    // Per client address; behind the trusted TLS proxy that is the
    // X-Forwarded-For client, not the proxy (one bucket for the whole fleet).
    this.limits.consume('enrol', clientAddress(req.socket?.remoteAddress, req.headers?.['x-forwarded-for'], this.config?.trustedProxies ?? []), res);
    return this.enrolment.enrol(body, signatureInput(req));
  }

  @Post('renew')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(AGENT_SMALL_JSON_BYTES)
  renew(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.enrolment.renew(device, body);
  }

  @Post('session')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('session')
  @AgentJsonBody(AGENT_JSON_BYTES)
  session(
    @AgentDevice() device: AgentDeviceContext,
    @Body() body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    // Stop holding the poll if the agent goes away. (The REQUEST's 'close'
    // fires as soon as the body is read on modern Node; the response's fires
    // on disconnect, and before `writableFinished` that means aborted.)
    const abort = new AbortController();
    res.on?.('close', () => { if (!res.writableFinished) abort.abort(); });
    return this.sessions.poll(device, body, abort.signal);
  }

  @Post('events')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('events')
  @AgentJsonBody(MAX_BATCH_BYTES)
  async upload(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown, @Req() req: any, @Res({ passthrough: true }) res: Response) {
    const size = Buffer.isBuffer(req.rawBody) ? req.rawBody.length : Number(req.headers['content-length'] ?? 0);
    try {
      return await this.events.upload(device, body, size);
    } catch (err) {
      // Event pipeline unavailable (EVENT-PIPELINE.md section 3): the agent
      // keeps the batch in its spool and re-sends it after Retry-After.
      if (err instanceof PipelineUnavailableError) res.setHeader?.('Retry-After', '5');
      throw err;
    }
  }

  @Get('artifacts/:kind/:version')
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  async artifact(
    @AgentDevice() device: AgentDeviceContext,
    @Param('kind') kind: string,
    @Param('version') version: string,
    @Query('platform') platform: string,
    @Query('arch') arch: string,
    @Res() res: Response,
  ) {
    const ref = parseArtifactRef(kind, version, platform, arch);
    if (!ref) throw new NotFoundException('No such artefact.');
    if (ref.kind === 'ARTIFACT_KIND_SOFTWARE_PACKAGE') {
      // Streamed from storage with Content-Length and NO signature: the agent
      // checks size and SHA-256 against the signed manifest (WIRE.md
      // "Software packages"). Served only when they match the manifest here
      // too; no command-key call per download.
      const pkg = await prepareSoftwarePackage(this.artifacts, ref);
      if ('refused' in pkg) {
        this.logger.warn(`artefact ${ref.kind}/${ref.version} (${ref.platform}-${ref.arch}) for ${device.deviceId} not served: ${pkg.refused}`);
        throw new NotFoundException('No such artefact.');
      }
      // SR-08: only a package the device's own tenant published, with exactly those bytes.
      if (this.catalog && !(await this.catalog.visibleToTenant(device.tenantId, ref.version, ref.platform, ref.arch, pkg.manifest.sha256))) {
        pkg.opened.stream.destroy();
        this.logger.warn(`software package ${ref.version} for ${device.deviceId} not served: not published by tenant ${device.tenantId}`);
        throw new NotFoundException('No such artefact.');
      }
      // The device tenant's max_software_package_bytes, when lower than the server's.
      const cap = this.settings ? (await this.settings.limitsForTenant(device.tenantId)).softwarePackageMaxBytes : undefined;
      if (cap !== undefined && pkg.opened.size > cap) {
        pkg.opened.stream.destroy();
        this.logger.warn(`software package ${ref.version} (${pkg.opened.size} bytes) for ${device.deviceId} not served: over the tenant's ${cap}-byte limit`);
        throw new NotFoundException('No such artefact.');
      }
      // Audited before the first byte (low volume: one download per approved install).
      await this.agentAudit?.record(device.tenantId, {
        actor: `device:${device.deviceId}`, action: 'agent.software_package_downloaded', targetType: 'software_package',
        targetId: `${ref.version}/${ref.platform}-${ref.arch}`,
        payload: { sha256: pkg.opened.sha256, size: pkg.opened.size, deviceId: device.deviceId },
      });
      try {
        await sendSoftwarePackage(res, pkg.opened);
      } catch (err) {
        // Headers are sent; the response is destroyed and the agent discards the short body.
        this.logger.warn(`software package ${ref.version} to ${device.deviceId} aborted: ${(err as Error)?.message ?? err}`);
      }
      return;
    }
    let bytes: Buffer | null;
    let prepared: { toSign: Buffer } | { refused: string };
    if (this.releases && isPushedKind(ref.kind)) {
      // SR-07/SR-08: a pushed kind only from the device tenant's own
      // releases (its storage prefix, its registry rows, the same SHA-256).
      const served = await releaseToServe(this.artifacts, await this.releases.buildsOfVersion(device.tenantId, ref.kind, ref.version), device.tenantId, ref);
      bytes = 'refused' in served ? null : served.bytes;
      prepared = served;
    } else {
      bytes = await this.artifacts.get(ref);
      if (!bytes) throw new NotFoundException('No such artefact.');
      // Software manifests are signed over their domain-separated signing
      // bytes; every other kind over artifactSigningBytes (decision 4, SR-07).
      prepared = await artifactToSign(this.artifacts, ref, bytes);
    }
    if ('refused' in prepared || !bytes) {
      this.logger.warn(`artefact ${ref.kind}/${ref.version} (${ref.platform}-${ref.arch}) for ${device.deviceId} not served: ${'refused' in prepared ? prepared.refused : 'missing'}`);
      throw new NotFoundException('No such artefact.');
    }
    if (ref.kind === 'ARTIFACT_KIND_SOFTWARE_MANIFEST' && this.catalog) {
      // SR-08: a manifest only for a package this tenant published (same SHA-256).
      const m = parseSoftwareManifest(bytes, { id: ref.version, platform: ref.platform, arch: ref.arch,
        maxPackageBytes: this.artifacts.maxBytes('ARTIFACT_KIND_SOFTWARE_PACKAGE') }).manifest;
      if (!m || !(await this.catalog.visibleToTenant(device.tenantId, ref.version, ref.platform, ref.arch, m.sha256))) {
        this.logger.warn(`software manifest ${ref.version} for ${device.deviceId} not served: not published by tenant ${device.tenantId}`);
        throw new NotFoundException('No such artefact.');
      }
    }
    // Fails closed (503) if no command key: an unsigned artefact is useless
    // to the agent, which refuses it, so it is never sent.
    // SR-22: signed with THIS device's key (old or new during a rotation);
    // a device that must re-enrol gets nothing it could not verify anyway.
    let signer: CommandSigner;
    try {
      signer = (await this.keys.signerForDeviceTx(device.tenantId, device.deviceId)).signer;
    } catch (err) {
      if (err instanceof DeviceKeyRefusedError) {
        this.logger.warn(`artefact ${ref.kind}/${ref.version} for ${device.deviceId} not served: ${err.message}`);
        throw new ForbiddenException('This device must re-enrol: its command key was retired.');
      }
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException('Artefacts cannot be signed: no command key.');
      throw err;
    }
    const signature = (await signer.sign(prepared.toSign)).toString('base64');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-SecurityIQ-Artifact-Signature', signature);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).end(bytes);
  }

  // ── Posture reports (SR-01; WIRE.md "Posture reports") ──────────────────

  /**
   * Full posture reports, authenticated like every agent call (signature
   * with the enrolled key + live client certificate). Body `{device_id,
   * reports}` as the v1 path took it; written for the AUTHENTICATED device
   * in its own tenant, audited. Size-limited before parsing (5 MiB).
   */
  @Post('posture')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('events')
  @AgentJsonBody(POSTURE_MAX_BYTES)
  posture(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    if (!this.postureService) throw new ServiceUnavailableException('Posture reports are not available.');
    return this.postureService.report(device, body);
  }

  // ── Artefact upload (WIRE.md "Artefact upload") ──────────────────────────

  /**
   * One chunk, raw `application/octet-stream`. The guard reads at most one
   * chunk (4 MiB) and verifies the request signature over exactly those
   * bytes; the chunk goes straight to the upload store. The whole bundle is
   * never in memory.
   */
  @Post('artefact-uploads/:commandId/chunks/:index')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('artefact')
  @AgentRawBody(ARTEFACT_CHUNK_BYTES)
  uploadChunk(
    @AgentDevice() device: AgentDeviceContext,
    @Param('commandId') commandId: string,
    @Param('index') index: string,
    @Req() req: any,
  ) {
    const type = String(req.headers?.['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/octet-stream') throw new UnsupportedMediaTypeException('Send the chunk as Content-Type: application/octet-stream.');
    return this.uploads.chunk(device, commandId, index, req.headers ?? {}, req.rawBody as Buffer);
  }

  @Get('artefact-uploads/:commandId')
  @UseGuards(AgentRequestGuard)
  @AgentRate('artefact')
  uploadStatus(@AgentDevice() device: AgentDeviceContext, @Param('commandId') commandId: string) {
    return this.uploads.status(device, commandId);
  }

  @Post('artefact-uploads/:commandId/complete')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('artefact')
  @AgentJsonBody(AGENT_SMALL_JSON_BYTES)
  completeUpload(@AgentDevice() device: AgentDeviceContext, @Param('commandId') commandId: string, @Body() body: unknown) {
    return this.uploads.complete(device, commandId, body);
  }
}
