import { Body, Controller, Get, HttpCode, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ContainersService } from './containers/containers.service';
import { CancelDto, ContainerScanDto, PerEndpointScanDto, SyncDto, ValidationSlaDto } from './dto';
import { ExposureService } from './exposure.service';
import { ScansService } from './scans.service';

/**
 * Scan requests, per-endpoint scans, web scans, container image scans,
 * software-CVE feeds and the validation SLA (decision 15). Mounted beside
 * the existing /api/v1/vulnerability routes (list, summary, exposure, score).
 */
@ApiTags('vulnerability')
@Controller('api/v1/vulnerability')
export class VulnScansController {
  constructor(
    private readonly ctx: TenantContext, private readonly scans: ScansService, private readonly containers: ContainersService,
    private readonly exposure: ExposureService,
  ) {}

  // ── Scan requests (network-scan jobs) ─────────────────────────────────────

  @Get('scans')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scan requests with stage and completeness, newest first' })
  list(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.scans.list(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Post('scans')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Request a scan of approved targets; a second person starts it' })
  request(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.request(this.ctx.manager, p, body ?? {});
  }

  @Post('scans/per-endpoint')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Request one scan of the scan targets of the given devices; devices without a target are listed' })
  perEndpoint(@CurrentUser() p: Principal, @Body() body: PerEndpointScanDto) {
    return this.scans.perEndpoint(this.ctx.manager, p, (body ?? {}) as unknown as Record<string, unknown>);
  }

  @Get('scans/:requestKey')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scan report: request, hosts and findings' })
  report(@CurrentUser() p: Principal, @Param('requestKey') key: string) {
    return this.scans.report(this.ctx.manager, p.tenantId, key);
  }

  @Post('scans/:requestKey/start')
  @HttpCode(200)
  @Requires('response:approve')
  @ApiOperation({ summary: 'Start (approve) a requested scan: a different person than the requester' })
  start(@CurrentUser() p: Principal, @Param('requestKey') key: string, @Body() body: Record<string, unknown>) {
    return this.scans.start(this.ctx.manager, p, key, body ?? {});
  }

  @Post('scans/:requestKey/poll')
  @HttpCode(200)
  @Requires('risk:read')
  @ApiOperation({ summary: 'Progress of a scan and the findings ingested so far' })
  poll(@CurrentUser() p: Principal, @Param('requestKey') key: string) {
    return this.scans.poll(this.ctx.manager, p.tenantId, key);
  }

  @Post('scans/:requestKey/cancel')
  @HttpCode(200)
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Cancel a scan not yet sent to its scanner' })
  cancel(@CurrentUser() p: Principal, @Param('requestKey') key: string, @Body() body: CancelDto) {
    return this.scans.cancel(this.ctx.manager, p, key, (body ?? {}) as Record<string, unknown>);
  }

  // ── Web scans (network scanner, web profile) ──────────────────────────────

  @Get('web-scans')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Web scans (profile web)' })
  webScans(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.scans.list(this.ctx.manager, p.tenantId, { ...(q ?? {}), profile: 'web' });
  }

  @Post('web-scans')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Request a non-destructive HTTP(S) scan of approved targets (GET only, fixed paths); a second person starts it' })
  webScan(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.request(this.ctx.manager, p, body ?? {}, 'web');
  }

  // ── Container images (agent) ──────────────────────────────────────────────

  @Get('container-images/images/:deviceId')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Container images the agent found on a Linux host, with their package database and open findings' })
  images(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) {
    return this.containers.images(this.ctx.manager, p.tenantId, deviceId);
  }

  @Get('container-images/scans')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Container image scans, newest first' })
  containerScans(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.containers.listScans(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Post('container-images/scans')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Scan the container images of one enrolled Linux host (read-only agent command)' })
  containerScan(@CurrentUser() p: Principal, @Body() body: ContainerScanDto) {
    return this.containers.requestScan(this.ctx.manager, p, (body ?? {}) as unknown as Record<string, unknown>);
  }

  @Get('container-images/scans/:requestKey')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One container image scan: images and findings' })
  containerScanDetail(@CurrentUser() p: Principal, @Param('requestKey') key: string) {
    return this.containers.getScan(this.ctx.manager, p.tenantId, key);
  }

  @Post('container-images/scans/:requestKey/cancel')
  @HttpCode(200)
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Cancel a container image scan; later results are discarded' })
  containerCancel(@CurrentUser() p: Principal, @Param('requestKey') key: string, @Body() body: CancelDto) {
    return this.containers.cancelScan(this.ctx.manager, p, key, (body ?? {}) as Record<string, unknown>);
  }

  // ── Software CVE feeds ────────────────────────────────────────────────────

  @Get('software-cve')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Feed status (OSV, NVD, MSRC, CISA KEV, EPSS) and agent inventory coverage' })
  feeds(@CurrentUser() p: Principal) {
    return this.exposure.feeds(this.ctx.manager, p.tenantId);
  }

  @Post('software-cve/sync')
  @HttpCode(202)
  @Requires('config:write')
  @ApiOperation({ summary: 'Import the feeds (online, or an offline bundle); progress in GET software-cve' })
  sync(@CurrentUser() p: Principal, @Body() body: SyncDto) {
    return this.exposure.sync(this.ctx.manager, p, (body ?? {}) as Record<string, unknown>);
  }

  // ── Validation SLA ────────────────────────────────────────────────────────

  @Get('validation-sla')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Remediation-validation SLA by severity, and where each fixed claim stands' })
  sla(@CurrentUser() p: Principal) {
    return this.exposure.sla(this.ctx.manager, p.tenantId);
  }

  @Put('validation-sla')
  @Requires('config:write')
  @ApiOperation({ summary: 'Set the remediation-validation SLA (hours per severity); audited' })
  setSla(@CurrentUser() p: Principal, @Body() body: ValidationSlaDto) {
    return this.exposure.setSla(this.ctx.manager, p, (body ?? {}) as unknown as Record<string, unknown>);
  }
}
