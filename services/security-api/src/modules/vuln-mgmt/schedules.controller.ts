import { Body, Controller, Delete, Get, HttpCode, Param, Patch, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ExposureService } from './exposure.service';
import { ScanTargetDto } from './dto';
import { SchedulesService } from './schedules.service';
import { ScansService } from './scans.service';

/** Scan schedules, per-endpoint schedules, scan targets and an endpoint's vulnerabilities (decision 15). */
@ApiTags('vulnerability')
@Controller('api/v1')
export class VulnSchedulesController {
  constructor(
    private readonly ctx: TenantContext, private readonly schedules: SchedulesService, private readonly scans: ScansService,
    private readonly exposure: ExposureService,
  ) {}

  @Get('scan-schedules')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scan schedules (deleted ones only with status=deleted)' })
  list(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.schedules.list(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Post('scan-schedules')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Create a schedule; it runs once another person approves it' })
  create(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.schedules.create(this.ctx.manager, p, body ?? {});
  }

  @Get('scan-schedules/:id')
  @Requires('risk:read')
  @ApiOperation({ summary: 'A schedule and its runs' })
  detail(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.schedules.detail(this.ctx.manager, p.tenantId, id);
  }

  @Patch('scan-schedules/:id')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Edit a schedule; changing what or how it scans needs a new approval' })
  edit(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.schedules.edit(this.ctx.manager, p, id, body ?? {});
  }

  @Delete('scan-schedules/:id')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Delete a schedule (kept for audit as deleted); unsent jobs are cancelled' })
  remove(@CurrentUser() p: Principal, @Param('id') id: string, @Query('reason') reason?: string) {
    return this.schedules.remove(this.ctx.manager, p, id, reason);
  }

  @Post('scan-schedules/:id/pause')
  @HttpCode(200)
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Pause an active schedule' })
  pause(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.schedules.pause(this.ctx.manager, p, id);
  }

  @Post('scan-schedules/:id/resume')
  @HttpCode(200)
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Resume a paused schedule' })
  resume(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.schedules.resume(this.ctx.manager, p, id);
  }

  @Post('scan-schedules/:id/run')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Run an active schedule now, under its own approval' })
  run(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.schedules.runNow(this.ctx.manager, p, id);
  }

  @Get('endpoint-scan-schedules')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Per endpoint: scan target, the schedules covering it, last and next scan' })
  perEndpoint(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.schedules.perEndpoint(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Patch('endpoint-management/endpoints/:deviceId/scan-target')
  @Requires('endpoint:write')
  @ApiOperation({ summary: 'Set (or clear) the address or DNS name scans use for this endpoint; audited' })
  scanTarget(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: ScanTargetDto) {
    return this.scans.setScanTarget(this.ctx.manager, p, deviceId, (body ?? {}) as unknown as Record<string, unknown>);
  }

  @Get('endpoints/:deviceId/vulnerabilities')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One endpoint: agent CVE findings, network and web findings on its address, container image findings' })
  endpointVulnerabilities(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query() q: Record<string, unknown>) {
    return this.exposure.endpoint(this.ctx.manager, p.tenantId, deviceId, q ?? {});
  }
}
