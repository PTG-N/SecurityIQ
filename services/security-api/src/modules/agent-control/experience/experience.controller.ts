import { Body, Controller, Get, Param, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { ExperienceService } from './experience.service';

/**
 * Digital experience monitoring (decision 14, batch D1;
 * docs/agent/EXPERIENCE.md). Console: Experience.
 */
@ApiTags('experience')
@Controller('api/v1/agent-control/admin/experience')
export class ExperienceAdminController {
  constructor(private readonly ctx: TenantContext, private readonly exp: ExperienceService) {}

  @Get('overview')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet experience score, bands, worst devices, score by site, network and OS build, probe and app health' })
  overview(@CurrentUser() p: Principal) {
    return this.exp.overview(this.ctx.manager, p.tenantId);
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-device experience score with its components (last hour of data)' })
  async devices(@CurrentUser() p: Principal, @Query('group') group?: string) {
    return { items: await this.exp.scores(this.ctx.manager, p.tenantId, '', typeof group === 'string' ? group.slice(0, 64) : '') };
  }

  @Get('devices/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'One device: score components, samples and probe results' })
  device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query('hours') hours?: string) {
    return this.exp.device(this.ctx.manager, p.tenantId, String(deviceId).slice(0, 128), hours);
  }

  @Get('probes')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Probe health per target, hourly (success, slow, time to first byte)' })
  async probes(@CurrentUser() p: Principal, @Query('hours') hours?: string, @Query('group') group?: string) {
    return { items: await this.exp.probesHourly(this.ctx.manager, p.tenantId, hours, group) };
  }

  @Get('apps')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Application crashes and hangs per application name, hourly' })
  async apps(@CurrentUser() p: Principal, @Query('hours') hours?: string) {
    return { items: await this.exp.appsHourly(this.ctx.manager, p.tenantId, hours) };
  }

  @Get('trend')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet device health, hourly (CPU, memory, gateway and DNS time, crashes)' })
  async trend(@CurrentUser() p: Principal, @Query('hours') hours?: string) {
    return { items: await this.exp.fleetHourly(this.ctx.manager, p.tenantId, hours) };
  }

  @Get('alerts')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Experience alerts (probe degraded or slow, score degraded) per device group' })
  async alerts(@CurrentUser() p: Principal, @Query('state') state?: string, @Query('limit') limit?: string) {
    return { items: await this.exp.alerts(this.ctx.manager, p.tenantId, state, limit) };
  }

  @Get('policy')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The experience section a device group receives' })
  policy(@CurrentUser() p: Principal, @Query('device_group') group?: string) {
    return this.exp.getPolicy(this.ctx.manager, p.tenantId, group ? group : null);
  }

  @Put('policy')
  @Requires('config:write')
  @ApiOperation({ summary: 'Publish the experience section (probe targets, intervals) for a device group; validated as the agent does, audited' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.exp.publishPolicy(this.ctx.manager, p, body);
  }
}
