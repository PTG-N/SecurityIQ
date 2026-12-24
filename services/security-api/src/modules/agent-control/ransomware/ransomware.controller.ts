import { Body, Controller, Get, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { RansomwareService } from './ransomware.service';

/** Ransomware guard (decision 17, SME EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md 3). Console: Endpoint Security -> Ransomware. */
@ApiTags('ransomware')
@Controller('api/v1/agent-control/admin/ransomware')
export class RansomwareController {
  constructor(private readonly ctx: TenantContext, private readonly svc: RansomwareService) {}

  @Get('overview')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Guard detections, stops, refusals, measured stop times and files changed, guard mode per fleet' })
  overview(@CurrentUser() p: Principal, @Query('days') days?: string) {
    return this.svc.overview(this.ctx.manager, p.tenantId, { days });
  }

  @Get('detections')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Ransomware guard detections with the stopped process tree' })
  detections(@CurrentUser() p: Principal, @Query('days') days?: string, @Query('device') device?: string, @Query('limit') limit?: string) {
    return this.svc.detections(this.ctx.manager, p.tenantId, { days, device, limit });
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per device: guard health and mode, last detection' })
  devices(@CurrentUser() p: Principal) {
    return this.svc.devices(this.ctx.manager, p.tenantId);
  }

  @Get('policy')
  @Requires('endpoint:read')
  policy(@CurrentUser() p: Principal, @Query('device_group') group?: string) {
    return this.svc.getPolicy(this.ctx.manager, p.tenantId, group ?? null);
  }

  @Put('policy')
  @Requires('config:write')
  @ApiOperation({ summary: 'Publish the ransomguard section (mode, thresholds, allow-lists, isolation) for a device group' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.svc.publishPolicy(this.ctx.manager, p, body);
  }
}
