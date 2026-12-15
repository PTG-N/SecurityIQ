import { Body, Controller, Delete, Get, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { DeviceControlService } from './device-control.service';

/**
 * Device control (decision 14 F1, docs/agent/DEVICE-CONTROL.md). Console:
 * Device Control. Temporary exceptions are requested and approved through
 * the response API (action type ALLOW_DEVICE_TEMPORARILY: one person
 * proposes, another approves, single use); this controller lists them and
 * revokes them.
 */
@ApiTags('device-control')
@Controller('api/v1/agent-control/admin/device-control')
export class DeviceControlController {
  constructor(private readonly ctx: TenantContext, private readonly dc: DeviceControlService) {}

  @Get('policy')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Base policy, group overrides and the composed section per group (with its SHA-256)' })
  policy(@CurrentUser() p: Principal) {
    return this.dc.getPolicy(this.ctx.manager, p.tenantId);
  }

  @Put('policy')
  @Requires('config:write')
  @ApiOperation({ summary: 'Save the base policy (no device_group) or a group override (audited)' })
  savePolicy(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.dc.savePolicy(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Delete('policy/:group')
  @Requires('config:write')
  deleteOverride(@CurrentUser() p: Principal, @Param('group') group: string) {
    return this.dc.deleteOverride(this.ctx.manager, p.tenantId, p.userId, group);
  }

  @Post('publish')
  @Requires('config:write')
  @ApiOperation({ summary: 'Publish the composed section into the signed agent policy and send APPLY_DEVICE_CONTROL to the devices it targets' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.dc.publish(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'USB and removable devices seen (last 30 days), per endpoint' })
  async devices(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return { items: await this.dc.devicesSeen(this.ctx.manager, p.tenantId, Number(limit ?? 200), device ?? '') };
  }

  @Get('blocks')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent device_blocked events' })
  async blocks(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return { items: await this.dc.blocks(this.ctx.manager, p.tenantId, Number(limit ?? 100), device ?? '') };
  }

  @Get('exceptions')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Temporary exceptions (response actions ALLOW_DEVICE_TEMPORARILY) and their state' })
  async exceptions(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.dc.exceptions(this.ctx.manager, p.tenantId, Number(limit ?? 100)) };
  }

  @Post('endpoints/:deviceId/break-glass')
  @Requires('config:write')
  @ApiOperation({ summary: 'Break glass: REMOVE_DEVICE_CONTROL on one endpoint (reason required, audited)' })
  breakGlass(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: Record<string, unknown>) {
    return this.dc.breakGlass(this.ctx.manager, p.tenantId, p.userId, deviceId, body);
  }

  @Post('endpoints/:deviceId/revoke-exception')
  @Requires('config:write')
  @ApiOperation({ summary: 'End a temporary exception early (REVOKE_DEVICE_EXCEPTION)' })
  revoke(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: Record<string, unknown>) {
    return this.dc.revokeException(this.ctx.manager, p.tenantId, p.userId, deviceId, body);
  }

  @Post('endpoints/:deviceId/reapply')
  @Requires('config:write')
  @ApiOperation({ summary: 'Reconcile one endpoint now (APPLY or REMOVE as its target section requires)' })
  reapply(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) {
    return this.dc.reapply(this.ctx.manager, p.tenantId, p.userId, deviceId);
  }
}
