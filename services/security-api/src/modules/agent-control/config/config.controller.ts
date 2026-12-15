import { Body, Controller, Delete, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { ConfigEnforcementService } from './config.service';

/**
 * Configuration enforcement (decision 14, batch F3; docs/agent/CONFIG-ENFORCEMENT.md).
 * Reading needs endpoint:read; editing baselines, assigning and reverting
 * need config:write and are audited; approving a large rollout needs
 * response:approve and a different person from the requester. Console:
 * Configuration.
 */
@ApiTags('configuration')
@Controller('api/v1/agent-control/admin/config')
export class ConfigAdminController {
  constructor(private readonly ctx: TenantContext, private readonly config: ConfigEnforcementService) {}

  @Get('catalogue')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The fixed remediation catalogue (ids, checks, platforms, impact, parameter bounds)' })
  catalogue() {
    return this.config.catalogue();
  }

  @Get('baselines')
  @Requires('endpoint:read')
  async baselines(@CurrentUser() p: Principal) {
    return { items: await this.config.listBaselines(this.ctx.manager, p.tenantId) };
  }

  @Post('baselines')
  @Requires('config:write')
  @ApiOperation({ summary: 'Create or edit a baseline (version bumps on change; assigned groups are re-dispatched)' })
  saveBaseline(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.config.saveBaseline(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Delete('baselines/:key')
  @Requires('config:write')
  deleteBaseline(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.config.deleteBaseline(this.ctx.manager, p.tenantId, p.userId, key);
  }

  @Get('assignments')
  @Requires('endpoint:read')
  async assignments(@CurrentUser() p: Principal) {
    return { items: await this.config.listAssignments(this.ctx.manager, p.tenantId) };
  }

  @Post('assignments')
  @Requires('config:write')
  @ApiOperation({ summary: 'Assign a baseline to a device group (a large rollout waits for a second person)' })
  assign(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.config.assign(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Post('assignments/:group/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a large rollout (not by its requester); bound to the baseline digest' })
  approve(@CurrentUser() p: Principal, @Param('group') group: string) {
    return this.config.approveAssignment(this.ctx.manager, p.tenantId, p.userId, group);
  }

  @Delete('assignments/:group')
  @Requires('config:write')
  unassign(@CurrentUser() p: Principal, @Param('group') group: string) {
    return this.config.unassign(this.ctx.manager, p.tenantId, p.userId, group);
  }

  @Post('reconcile')
  @Requires('config:write')
  @ApiOperation({ summary: 'Dispatch the assigned baselines now to devices that need them' })
  reconcile(@CurrentUser() p: Principal) {
    return this.config.reconcile(this.ctx.manager, p.tenantId, p.userId);
  }

  @Get('compliance')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-device compliance (compliant only when the agent post-check passed)' })
  async compliance(@CurrentUser() p: Principal) {
    return { items: await this.config.compliance(this.ctx.manager, p.tenantId) };
  }

  @Get('devices/:deviceId')
  @Requires('endpoint:read')
  device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) {
    return this.config.device(this.ctx.manager, p.tenantId, deviceId);
  }

  @Post('devices/:deviceId/revert')
  @Requires('config:write')
  @ApiOperation({ summary: 'REVERT_CONFIG: restore the values recorded before the agent changed them (reason required)' })
  revert(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: Record<string, unknown>) {
    return this.config.revert(this.ctx.manager, p.tenantId, p.userId, deviceId, body);
  }

  @Get('results')
  @Requires('endpoint:read')
  async results(@CurrentUser() p: Principal, @Query('device_id') deviceId?: string, @Query('limit') limit?: string) {
    return { items: await this.config.events(this.ctx.manager, p.tenantId, 'results', deviceId, Number(limit)) };
  }

  @Get('drift')
  @Requires('endpoint:read')
  async drift(@CurrentUser() p: Principal, @Query('device_id') deviceId?: string, @Query('limit') limit?: string) {
    return { items: await this.config.events(this.ctx.manager, p.tenantId, 'drift', deviceId, Number(limit)) };
  }
}
