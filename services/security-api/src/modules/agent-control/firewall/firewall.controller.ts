import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { FirewallService } from './firewall.service';

/**
 * Host firewall management (decision 14, batch F2; docs/agent/HOST-FIREWALL.md).
 * Console: Host Firewall.
 */
@ApiTags('firewall')
@Controller('api/v1/agent-control/admin/firewall')
export class FirewallAdminController {
  constructor(private readonly ctx: TenantContext, private readonly firewall: FirewallService) {}

  @Get('policies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Firewall policies (rule groups, rules, default inbound action) with their section hash' })
  async policies(@CurrentUser() p: Principal) {
    return { items: await this.firewall.listPolicies(this.ctx.manager, p.tenantId) };
  }

  @Post('policies')
  @Requires('config:write')
  @ApiOperation({ summary: 'Create or update a firewall policy (validated as the agent validates it; audited)' })
  savePolicy(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.firewall.savePolicy(this.ctx.manager, p, body);
  }

  @Get('rollouts')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Firewall rollouts: requested, approved, dispatched' })
  async rollouts(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.firewall.listRollouts(this.ctx.manager, p.tenantId, Number(limit ?? 50)) };
  }

  @Post('rollouts')
  @Requires('config:write')
  @ApiOperation({ summary: 'Apply a policy (or remove the rule set) for a device group; more than one device needs a second person' })
  requestRollout(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.firewall.requestRollout(this.ctx.manager, p, body);
  }

  @Post('rollouts/:id/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a rollout (not by its requester); publishes the section and issues the commands' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.firewall.approve(this.ctx.manager, p, id, body);
  }

  @Post('rollouts/:id/reject')
  @Requires('response:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.firewall.reject(this.ctx.manager, p, id, body);
  }

  @Post('rollouts/:id/dispatch')
  @Requires('config:write')
  @ApiOperation({ summary: 'Re-issue the current rollout to devices not in sync (offline, drift, rolled back)' })
  redispatch(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.firewall.dispatch(this.ctx.manager, p.tenantId, p.userId, id);
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-device firewall status: applied hash vs expected, mode, drift, rollbacks' })
  async devices(@CurrentUser() p: Principal, @Query('device') device?: string) {
    return { items: await this.firewall.deviceStatus(this.ctx.manager, p.tenantId, device ?? '') };
  }

  @Get('blocks')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent firewall_block events (blocked and, in audit mode, would-be blocked connections)' })
  async blocks(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return { items: await this.firewall.blocks(this.ctx.manager, p.tenantId, Number(limit ?? 100), device ?? '') };
  }
}
