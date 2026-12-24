import { Body, Controller, Get, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { AppControlService } from './app-control.service';

/**
 * Windows App Control (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md 6).
 * Console: App Control.
 */
@ApiTags('app-control')
@Controller('api/v1/agent-control/admin/app-control')
export class AppControlController {
  constructor(private readonly ctx: TenantContext, private readonly appControl: AppControlService) {}

  @Get('policies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'App Control policies with mode, rule counts and the compiled section hash' })
  async policies(@CurrentUser() p: Principal) {
    return { items: await this.appControl.listPolicies(this.ctx.manager, p.tenantId) };
  }

  @Get('policies/:key')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'One App Control policy: typed rules, mode, version' })
  policy(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.appControl.getPolicy(this.ctx.manager, p.tenantId, key);
  }

  @Put('policies/:key')
  @Requires('config:write')
  @ApiOperation({ summary: 'Create or update a policy from typed rules (validated and compiled as the agent checks it; audited)' })
  savePolicy(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.appControl.savePolicy(this.ctx.manager, p, key, body);
  }

  @Get('policies/:key/compiled')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The compiled base and supplemental App Control policy XML (read-only)' })
  compiled(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.appControl.compiled(this.ctx.manager, p.tenantId, key);
  }

  @Post('policies/:key/suggestions/accept')
  @Requires('config:write')
  @ApiOperation({ summary: 'Add chosen suggestions as allow rules (new policy version, audited; still needs a rollout)' })
  accept(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.appControl.acceptSuggestions(this.ctx.manager, p, key, body);
  }

  @Get('rollouts')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'App Control rollouts: requested, approved, dispatched' })
  async rollouts(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.appControl.listRollouts(this.ctx.manager, p.tenantId, Number(limit ?? 50)) };
  }

  @Post('rollouts')
  @Requires('config:write')
  @ApiOperation({ summary: 'Apply a policy (audit or enforce) or remove it for a device group; enforce or more than five devices needs a second person' })
  requestRollout(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.appControl.requestRollout(this.ctx.manager, p, body);
  }

  @Post('rollouts/:id/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a rollout (not by its requester); publishes the section and issues the commands' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.appControl.approve(this.ctx.manager, p, id, body);
  }

  @Post('rollouts/:id/reject')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Reject a rollout' })
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.appControl.reject(this.ctx.manager, p, id, body);
  }

  @Post('rollouts/:id/dispatch')
  @Requires('config:write')
  @ApiOperation({ summary: 'Re-issue the current rollout to devices not in sync' })
  redispatch(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.appControl.dispatch(this.ctx.manager, p.tenantId, p.userId, id);
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-device App Control status: policy, mode, hash, health, audits and blocks in 24 h' })
  async devices(@CurrentUser() p: Principal, @Query('device') device?: string) {
    return { items: await this.appControl.deviceStatus(this.ctx.manager, p.tenantId, device ?? '') };
  }

  @Get('events')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'App Control events: would have been blocked (audit) and blocked (enforce)' })
  async events(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string, @Query('mode') mode?: string,
    @Query('since_hours') sinceHours?: string) {
    return { items: await this.appControl.events(this.ctx.manager, p.tenantId, { limit, device, mode, since_hours: sinceHours }) };
  }

  @Get('suggestions')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Proposed publisher or hash allow rules from audit-mode events (nothing is added until accepted)' })
  suggestions(@CurrentUser() p: Principal, @Query('days') days?: string, @Query('policy_key') policyKey?: string) {
    return this.appControl.suggestions(this.ctx.manager, p.tenantId, { days, policy_key: policyKey });
  }
}
