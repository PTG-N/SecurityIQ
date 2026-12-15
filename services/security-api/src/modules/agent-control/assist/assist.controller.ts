import { Body, Controller, Get, HttpCode, Param, Post, Put, Query, UseGuards } from '@nestjs/common';
import { ApiExcludeController, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-request.guard';
import { AgentDeviceContext } from '../agent-tenancy';
import { AssistService } from './assist.service';

const actor = (p: Principal) => ({ userId: p.userId, tenantId: p.tenantId, email: p.email });

/**
 * View-only remote assistance (decision 14, batch D2;
 * docs/agent/REMOTE-ASSISTANCE.md). Console: Remote Assistance. Requesting,
 * watching and ending need assist:request; the optional second approval
 * needs response:approve and a different person; settings and relays need
 * config:write.
 */
@ApiTags('assist')
@Controller('api/v1/assist')
export class AssistController {
  constructor(private readonly ctx: TenantContext, private readonly assist: AssistService) {}

  @Get('sessions')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Remote-assistance sessions (newest first): who, which device, approval, consent, duration, end reason' })
  async sessions(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string, @Query('status') status?: string) {
    return { items: await this.assist.list(this.ctx.manager, p.tenantId, { limit: Number(limit ?? 100), device, status }) };
  }

  @Get('sessions/:id')
  @Requires('endpoint:read')
  session(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.assist.get(this.ctx.manager, p.tenantId, id);
  }

  @Post('sessions')
  @Requires('assist:request')
  @ApiOperation({ summary: 'Request a view-only session (device, reason, optional ticket and minutes); the user must accept on the device' })
  request(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.assist.request(this.ctx.manager, actor(p), body);
  }

  @Post('sessions/:id/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a session that needs a second person (not the technician); issues START_ASSIST_SESSION' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.assist.decide(this.ctx.manager, actor(p), id, true, body);
  }

  @Post('sessions/:id/reject')
  @Requires('response:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.assist.decide(this.ctx.manager, actor(p), id, false, body);
  }

  @Post('sessions/:id/end')
  @Requires('assist:request')
  @ApiOperation({ summary: 'End a session (END_ASSIST_SESSION), or cancel it before approval' })
  end(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.assist.end(this.ctx.manager, actor(p), id);
  }

  @Get('sessions/:id/frames')
  @Requires('assist:request')
  @ApiOperation({ summary: 'The screen tiles changed after `after`, through the relay (the requesting technician only; audited)' })
  frames(@CurrentUser() p: Principal, @Param('id') id: string, @Query('after') after?: string) {
    return this.assist.frames(this.ctx.manager, actor(p), id, Number(after ?? 0));
  }

  @Get('settings')
  @Requires('endpoint:read')
  settings(@CurrentUser() p: Principal) {
    return this.assist.settings(this.ctx.manager, p.tenantId);
  }

  @Put('settings')
  @Requires('config:write')
  @ApiOperation({ summary: 'Require a second approver; longest session (minutes)' })
  saveSettings(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.assist.saveSettings(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('relays')
  @Requires('endpoint:read')
  async relays(@CurrentUser() p: Principal) {
    return { items: await this.assist.relays(this.ctx.manager, p.tenantId) };
  }

  @Put('relays')
  @Requires('config:write')
  @ApiOperation({ summary: 'Use an access gateway as the remote-assistance relay (its viewer listener URL)' })
  saveRelay(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.assist.saveRelay(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('agent-section')
  @Requires('endpoint:read')
  agentSection(@CurrentUser() p: Principal) {
    return this.assist.agentSection(this.ctx.manager, p.tenantId);
  }

  @Post('publish')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish a policy version for a device group with the generated `assist` section (other sections kept)' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.assist.publish(this.ctx.manager, p.tenantId, p.userId, body);
  }
}

/** Relay-facing route: the relay is an enrolled gateway device, authenticated like every agent call. */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control/assist-relay')
export class AssistRelayController {
  constructor(private readonly assist: AssistService) {}

  @Post('session')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(256 * 1024)
  session(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.assist.relaySession(device, body);
  }
}
