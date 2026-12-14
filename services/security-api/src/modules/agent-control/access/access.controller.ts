import {
  Body, Controller, Delete, Get, HttpCode, Param, Post, Query, UseGuards,
} from '@nestjs/common';
import { ApiExcludeController, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-request.guard';
import { AgentDeviceContext } from '../agent-tenancy';
import { AccessService } from './access.service';

/** Gateway request bodies are small (stats, a certificate). */
const GATEWAY_JSON_BYTES = 64 * 1024;

/**
 * Operator side of private access and web filtering (decision 14): the app
 * catalogue, access rules, gateways, the generated agent `access` section,
 * and the recent connection and web-block events. Console: Access.
 */
@ApiTags('access')
@Controller('api/v1/agent-control/admin/access')
export class AccessAdminController {
  constructor(private readonly ctx: TenantContext, private readonly access: AccessService) {}

  @Get('apps')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Private apps (hosts, ports, gateways)' })
  async apps(@CurrentUser() p: Principal) {
    return { items: await this.access.listApps(this.ctx.manager, p.tenantId) };
  }

  @Post('apps')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create or update a private app' })
  saveApp(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.access.upsertApp(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Delete('apps/:key')
  @Requires('endpoint:agent_manage')
  deleteApp(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.access.deleteApp(this.ctx.manager, p.tenantId, p.userId, key);
  }

  @Get('rules')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Access rules (who may reach which app, posture requirements)' })
  async rules(@CurrentUser() p: Principal) {
    return { items: await this.access.listRules(this.ctx.manager, p.tenantId) };
  }

  @Post('rules')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Create or update an access rule (takes effect at the gateways within one poll)' })
  saveRule(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.access.upsertRule(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Delete('rules/:key')
  @Requires('agent_policy:publish')
  deleteRule(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.access.deleteRule(this.ctx.manager, p.tenantId, p.userId, key);
  }

  @Get('gateways')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Access gateways: registration, last poll, policy version, counters' })
  async gateways(@CurrentUser() p: Principal) {
    return { items: await this.access.listGateways(this.ctx.manager, p.tenantId) };
  }

  @Post('gateways')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create a gateway; returns its one-time registration code and enrolment token (shown once)' })
  createGateway(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.access.createGateway(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Post('gateways/:key/enabled')
  @Requires('endpoint:agent_manage')
  setGatewayEnabled(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: { enabled?: unknown }) {
    return this.access.setGatewayEnabled(this.ctx.manager, p.tenantId, p.userId, key, body?.enabled !== false);
  }

  @Get('agent-section')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The agent `access` policy section the catalogue generates (preview)' })
  agentSection(@CurrentUser() p: Principal) {
    return this.access.agentSection(this.ctx.manager, p.tenantId);
  }

  @Post('publish')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish a policy version for a device group with the generated `access` section (other sections kept)' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.access.publishToGroup(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('connections')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent access_connection events (device and gateway)' })
  async connections(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return { items: await this.access.recent(this.ctx.manager, p.tenantId, 'access_connection', Number(limit ?? 100), device ?? '') };
  }

  @Get('web-blocks')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent web_block events' })
  async webBlocks(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return { items: await this.access.recent(this.ctx.manager, p.tenantId, 'web_block', Number(limit ?? 100), device ?? '') };
  }
}

/**
 * Gateway-facing routes. A gateway is an enrolled device (accessgw enrols
 * like an agent), so these are authenticated exactly like every agent call
 * (request signature with the enrolled key + client certificate).
 */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control/access-gateway')
export class AccessGatewayController {
  constructor(private readonly access: AccessService) {}

  @Post('register')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(GATEWAY_JSON_BYTES)
  register(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.access.register(device, body);
  }

  @Post('session')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(GATEWAY_JSON_BYTES)
  session(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.access.session(device, body);
  }
}
