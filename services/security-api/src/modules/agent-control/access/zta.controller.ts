import { Body, Controller, Get, HttpCode, Param, Post, Query, UseGuards } from '@nestjs/common';
import { ApiExcludeController, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-request.guard';
import { AgentDeviceContext } from '../agent-tenancy';
import { ZtaService } from './zta.service';

/** Broker and connector request bodies are small (stats, health, a certificate). */
const ZTA_JSON_BYTES = 64 * 1024;

/**
 * Operator side of zero-trust access without VPN (decision 17 item 6,
 * docs/agent/ZTA-BROKER.md): access brokers, app connectors and the apps
 * they serve, and the broker access log. Console: Access.
 */
@ApiTags('access')
@Controller('api/v1/agent-control/admin/access')
export class ZtaAdminController {
  constructor(private readonly ctx: TenantContext, private readonly zta: ZtaService) {}

  @Get('zta')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Zero-trust access overview: brokers, connectors, apps with their route and serving connectors' })
  overview(@CurrentUser() p: Principal) {
    return this.zta.overview(this.ctx.manager, p.tenantId);
  }

  @Get('brokers')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Access brokers: addresses, state, last poll, policy version, counters' })
  async brokers(@CurrentUser() p: Principal) {
    return { items: await this.zta.listBrokers(this.ctx.manager, p.tenantId) };
  }

  @Post('brokers')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create a broker; returns its one-time registration code and enrolment token (shown once)' })
  createBroker(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.zta.createBroker(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Post('brokers/:key/enabled')
  @Requires('endpoint:agent_manage')
  setBrokerEnabled(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: { enabled?: unknown }) {
    return this.zta.setBrokerEnabled(this.ctx.manager, p.tenantId, p.userId, key, body?.enabled !== false);
  }

  @Post('brokers/:key/withdraw')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Set withdraw_within_seconds (ZTA-02.2): how fast open streams close after a posture failure' })
  setBrokerWithdraw(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: { withdraw_within_seconds?: unknown }) {
    return this.zta.setBrokerWithdraw(this.ctx.manager, p.tenantId, p.userId, key, body?.withdraw_within_seconds);
  }

  @Get('connectors')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'App connectors: state, broker links, apps served, last seen' })
  async connectors(@CurrentUser() p: Principal) {
    return { items: await this.zta.listConnectors(this.ctx.manager, p.tenantId) };
  }

  @Post('connectors')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create a connector with the apps it serves; returns its one-time code and enrolment token (shown once)' })
  createConnector(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.zta.createConnector(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Post('connectors/:key/apps')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Set the apps a connector serves' })
  setConnectorApps(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.zta.setConnectorApps(this.ctx.manager, p.tenantId, p.userId, key, body);
  }

  @Post('connectors/:key/enabled')
  @Requires('endpoint:agent_manage')
  setConnectorEnabled(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: { enabled?: unknown }) {
    return this.zta.setConnectorEnabled(this.ctx.manager, p.tenantId, p.userId, key, body?.enabled !== false);
  }

  @Get('access-log')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Every access attempt decided by a broker: user, laptop, application, decision (ZTA-02.3)' })
  async accessLog(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.zta.accessLog(this.ctx.manager, p.tenantId, Number(limit ?? 100)) };
  }
}

/**
 * Broker- and connector-facing routes. Both are enrolled devices, so these
 * are authenticated exactly like every agent call.
 */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control')
export class ZtaDeviceController {
  constructor(private readonly zta: ZtaService) {}

  @Post('access-broker/register')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(ZTA_JSON_BYTES)
  registerBroker(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.zta.registerBroker(device, body);
  }

  @Post('access-broker/session')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(ZTA_JSON_BYTES)
  brokerSession(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.zta.brokerSession(device, body);
  }

  @Post('access-connector/register')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(ZTA_JSON_BYTES)
  registerConnector(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.zta.registerConnector(device, body);
  }

  @Post('access-connector/session')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(ZTA_JSON_BYTES)
  connectorSession(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.zta.connectorSession(device, body);
  }
}
