import { Body, Controller, Delete, Get, Header, HttpCode, Param, Patch, Post, Query, Req, UseGuards } from '@nestjs/common';
import { ApiExcludeController, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-control/agent-request.guard';
import { AgentDeviceContext } from '../agent-control/agent-tenancy';
import { DlpService } from './dlp.service';
import { NetworkSecurityService } from './network-security.service';
import { PerimeterService } from './perimeter.service';

/** Gateway access-log batches: up to 1000 records. */
const ACCESS_LOG_JSON_BYTES = 2 * 1024 * 1024;
const ACL_JSON_BYTES = 16 * 1024;

/**
 * An ingest route whose data already arrives through the agent's own event
 * stream: it accepts nothing and says where the data comes from, with the
 * last 24 hours' count, instead of pretending to ingest.
 */
function notApplicable(reason: string, source: Record<string, unknown>) {
  return { accepted: 0, status: 'not_applicable', reason, source };
}

/**
 * Perimeter (Zscaler-side) endpoints, decision 15: web gateway, DNS
 * security, the unified private-access view and the 24 h summary.
 * docs/agent/scope/netdata.md. Console: Perimeter.
 */
@ApiTags('perimeter')
@Controller('api/v1/integrations')
export class PerimeterController {
  constructor(private readonly ctx: TenantContext, private readonly perimeter: PerimeterService) {}

  @Get('policies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Unified private-access policy and posture: apps, rules, gateways, device posture, web lists, firewall policies' })
  policies(@CurrentUser() p: Principal) {
    return this.perimeter.policiesView(this.ctx.manager, p.tenantId);
  }

  @Get('perimeter/summary')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Last 24 h inspected and blocked across web filtering, private access, host firewall, network detections and DLP' })
  summary(@CurrentUser() p: Principal) {
    return this.perimeter.summary(this.ctx.manager, p.tenantId);
  }

  // ── Web gateway ─────────────────────────────────────────────────────────

  @Get('web-gateway/rules')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Web-gateway URL (host-only), domain and category rules' })
  webRules(@CurrentUser() p: Principal) {
    return this.perimeter.listRules(this.ctx.manager, p.tenantId, 'web');
  }

  @Post('web-gateway/rules')
  @Requires('config:write')
  @ApiOperation({ summary: 'Create or update a web-gateway rule (audited; takes effect when published)' })
  saveWebRule(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.perimeter.saveRule(this.ctx.manager, p.tenantId, p.userId, 'web', body);
  }

  @Patch('web-gateway/rules/:id')
  @Requires('config:write')
  @ApiOperation({ summary: 'Enable or disable a web-gateway rule ({ enabled })' })
  toggleWebRule(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.perimeter.setRuleEnabled(this.ctx.manager, p.tenantId, p.userId, 'web', id, body);
  }

  @Delete('web-gateway/rules/:id')
  @Requires('config:write')
  deleteWebRule(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.perimeter.deleteRule(this.ctx.manager, p.tenantId, p.userId, 'web', id);
  }

  @Post('web-gateway/publish')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish the web and DNS rules into a device group\'s webfilter section (other keys and sections kept)' })
  publishWeb(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.perimeter.publishWebfilter(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Post('web-gateway/acl-check')
  @HttpCode(200)
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Allow/deny for { host, port, device_id?, user?, device_group? } as the gateway and the device filter decide it' })
  aclCheck(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.perimeter.aclCheck(this.ctx.manager, p.tenantId, body);
  }

  @Get('web-gateway/events')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent gateway access decisions and SNI/CONNECT web blocks' })
  webEvents(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return this.perimeter.events(this.ctx.manager, p.tenantId, ['access_connection', 'web_block'],
      { limit, device, methods: 'sni,connect', decidedBy: 'gateway' });
  }

  @Get('web-gateway/status')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Rule counts, gateways, webfilter and access health, 24 h counts' })
  webStatus(@CurrentUser() p: Principal) {
    return this.perimeter.webGatewayStatus(this.ctx.manager, p.tenantId);
  }

  // ── DNS security ────────────────────────────────────────────────────────

  @Get('dns-security/rules')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'DNS allow and block rules (domains, categories)' })
  dnsRules(@CurrentUser() p: Principal) {
    return this.perimeter.listRules(this.ctx.manager, p.tenantId, 'dns');
  }

  @Post('dns-security/rules')
  @Requires('config:write')
  saveDnsRule(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.perimeter.saveRule(this.ctx.manager, p.tenantId, p.userId, 'dns', body);
  }

  @Patch('dns-security/rules/:id')
  @Requires('config:write')
  toggleDnsRule(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.perimeter.setRuleEnabled(this.ctx.manager, p.tenantId, p.userId, 'dns', id, body);
  }

  @Delete('dns-security/rules/:id')
  @Requires('config:write')
  deleteDnsRule(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.perimeter.deleteRule(this.ctx.manager, p.tenantId, p.userId, 'dns', id);
  }

  @Post('dns-security/publish')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Same as web-gateway/publish: one list on the device serves DNS and SNI' })
  publishDns(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.perimeter.publishWebfilter(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('dns-security/events')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent DNS blocks and logged queries from the device resolvers' })
  dnsEvents(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return this.perimeter.events(this.ctx.manager, p.tenantId, ['web_block', 'dns_query'], { module: 'webfilter', limit, device, methods: 'dns' });
  }

  @Post('dns-security/ingest/query-log')
  @HttpCode(200)
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Not applicable: query logs arrive as dns_query events from the device resolvers' })
  async dnsIngest(@CurrentUser() p: Principal) {
    const c = await this.perimeter.counts24h(this.ctx.manager, p.tenantId);
    return notApplicable('DNS queries are answered by the SecurityIQ resolver on each device (webfilter), which reports them as dns_query '
      + 'events through the agent event stream; there is no external resolver log to ingest.',
    { event_types: ['dns_query', 'web_block'], module: 'webfilter',
      last_24h: c.filter((r) => r.module === 'webfilter').reduce((n, r) => n + Number(r.n), 0) });
  }

  @Get('dns-security/rpz-zone')
  @Requires('endpoint:read')
  @Header('Content-Type', 'text/dns; charset=utf-8')
  @Header('Content-Disposition', 'attachment; filename="securityiq.rpz.zone"')
  @ApiOperation({ summary: 'The effective block list as a DNS response-policy zone (export)' })
  rpz(@CurrentUser() p: Principal) {
    return this.perimeter.rpz(this.ctx.manager, p.tenantId);
  }

  @Get('dns-security/status')
  @Requires('endpoint:read')
  dnsStatus(@CurrentUser() p: Principal) {
    return this.perimeter.dnsStatus(this.ctx.manager, p.tenantId);
  }
}

/** Network security (decision 15): host-firewall rules and endpoint network detections. */
@ApiTags('perimeter')
@Controller('api/v1/integrations/network-security')
export class NetworkSecurityController {
  constructor(private readonly ctx: TenantContext, private readonly net: NetworkSecurityService, private readonly perimeter: PerimeterService) {}

  @Get('rules')
  @Requires('endpoint:read')
  rules(@CurrentUser() p: Principal) {
    return this.net.listRules(this.ctx.manager, p.tenantId);
  }

  @Post('rules')
  @Requires('config:write')
  @ApiOperation({ summary: 'Create or update a firewall rule (host-firewall syntax and limits; no programs or scripts)' })
  save(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.net.saveRule(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Patch('rules/:id')
  @Requires('config:write')
  toggle(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.net.setEnabled(this.ctx.manager, p.tenantId, p.userId, id, body);
  }

  @Delete('rules/:id')
  @Requires('config:write')
  remove(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.net.deleteRule(this.ctx.manager, p.tenantId, p.userId, id);
  }

  @Get('ruleset-preview')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The firewall section the rules compose (?mode=audit|enforce&default_inbound=allow|block), its hash and validation' })
  preview(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.net.preview(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Post('apply')
  @Requires('config:write')
  @ApiOperation({ summary: 'Save as firewall policy network-security and request a host-firewall rollout; more than one device needs a second person' })
  apply(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.net.apply(this.ctx.manager, p, body);
  }

  @Get('detection')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The netdetect section a device group holds (?device_group=)' })
  detection(@CurrentUser() p: Principal, @Query('device_group') group?: string) {
    return this.net.detection(this.ctx.manager, p.tenantId, group);
  }

  @Post('detection')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish the netdetect section (typed detectors, validated as the agent validates it) for a device group' })
  publishDetection(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.net.publishDetection(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('events')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent network-threat detections made on the endpoints (netdetect)' })
  events(@CurrentUser() p: Principal, @Query('limit') limit?: string, @Query('device') device?: string) {
    return this.perimeter.events(this.ctx.manager, p.tenantId, ['detection'], { module: 'netdetect', limit, device });
  }

  @Post('ingest/suricata-alerts')
  @HttpCode(200)
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Not applicable: network detections are made on the endpoint and arrive as agent events' })
  async ingest(@CurrentUser() p: Principal) {
    const c = await this.perimeter.counts24h(this.ctx.manager, p.tenantId);
    return notApplicable('Network-threat detections are made by the SecurityIQ agent (netdetect) from connection metadata and arrive as '
      + 'detection events through the agent event stream; there is no IDS appliance and no external alert feed to ingest.',
    { event_types: ['detection'], module: 'netdetect',
      last_24h: c.filter((r) => r.event_type === 'detection' && r.module === 'netdetect').reduce((n, r) => n + Number(r.n), 0) });
  }

  @Get('status')
  @Requires('endpoint:read')
  status(@CurrentUser() p: Principal) {
    return this.net.status(this.ctx.manager, p.tenantId);
  }
}

/** Endpoint data loss prevention (decision 15). Console: Data Protection. */
@ApiTags('perimeter')
@Controller('api/v1/integrations/dlp')
export class DlpController {
  constructor(private readonly ctx: TenantContext, private readonly dlp: DlpService) {}

  @Get('rules')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'DLP detectors (built-in classifiers, keyword lists, bounded expressions)' })
  rules(@CurrentUser() p: Principal) {
    return this.dlp.listDetectors(this.ctx.manager, p.tenantId);
  }

  @Post('rules')
  @Requires('config:write')
  @ApiOperation({ summary: 'Configure a detector (validated as the agent validates it)' })
  save(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.dlp.saveDetector(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Patch('rules/:id')
  @Requires('config:write')
  toggle(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.dlp.setDetectorEnabled(this.ctx.manager, p.tenantId, p.userId, id, body);
  }

  @Delete('rules/:id')
  @Requires('config:write')
  remove(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.dlp.deleteDetector(this.ctx.manager, p.tenantId, p.userId, id);
  }

  @Post('test')
  @HttpCode(200)
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Run detectors on sample text (at most 64 KiB); nothing is stored' })
  test(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.dlp.test(this.ctx.manager, p.tenantId, body);
  }

  @Get('settings')
  @Requires('endpoint:read')
  settings(@CurrentUser() p: Principal) {
    return this.dlp.settings(this.ctx.manager, p.tenantId);
  }

  @Post('settings')
  @Requires('config:write')
  @ApiOperation({ summary: 'Watched folders, extensions, limits, removable media on/off and audit/block' })
  saveSettings(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.dlp.saveSettings(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('section')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The agent dlp section the detectors and settings compose, and its SHA-256' })
  section(@CurrentUser() p: Principal) {
    return this.dlp.section(this.ctx.manager, p.tenantId);
  }

  @Post('publish')
  @Requires('agent_policy:publish')
  publish(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.dlp.publish(this.ctx.manager, p.tenantId, p.userId, body);
  }

  @Get('enforcement')
  @Requires('endpoint:read')
  rollouts(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return this.dlp.listRollouts(this.ctx.manager, p.tenantId, Number(limit ?? 50));
  }

  @Post('enforcement')
  @Requires('config:write')
  @ApiOperation({ summary: 'Arm (apply) or disarm (remove) removable-media blocking for a group; more than one device needs a second person' })
  requestRollout(@CurrentUser() p: Principal, @Body() body: unknown) {
    return this.dlp.requestRollout(this.ctx.manager, p, body);
  }

  @Post('enforcement/:id/approve')
  @Requires('response:approve')
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.dlp.approve(this.ctx.manager, p, id, body);
  }

  @Post('enforcement/:id/reject')
  @Requires('response:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: unknown) {
    return this.dlp.reject(this.ctx.manager, p, id, body);
  }

  @Get('events')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recent dlp_match events (detector counts only, never content)' })
  events(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.dlp.events(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Get('status')
  @Requires('endpoint:read')
  status(@CurrentUser() p: Principal) {
    return this.dlp.status(this.ctx.manager, p.tenantId);
  }
}

/**
 * Gateway-authenticated routes: an enrolled access gateway (accessgw) signs
 * these like every agent request. Operator tokens get 401.
 */
@ApiExcludeController()
@Public()
@Controller('api/v1/integrations/web-gateway')
export class PerimeterGatewayController {
  constructor(private readonly perimeter: PerimeterService) {}

  @Post('ingest/access-log')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('events')
  @AgentJsonBody(ACCESS_LOG_JSON_BYTES)
  ingest(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown, @Req() req: any) {
    return this.perimeter.ingestAccessLog(device, body, Buffer.isBuffer(req?.rawBody) ? req.rawBody.length : 0);
  }

  @Post('gateway/acl-check')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(ACL_JSON_BYTES)
  acl(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.perimeter.gatewayAclCheck(device, body);
  }
}
