import { Body, Controller, Get, HttpCode, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AlertWorkflowService } from './alert-workflow.service';
import { AttackGraphService } from './attack-graph.service';
import {
  AcknowledgeGroupDto, AssignAlertDto, BulkAssignDto, BundleKeyDto, CampaignDto, CreateIncidentDto, GenerationDto, IncidentAlertsDto, IncidentAssignDto,
  IncidentNoteDto, IncidentStatusDto, IncidentTagsDto, IndicatorDto, RetroHuntDto, RevokeDto, SyncDto, ThreatActorDto, TlpClearanceDto, VulnPolicyDto,
} from './dto';
import { IncidentsService } from './incidents.service';
import { SecurityOverviewService } from './security-overview.service';
import { ThreatIntelService } from './threat-intel/threat-intel.service';

/**
 * SOC workflow routes (decision 15, docs/agent/scope/soc.md). Existing
 * capabilities only: reads behind behavior:read / case:read / graph:query /
 * integration:read, writes behind case:write, detection:tune or config:write.
 *
 * Static alert routes live here; AlertsController's `:id` only matches a
 * UUID, so `GET /alerts/groups` and friends can never be taken for an id.
 */
@ApiTags('alerts')
@Controller('api/v1/alerts')
export class AlertWorkflowController {
  constructor(private readonly svc: AlertWorkflowService) {}

  @Get('assignees') @Requires('behavior:read')
  @ApiOperation({ summary: 'Users who can work alerts (case:write), with their open load' })
  assignees(@CurrentUser() p: Principal) { return this.svc.assignees(p); }

  @Post('assign') @HttpCode(200) @Requires('case:write')
  @ApiOperation({ summary: 'Assign up to 500 alerts to one user (or unassign with null)' })
  bulkAssign(@CurrentUser() p: Principal, @Body() body: BulkAssignDto) { return this.svc.bulkAssign(p, body); }

  @Get('generation') @Requires('behavior:read')
  @ApiOperation({ summary: 'Whether alerts are being raised, per tenant and per rule, and how many were suppressed' })
  generation(@CurrentUser() p: Principal) { return this.svc.generation(p); }

  @Post('generation/disable') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Stop raising alerts (all, or one rule), with an audited reason' })
  disable(@CurrentUser() p: Principal, @Body() body: GenerationDto) { return this.svc.setGeneration(p, false, body); }

  @Post('generation/enable') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Raise alerts again (all, or one rule), with an audited reason' })
  enable(@CurrentUser() p: Principal, @Body() body: GenerationDto) { return this.svc.setGeneration(p, true, body); }

  @Get('generation/suppressed') @Requires('behavior:read')
  @ApiOperation({ summary: 'Alerts that would have been raised while generation was off' })
  suppressed(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.suppressed(p, q); }

  @Get('groups') @Requires('behavior:read')
  @ApiOperation({ summary: 'Alerts grouped by rule' })
  groups(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.groups(p, q); }

  @Post('groups/acknowledge') @HttpCode(200) @Requires('case:write')
  @ApiOperation({ summary: 'Acknowledge every new alert of one rule (optionally one device)' })
  acknowledgeGroup(@CurrentUser() p: Principal, @Body() body: AcknowledgeGroupDto) { return this.svc.acknowledgeGroup(p, body); }

  @Get('hosts') @Requires('behavior:read')
  @ApiOperation({ summary: 'Alerts grouped by host' })
  hosts(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.hosts(p, q); }

  @Get('insights') @Requires('behavior:read')
  @ApiOperation({ summary: 'Queue trends and time to acknowledge' })
  insights(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.insights(p, q); }

  @Get('triage') @Requires('behavior:read')
  @ApiOperation({ summary: 'Open alerts by SLA due time, with SLA health' })
  triage(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.triage(p, q); }

  @Post('reconcile') @HttpCode(200) @Requires('case:write')
  @ApiOperation({ summary: 'Run the SOC pipeline now: agent detections, IOC matches, vulnerability policy, engine detections without an alert' })
  reconcile(@CurrentUser() p: Principal) { return this.svc.reconcile(p); }

  @Get('vulnerability-policy') @Requires('behavior:read')
  @ApiOperation({ summary: 'Which agent CVE findings raise alerts' })
  vulnPolicy(@CurrentUser() p: Principal) { return this.svc.vulnPolicy(p); }

  @Put('vulnerability-policy') @Requires('detection:tune')
  @ApiOperation({ summary: 'Set which agent CVE findings raise alerts (audited)' })
  setVulnPolicy(@CurrentUser() p: Principal, @Body() body: VulnPolicyDto) { return this.svc.setVulnPolicy(p, body); }

  @Post(':id/assign') @HttpCode(200) @Requires('case:write')
  @ApiOperation({ summary: 'Assign one alert (or unassign with null)' })
  assign(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: AssignAlertDto) { return this.svc.assign(p, id, body); }
}

@ApiTags('incidents')
@Controller('api/v1/incidents')
export class IncidentsController {
  constructor(private readonly svc: IncidentsService) {}

  @Get() @Requires('case:read')
  @ApiOperation({ summary: 'Incidents: open first, by severity' })
  list(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.list(p, q); }

  @Post() @Requires('case:write')
  @ApiOperation({ summary: 'Create an incident from alerts' })
  create(@CurrentUser() p: Principal, @Body() body: CreateIncidentDto) { return this.svc.create(p, body); }

  @Get('metrics') @Requires('case:read')
  @ApiOperation({ summary: 'MTTA, MTTC and MTTR' })
  metrics(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.metrics(p, q); }

  @Get(':key') @Requires('case:read')
  @ApiOperation({ summary: 'Incident detail: alerts, notes, trail, timings' })
  detail(@CurrentUser() p: Principal, @Param('key') key: string) { return this.svc.detail(p, key); }

  @Post(':key/alerts') @HttpCode(200) @Requires('case:write')
  addAlerts(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentAlertsDto) { return this.svc.addAlerts(p, key, body); }

  @Post(':key/alerts/remove') @HttpCode(200) @Requires('case:write')
  removeAlerts(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentAlertsDto) { return this.svc.removeAlerts(p, key, body); }

  @Post(':key/assign') @HttpCode(200) @Requires('case:write')
  assign(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentAssignDto) { return this.svc.assign(p, key, body); }

  @Post(':key/notes') @HttpCode(200) @Requires('case:write')
  note(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentNoteDto) { return this.svc.note(p, key, body); }

  @Post(':key/status') @HttpCode(200) @Requires('case:write')
  status(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentStatusDto) { return this.svc.status(p, key, body); }

  @Post(':key/tags') @HttpCode(200) @Requires('case:write')
  tags(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: IncidentTagsDto) { return this.svc.setTags(p, key, body); }
}

@ApiTags('threat-intel')
@Controller('api/v1/integrations/threat-intel')
export class ThreatIntelController {
  constructor(private readonly svc: ThreatIntelService) {}

  @Get('feeds') @Requires('integration:read')
  @ApiOperation({ summary: 'Feed health and last sync' })
  feeds(@CurrentUser() p: Principal) { return this.svc.feeds(p); }

  @Get('status') @Requires('integration:read')
  @ApiOperation({ summary: 'Feed, indicator store and matcher status' })
  status(@CurrentUser() p: Principal) { return this.svc.status(p); }

  @Post('sync') @HttpCode(200) @Requires('config:write')
  @ApiOperation({ summary: 'Import configured online feeds, a signed bundle from the bundle directory, or an uploaded signed bundle' })
  sync(@CurrentUser() p: Principal, @Body() body: SyncDto) { return this.svc.sync(p, body); }

  @Get('bundle-keys') @Requires('integration:read')
  bundleKeys(@CurrentUser() p: Principal) { return this.svc.bundleKeys(p); }

  @Post('bundle-keys') @Requires('config:write')
  @ApiOperation({ summary: 'Trust a bundle publisher key (Ed25519, audited)' })
  addBundleKey(@CurrentUser() p: Principal, @Body() body: BundleKeyDto) { return this.svc.addBundleKey(p, body); }

  @Post('bundle-keys/:keyId/revoke') @HttpCode(200) @Requires('config:write')
  revokeBundleKey(@CurrentUser() p: Principal, @Param('keyId') keyId: string) { return this.svc.revokeBundleKey(p, keyId); }

  @Get('reputation') @Requires('behavior:read')
  @ApiOperation({ summary: 'Reputation of a hash, domain, IP or URL from the SecurityIQ store and agent sightings' })
  reputation(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.reputation(p, q); }

  @Get('hash-lookup') @Requires('behavior:read')
  @ApiOperation({ summary: 'A file hash against the indicator store, imported hash feeds and agent detections' })
  hashLookup(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.hashLookup(p, q); }

  @Get('campaigns') @Requires('behavior:read')
  campaigns(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.campaigns(p, q); }

  @Post('campaigns') @Requires('detection:tune')
  createCampaign(@CurrentUser() p: Principal, @Body() body: CampaignDto) { return this.svc.createCampaign(p, body); }

  @Get('campaigns/:id') @Requires('behavior:read')
  campaign(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.campaign(p, id); }

  @Get('threat-actors') @Requires('behavior:read')
  actors(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.actors(p, q); }

  @Post('threat-actors') @Requires('detection:tune')
  createActor(@CurrentUser() p: Principal, @Body() body: ThreatActorDto) { return this.svc.createActor(p, body); }

  @Get('threat-actors/:id') @Requires('behavior:read')
  actor(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.actor(p, id); }

  @Get('tlp-clearance') @Requires('behavior:read')
  tlp(@CurrentUser() p: Principal) { return this.svc.getClearance(p); }

  @Put('tlp-clearance') @Requires('config:write')
  @ApiOperation({ summary: 'Set the highest TLP shown in the console and API (audited)' })
  setTlp(@CurrentUser() p: Principal, @Body() body: TlpClearanceDto) { return this.svc.setClearance(p, body); }
}

@ApiTags('endpoint-security')
@Controller('api/v1/endpoint-security')
export class IocMatchingController {
  constructor(private readonly svc: ThreatIntelService) {}

  @Get('threat-intel') @Requires('behavior:read')
  @ApiOperation({ summary: 'Indicator summary, matches and retro-hunt status' })
  summary(@CurrentUser() p: Principal) { return this.svc.summary(p); }

  @Get('threat-intel/indicators') @Requires('behavior:read')
  @ApiOperation({ summary: 'Search indicators (values above TLP clearance withheld)' })
  indicators(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.indicators(p, q); }

  @Post('threat-intel/indicators') @Requires('detection:tune')
  @ApiOperation({ summary: 'Add or update a manual indicator (audited)' })
  createIndicator(@CurrentUser() p: Principal, @Body() body: IndicatorDto) { return this.svc.createIndicator(p, body); }

  @Get('threat-intel/indicators/:id') @Requires('behavior:read')
  @ApiOperation({ summary: 'Indicator detail, provenance and matches' })
  indicator(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.indicator(p, id); }

  @Post('threat-intel/indicators/:id/revoke') @HttpCode(200) @Requires('detection:tune')
  revoke(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: RevokeDto) { return this.svc.revokeIndicator(p, id, body); }

  @Post('ngav/ioc-retro-hunt') @HttpCode(200) @Requires('case:write')
  @ApiOperation({ summary: 'Retro-hunt SHA-256 hashes over stored agent events (≤ 90 days)' })
  retroHunt(@CurrentUser() p: Principal, @Body() body: RetroHuntDto) { return this.svc.retroHunt(p, body); }
}

@ApiTags('graph')
@Controller('api/v1/graph')
export class AttackGraphController {
  constructor(private readonly svc: AttackGraphService) {}

  @Get('detections/:detectionKey/story') @Requires('graph:query')
  @ApiOperation({ summary: 'Detection story graph: device, processes, events, indicators, alerts, incidents, responses' })
  story(@CurrentUser() p: Principal, @Param('detectionKey') key: string) { return this.svc.story(p, key); }

  @Get('endpoints/:deviceId/blast-radius') @Requires('graph:query')
  @ApiOperation({ summary: 'Observed reach from one endpoint through logons and connections (Postgres)' })
  blastRadius(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query() q: Record<string, unknown>) { return this.svc.blastRadius(p, deviceId, q); }

  @Get('paths') @Requires('graph:query')
  @ApiOperation({ summary: 'Shortest attack and impact paths over observed relationships' })
  paths(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.paths(p, q); }
}

@ApiTags('security')
@Controller('api/v1/security')
export class SecurityOverviewController {
  constructor(private readonly svc: SecurityOverviewService) {}

  @Get('overview') @Requires('behavior:read')
  overview(@CurrentUser() p: Principal) { return this.svc.overview(p); }

  @Get('feature-map') @Requires('behavior:read')
  featureMap(@CurrentUser() p: Principal) { return this.svc.featureMap(p); }

  @Get('workflows') @Requires('behavior:read')
  workflows(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.workflows(p, q); }

  @Get('endpoints/:deviceId') @Requires('behavior:read')
  endpoint(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) { return this.svc.endpoint(p, deviceId); }
}
