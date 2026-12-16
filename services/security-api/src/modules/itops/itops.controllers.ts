import { Body, Controller, Get, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentJobsService } from './agent-jobs.service';
import { FleetOpsService } from './fleet-ops.service';
import { HygieneService } from './hygiene.service';
import { MaintenanceWindowService } from './maintenance-window.service';
import { PatchService } from './patch.service';
import { SoftwareDeploymentService } from './software-deployment.service';

type Q = Record<string, unknown>;
const obj = (b: unknown): Q => (b && typeof b === 'object' && !Array.isArray(b) ? (b as Q) : {});

/**
 * Decision 15, scope lane itops: the ManageEngine Endpoint Central
 * replacement endpoints (docs/agent/scope/itops.md). Reads need the
 * existing endpoint:read (report:read for reports); record writes
 * endpoint:write or endpoint:agent_manage; anything that can change a device
 * is only PROPOSED here (response:recommend) and goes through the existing
 * two-person approval and the eight decision gates.
 */
@ApiTags('it-hygiene')
@Controller('api/v1/it-hygiene')
export class ItHygieneController {
  constructor(private readonly svc: HygieneService, private readonly ctx: TenantContext) {}

  @Get('overview') @Requires('endpoint:read')
  @ApiOperation({ summary: 'IT hygiene KPIs from the SecurityIQ agent' })
  overview(@CurrentUser() p: Principal) { return this.svc.overview(this.ctx.manager, p.tenantId); }

  @Get('assets') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Device inventory: hardware, agent, risk' })
  assets(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.assets(this.ctx.manager, p.tenantId, q); }

  @Get('assets/:deviceId') @Requires('endpoint:read')
  @ApiOperation({ summary: 'One device: hardware, agent, users, patches, software hygiene' })
  asset(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.asset(this.ctx.manager, p.tenantId, id); }

  @Get('software') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Installed software aggregated by product, version and publisher' })
  software(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.software(this.ctx.manager, p.tenantId, q); }

  @Get('users') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Logged-in users and local administrators (kind=logged_in|local_admin)' })
  users(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.users(this.ctx.manager, p.tenantId, q); }

  @Get('lifecycle') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Software end-of-life feed status and products' })
  lifecycle(@CurrentUser() p: Principal) { return this.svc.lifecycle(this.ctx.manager, p.tenantId); }

  @Post('lifecycle/sync') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Import end-of-life dates: {document} | {bundle} | {feed: true}' })
  syncLifecycle(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.syncLifecycle(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Get('policies') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Software control policies and current violations' })
  policies(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.policies(this.ctx.manager, p.tenantId, q); }

  @Post('policies/baseline') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Apply the built-in unauthorized-software baseline (CIS 2.3, NIST CM-7(5))' })
  baseline(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.applyBaseline(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('policies') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Declare software approved or unauthorized {name, publisher?, verdict, reason?}' })
  createPolicy(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.createPolicy(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('policies/:id/deactivate') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Deactivate a software policy' })
  deactivate(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.deactivatePolicy(this.ctx.manager, p.tenantId, p.userId, id); }

  @Post('assess') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Run the hygiene assessment (lifecycle, policy violations, stale devices) and store it' })
  assess(@CurrentUser() p: Principal) { return this.svc.assess(this.ctx.manager, p.tenantId, p.userId); }
}

@ApiTags('endpoint-posture')
@Controller('api/v1/endpoint-posture')
export class EndpointPostureController {
  constructor(private readonly svc: PatchService, private readonly ctx: TenantContext) {}

  @Get('dashboard') @Requires('endpoint:read')
  dashboard(@CurrentUser() p: Principal) { return this.svc.dashboard(this.ctx.manager, p.tenantId); }

  @Get('fleet-coverage') @Requires('endpoint:read')
  coverage(@CurrentUser() p: Principal) { return this.svc.fleetCoverage(this.ctx.manager, p.tenantId); }

  @Get('endpoints/:deviceId') @Requires('endpoint:read')
  snapshot(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.snapshot(this.ctx.manager, p.tenantId, id); }

  @Get('endpoints/:deviceId/history') @Requires('endpoint:read')
  history(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Query() q: Q) { return this.svc.history(this.ctx.manager, p.tenantId, id, q); }

  @Get('endpoints/:deviceId/patches') @Requires('endpoint:read')
  devicePatches(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.devicePatches(this.ctx.manager, p.tenantId, id); }

  @Get('endpoints/:deviceId/patch-recommendations') @Requires('endpoint:read')
  recommendations(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.recommendations(this.ctx.manager, p.tenantId, id); }

  @Post('endpoints/:deviceId/scan') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Scan for pending updates now: ASSESS_PATCHES to the patch module (read-only)' })
  scan(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.scan(this.ctx.manager, p.tenantId, p.userId, id); }

  @Get('patches') @Requires('endpoint:read')
  patches(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.patches(this.ctx.manager, p.tenantId, q); }

  @Post('patches') @Requires('endpoint:write')
  addPatch(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.addPatch(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Put('patches/:id/required-baseline') @Requires('endpoint:write')
  required(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) {
    return this.svc.requiredBaseline(this.ctx.manager, p.tenantId, p.userId, id, obj(b));
  }

  @Post('patches/:id/deploy-plan') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Dry run: devices, blockers, maintenance window; writes nothing' })
  plan(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) {
    const ids = obj(b).device_ids;
    return this.svc.plan(this.ctx.manager, p.tenantId, [id], Array.isArray(ids) ? ids.map(String) : undefined);
  }

  @Post('patches/:id/deploy-bulk') @Requires('response:recommend')
  @ApiOperation({ summary: 'Propose INSTALL_PATCHES for every eligible device; waves>1 makes a staged rollout' })
  bulk(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) { return this.svc.deployBulk(this.ctx.manager, p, id, obj(b)); }

  @Post('deploy') @Requires('response:recommend')
  @ApiOperation({ summary: 'Propose INSTALL_PATCHES {device_ids, patch_ids}: one response action per device' })
  deploy(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.deploy(this.ctx.manager, p, obj(b)); }

  @Get('rollouts') @Requires('endpoint:read')
  rollouts(@CurrentUser() p: Principal) { return this.svc.rollouts(this.ctx.manager, p.tenantId); }

  @Post('rollouts/:id/release') @Requires('response:recommend')
  release(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.release(this.ctx.manager, p, id); }

  @Post('rollouts/:id/halt') @Requires('response:recommend')
  halt(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) { return this.svc.halt(this.ctx.manager, p, id, obj(b)); }
}

@ApiTags('response')
@Controller('api/v1/response/maintenance-windows')
export class MaintenanceWindowController {
  constructor(private readonly svc: MaintenanceWindowService, private readonly ctx: TenantContext) {}

  @Get() @Requires('endpoint:read')
  list(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.list(this.ctx.manager, p.tenantId, q); }

  @Post() @Requires('endpoint:write')
  @ApiOperation({ summary: 'Propose a maintenance window {name, device_group?, days, start, end, timezone, reason?}' })
  propose(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.propose(this.ctx.manager, p.tenantId, p.userId, b); }

  @Post(':id/approve') @Requires('response:approve')
  @ApiOperation({ summary: 'Approve (never your own); publishes the signed patch policy of the group' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.approve(this.ctx.manager, p.tenantId, p.userId, id); }

  @Post(':id/revoke') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Revoke {reason}; republishes the group patch policy without it' })
  revoke(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) { return this.svc.revoke(this.ctx.manager, p.tenantId, p.userId, id, obj(b)); }
}

@ApiTags('software-deployment')
@Controller('api/v1/software-deployment')
export class SoftwareDeploymentController {
  constructor(private readonly svc: SoftwareDeploymentService, private readonly ctx: TenantContext) {}

  @Get('catalog') @Requires('endpoint:read')
  catalog(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.catalog(this.ctx.manager, p.tenantId, q); }

  @Post('catalog') @Requires('endpoint:agent_manage')
  add(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.addEntry(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('catalog/:id/deactivate') @Requires('endpoint:agent_manage')
  deactivate(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.deactivate(this.ctx.manager, p.tenantId, p.userId, id); }

  @Post('plan') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Dry run {software_id, device_ids?}; writes nothing' })
  plan(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.plan(this.ctx.manager, p.tenantId, obj(b)); }

  @Post('deploy') @Requires('response:recommend')
  @ApiOperation({ summary: 'Propose INSTALL_SOFTWARE {software_id, device_ids}: one response action per eligible device' })
  deploy(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.deploy(this.ctx.manager, p, obj(b)); }

  @Get('deployments/funnel') @Requires('endpoint:read')
  funnel(@CurrentUser() p: Principal) { return this.svc.funnel(this.ctx.manager, p.tenantId); }

  @Get('deployments') @Requires('endpoint:read')
  deployments(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.deployments(this.ctx.manager, p.tenantId, q); }

  @Get('providers') @Requires('endpoint:read')
  providers(@CurrentUser() p: Principal) { return this.svc.providers(this.ctx.manager, p.tenantId); }
}

@ApiTags('endpoint-management')
@Controller('api/v1/endpoint-management')
export class EndpointDeploymentController {
  constructor(private readonly svc: FleetOpsService, private readonly ctx: TenantContext) {}

  @Get('deployment/capabilities') @Requires('endpoint:read')
  capabilities(@CurrentUser() p: Principal) { return this.svc.capabilities(this.ctx.manager, p.tenantId); }

  @Get('deployment/package') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Agent enrolment package: releases, active tokens (never the secret), install commands' })
  pkg(@CurrentUser() p: Principal) { return this.svc.enrolmentPackage(this.ctx.manager, p.tenantId); }

  @Get('deployment/tools') @Requires('endpoint:read')
  tools(@CurrentUser() p: Principal) { return this.svc.tools(this.ctx.manager, p.tenantId); }

  @Get('deployment/tools/:tool/package') @Requires('endpoint:read')
  toolPackage(@CurrentUser() p: Principal, @Param('tool') tool: string) { return this.svc.toolPackage(this.ctx.manager, p.tenantId, tool); }

  @Get('endpoints-owners') @Requires('endpoint:read')
  owners(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.owners(this.ctx.manager, p.tenantId, q); }

  @Post('refresh-lifecycle') @Requires('endpoint:agent_manage')
  refresh(@CurrentUser() p: Principal) { return this.svc.refreshLifecycle(this.ctx.manager, p.tenantId, p.userId); }

  @Post('sync') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Make the endpoint inventory agree with the SecurityIQ agent fleet' })
  sync(@CurrentUser() p: Principal) { return this.svc.sync(this.ctx.manager, p.tenantId, p.userId); }
}

@ApiTags('sensor-rollout')
@Controller('api/v1/sensor-rollout')
export class SensorRolloutController {
  constructor(private readonly svc: FleetOpsService, private readonly ctx: TenantContext) {}

  @Get('candidates') @Requires('endpoint:read')
  candidates(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.candidates(this.ctx.manager, p.tenantId, q); }

  @Get('prerequisites') @Requires('endpoint:read')
  prerequisites(@CurrentUser() p: Principal) { return this.svc.prerequisites(this.ctx.manager, p.tenantId); }

  @Get('scope') @Requires('endpoint:read')
  scope(@CurrentUser() p: Principal) { return this.svc.scope(this.ctx.manager, p.tenantId); }

  @Get('status') @Requires('endpoint:read')
  status(@CurrentUser() p: Principal) { return this.svc.status(this.ctx.manager, p.tenantId); }

  @Post('pilot') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Request pilot installs {candidates, method: ticket|software_distribution, note?}; tracked, nothing is pushed' })
  pilot(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.requestPilot(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('pilot/:deviceId/retry') @Requires('endpoint:agent_manage')
  retry(@CurrentUser() p: Principal, @Param('deviceId') key: string) { return this.svc.retry(this.ctx.manager, p.tenantId, p.userId, key); }
}

/**
 * Registered BEFORE the identity module's `api/v1/endpoints/:deviceId`
 * (app.module.ts), so `endpoints/config-baselines` and
 * `endpoints/firewall-status` are not taken for device ids.
 */
@ApiTags('endpoints')
@Controller('api/v1')
export class EndpointViewsController {
  constructor(private readonly fleet: FleetOpsService, private readonly hygiene: HygieneService, private readonly jobs: AgentJobsService,
    private readonly ctx: TenantContext) {}

  @Get('endpoints/config-baselines') @Requires('endpoint:read')
  configBaselines(@CurrentUser() p: Principal) { return this.fleet.configBaselines(this.ctx.manager, p.tenantId); }

  @Get('endpoints/firewall-status') @Requires('endpoint:read')
  firewallStatus(@CurrentUser() p: Principal, @Query() q: Q) { return this.fleet.firewallStatus(this.ctx.manager, p.tenantId, q); }

  @Get('endpoints/:deviceId/software') @Requires('endpoint:read')
  software(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.hygiene.deviceSoftware(this.ctx.manager, p.tenantId, id); }

  @Get('endpoints/:deviceId/360') @Requires('endpoint:read')
  e360(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.fleet.endpoint360(this.ctx.manager, p.tenantId, id); }

  @Get('endpoints/:deviceId/agent-jobs') @Requires('endpoint:read')
  jobHistory(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Query() q: Q) { return this.jobs.history(this.ctx.manager, p.tenantId, id, q); }

  @Post('endpoints/:deviceId/agent-jobs') @Requires('endpoint:live_query')
  @ApiOperation({ summary: 'Queue a read-only job {job_id} from the catalogue (RUN_APPROVED_QUERY)' })
  queueJob(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Body() b: unknown) {
    return this.jobs.queue(this.ctx.manager, p.tenantId, p.userId, id, obj(b));
  }

  @Get('endpoint-security/endpoints/:deviceId/usb-history') @Requires('endpoint:read')
  usb(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Query() q: Q) { return this.fleet.usbHistory(this.ctx.manager, p.tenantId, id, q); }

  @Get('reporting/coverage') @Requires('report:read')
  reportingCoverage(@CurrentUser() p: Principal) { return this.fleet.reportingCoverage(this.ctx.manager, p.tenantId); }

  @Get('integrations/coverage') @Requires('report:read')
  @ApiOperation({ summary: 'Incumbent tools mapped to SecurityIQ agent modules, with live coverage' })
  integrationsCoverage(@CurrentUser() p: Principal) { return this.fleet.integrationsCoverage(this.ctx.manager, p.tenantId); }
}

@ApiTags('agent-jobs')
@Controller('api/v1/agent-jobs')
export class AgentJobsController {
  constructor(private readonly svc: AgentJobsService, private readonly ctx: TenantContext) {}

  @Get('catalogue') @Requires('endpoint:read')
  catalogue() { return this.svc.catalogue(); }

  @Get(':jobKey') @Requires('endpoint:live_query')
  get(@CurrentUser() p: Principal, @Param('jobKey') key: string) { return this.svc.get(this.ctx.manager, p.tenantId, key, true); }

  @Post(':jobKey/cancel') @Requires('endpoint:live_query')
  cancel(@CurrentUser() p: Principal, @Param('jobKey') key: string) { return this.svc.cancel(this.ctx.manager, p.tenantId, p.userId, key); }
}
