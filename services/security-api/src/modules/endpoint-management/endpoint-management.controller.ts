import { BadRequestException, Body, Controller, Get, Param, Patch, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Endpoint } from '../../entities';
import { DeploymentPlatform } from './deployment/deployment-adapter';
import { DeploymentService } from './deployment/deployment.service';
import { EndpointManagementService, FleetFilters } from './endpoint-management.service';
import { EndpointPolicyService } from './endpoint-policy.service';
import { EndpointReportsService } from './endpoint-reports.service';
import { WazuhSyncService } from './wazuh-sync.service';

/**
 * Central endpoint & device management API.
 *
 * ── WHAT IS NOT HERE ─────────────────────────────────────────────────────────
 * `/api/v1/endpoints` already exists and is left exactly as it is — it serves
 * the D1 identity-confidence view, and other screens depend on its shape.
 * This controller mounts alongside it rather than changing it.
 *
 * Read routes take the EXISTING `endpoint:read`. Only genuine write actions
 * against the estate take `endpoint:agent_manage`, and every one of those is
 * audited before it acts.
 */
@ApiTags('endpoint-management')
@Controller('api/v1/endpoint-management')
export class EndpointManagementController {
  constructor(
    private readonly fleet: EndpointManagementService,
    private readonly reports: EndpointReportsService,
    private readonly policy: EndpointPolicyService,
    private readonly sync: WazuhSyncService,
    private readonly deployment: DeploymentService,
    private readonly audit: AuditService,
    private readonly ctx: TenantContext,
    @InjectDataSource() private readonly dataSource: DataSource,
  ) {}

  // ── Fleet views (§4) ───────────────────────────────────────────────────────

  @Get('overview')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet dashboard — employees, devices, managed endpoints, agent health' })
  overview(@CurrentUser() principal: Principal) {
    return this.fleet.overview(principal);
  }

  @Get('endpoints')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Endpoint table: employee, device, OS, agent, status, last seen, risk' })
  list(@CurrentUser() principal: Principal, @Query() query: FleetFilters) {
    return this.fleet.list(principal, query);
  }

  @Get('endpoints/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Endpoint detail — employee, device, agents, posture, findings' })
  detail(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.fleet.detail(principal, deviceId);
  }

  @Patch('endpoints/:deviceId/scan-target')
  @Requires('endpoint:write')
  @ApiOperation({ summary: 'Set the scanner-reachable address for one endpoint' })
  async setScanTarget(
    @CurrentUser() principal: Principal,
    @Param('deviceId') deviceId: string,
    @Body() body: { scanTarget: string | null },
  ) {
    const target = body?.scanTarget === null ? null : body?.scanTarget?.trim();
    if (target !== null && (!target || target.length > 255 || /\s|:\/\//.test(target))) {
      throw new BadRequestException('scanTarget must be a hostname or IP address without a scheme, path, or whitespace.');
    }
    const endpoint = await this.ctx.manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId },
    });
    if (!endpoint) throw new BadRequestException(`Endpoint ${deviceId} not found.`);
    const before = endpoint.scanTarget;
    endpoint.scanTarget = target;
    await this.ctx.manager.save(endpoint);
    await this.audit.append(this.ctx.manager, {
      tenantId: principal.tenantId, actor: principal.userId,
      action: 'endpoint.scan_target.updated', targetType: 'endpoint', targetId: deviceId,
      payload: { before, after: target },
    });
    return { deviceId, scanTarget: endpoint.scanTarget };
  }

  @Get('anomalies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Missing, offline, outdated, duplicate and never-connected agents' })
  anomalies(@CurrentUser() principal: Principal) {
    return this.fleet.anomalies(principal);
  }

  // ── Policy (§7) ────────────────────────────────────────────────────────────

  @Get('policy')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Agent groups and the corporate endpoint policy Wazuh enforces' })
  policyGroups(@CurrentUser() principal: Principal) {
    return this.policy.groups(principal);
  }

  @Get('policy/coverage')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-capability coverage, measured by signal arrival' })
  policyCoverage(@CurrentUser() principal: Principal) {
    return this.policy.coverage(principal);
  }

  // ── Reports (§10) ──────────────────────────────────────────────────────────

  @Get('reports')
  @Requires('report:read')
  @ApiOperation({ summary: 'The endpoint report catalogue' })
  reportCatalogue() {
    return this.reports.catalogue();
  }

  @Get('reports/:key')
  @Requires('report:read')
  @ApiOperation({ summary: 'Run one endpoint report' })
  report(@CurrentUser() principal: Principal, @Param('key') key: string) {
    switch (key) {
      case 'coverage': return this.reports.coverage(principal);
      case 'inventory': return this.reports.inventory(principal);
      case 'agent-health': return this.reports.agentHealth(principal);
      case 'unmanaged': return this.reports.unmanaged(principal);
      case 'offline': return this.reports.offline(principal);
      case 'version-compliance': return this.reports.versionCompliance(principal);
      case 'security-posture': return this.reports.securityPosture(principal);
      default:
        throw new BadRequestException({
          type: 'https://securityiq/errors/unknown-report',
          title: 'Unknown report', status: 400,
          detail: `No endpoint report '${key}'. Available: ${
            this.reports.catalogue().items.map((r) => r.key).join(', ')}.`,
        });
    }
  }

  // ── Deployment (§8) ────────────────────────────────────────────────────────

  @Get('deployment/capabilities')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Which deployment platforms can actually install an agent' })
  deploymentCapabilities() {
    return this.deployment.capabilities();
  }

  @Get('deployment/package')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Enrolment package, configuration and instructions. Installs nothing.' })
  enrollmentPackage(
    @Query('platform') platform: string,
    @Query('agentGroup') agentGroup?: string,
  ) {
    if (!['windows', 'darwin', 'linux'].includes(platform)) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/invalid-platform',
        title: 'Invalid platform', status: 400,
        detail: `platform must be one of windows, darwin, linux. Received '${platform}'.`,
      });
    }
    return this.deployment.enrollmentPackage(platform as any, agentGroup);
  }

  /**
   * Ask a configured platform to install the agent on one endpoint.
   *
   * Audited BEFORE dispatch, with the reason the caller gave. Auditing after
   * the fact loses exactly the records that matter: the deployment that hung,
   * and the one someone later denies requesting.
   */
  @Post('deployment/deploy')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Delegate agent installation to a deployment platform' })
  async deploy(
    @CurrentUser() principal: Principal,
    @Body() body: { deviceId: string; platform: DeploymentPlatform; agentGroup?: string; reason: string },
  ) {
    if (!body?.reason?.trim()) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/reason-required',
        title: 'Reason required', status: 400,
        detail: 'Deploying software to someone\'s machine requires a stated reason. It is recorded in the audit trail.',
      });
    }

    const endpoint = await this.ctx.manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId: body.deviceId },
    });
    if (!endpoint) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/unknown-endpoint',
        title: 'Unknown endpoint', status: 400,
        detail: `No endpoint '${body.deviceId}' in this tenant.`,
      });
    }

    await this.audit.append(this.ctx.manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: 'endpoint.agent_deployment_requested',
      targetType: 'endpoint',
      targetId: endpoint.deviceId,
      payload: {
        platform: body.platform, hostname: endpoint.hostname,
        agentGroup: body.agentGroup ?? null, reason: body.reason,
      },
    });

    const result = await this.deployment.deploy(body.platform, {
      deviceId: endpoint.deviceId,
      hostname: endpoint.hostname,
      platform: (endpoint.platform as any) ?? 'linux',
      agentGroup: body.agentGroup,
      reason: body.reason,
    });

    await this.audit.append(this.ctx.manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: 'endpoint.agent_deployment_result',
      targetType: 'endpoint',
      targetId: endpoint.deviceId,
      payload: { ...result, reason: body.reason },
    });

    return result;
  }

  // ── Sync (§5) ──────────────────────────────────────────────────────────────

  @Post('sync')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Project current Wazuh agent state onto the endpoint inventory' })
  async syncNow(@CurrentUser() principal: Principal) {
    const result = await this.sync.syncTenant(principal.tenantId);

    await this.audit.append(this.ctx.manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: 'endpoint.agent_sync',
      targetType: 'tenant',
      targetId: principal.tenantId,
      payload: {
        agentsSeen: result.agentsSeen, updated: result.endpointsUpdated,
        created: result.endpointsCreated, skipped: result.skipped, detail: result.detail,
      },
    });

    return result;
  }

  /**
   * Re-derive lifecycle without contacting Wazuh.
   *
   * An agent becomes OFFLINE because time passed, not because Wazuh said so.
   * Without this, an endpoint last synced while healthy would read ACTIVE
   * indefinitely once the manager became unreachable.
   */
  @Post('refresh-lifecycle')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Recompute agent lifecycle from stored state and elapsed time' })
  async refreshLifecycle(@CurrentUser() principal: Principal) {
    const changed = await this.sync.refreshLifecycle(this.ctx.manager, principal.tenantId);

    await this.audit.append(this.ctx.manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: 'endpoint.lifecycle_refreshed',
      targetType: 'tenant',
      targetId: principal.tenantId,
      payload: { changed },
    });

    return { changed, note: 'Lifecycle recomputed from stored agent state and elapsed time.' };
  }

  // ── Ownership (§3) ─────────────────────────────────────────────────────────

  /**
   * Link a device to the employee who uses it.
   *
   * This is the relationship §3 asks for, and it is a deliberate administrative
   * act: attributing a machine to a person changes who gets contacted when that
   * machine misbehaves.
   */
  @Post('endpoints/:deviceId/owner')
  @Requires('endpoint:write')
  @ApiOperation({ summary: 'Assign the employee who owns a device' })
  async assignOwner(
    @CurrentUser() principal: Principal,
    @Param('deviceId') deviceId: string,
    @Body() body: { ownerPrincipalId: string | null; locationId?: string | null },
  ) {
    const manager = this.ctx.manager;
    const endpoint = await manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId },
    });
    if (!endpoint) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/unknown-endpoint',
        title: 'Unknown endpoint', status: 400,
        detail: `No endpoint '${deviceId}' in this tenant.`,
      });
    }

    const before = {
      ownerPrincipalId: endpoint.ownerPrincipalId,
      locationId: endpoint.locationId,
    };

    endpoint.ownerPrincipalId = body.ownerPrincipalId ?? null;
    if (body.locationId !== undefined) endpoint.locationId = body.locationId;
    await manager.save(Endpoint, endpoint);

    await this.audit.append(manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: 'endpoint.owner_assigned',
      targetType: 'endpoint',
      targetId: deviceId,
      payload: { before, after: { ownerPrincipalId: endpoint.ownerPrincipalId, locationId: endpoint.locationId } },
    });

    return { deviceId, ownerPrincipalId: endpoint.ownerPrincipalId, locationId: endpoint.locationId };
  }

  // ── Filter facets ──────────────────────────────────────────────────────────

  @Get('facets')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Filter values that actually exist in this tenant' })
  async facets(@CurrentUser() principal: Principal) {
    const m = this.ctx.manager;
    const t = principal.tenantId;
    const [platforms, classes, departments, locations] = await Promise.all([
      m.query(`SELECT DISTINCT platform AS v FROM endpoint WHERE tenant_id = $1 AND platform IS NOT NULL ORDER BY 1`, [t]),
      m.query(`SELECT DISTINCT device_class AS v FROM endpoint WHERE tenant_id = $1 AND device_class IS NOT NULL ORDER BY 1`, [t]),
      m.query(
        `SELECT DISTINCT d AS v FROM (
           SELECT department AS d FROM identity_principal WHERE tenant_id = $1 AND department IS NOT NULL
           UNION SELECT business_unit FROM endpoint WHERE tenant_id = $1 AND business_unit IS NOT NULL
         ) x WHERE d IS NOT NULL ORDER BY 1`, [t]),
      m.query(`SELECT id, name FROM location WHERE tenant_id = $1 ORDER BY name`, [t]),
    ]);

    return {
      platforms: platforms.map((r: any) => r.v),
      deviceClasses: classes.map((r: any) => r.v),
      departments: departments.map((r: any) => r.v),
      locations,
      managementStates: ['managed', 'unmanaged', 'unsupported', 'decommissioned', 'unknown'],
      lifecycleStates: ['ACTIVE', 'OFFLINE', 'ENROLL', 'UPGRADE_REQUIRED', 'DISABLED', 'DECOMMISSIONED', 'NO_AGENT'],
    };
  }
}
