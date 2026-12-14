import { BadRequestException, Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { AuditService } from '../../common/audit/audit.service';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Endpoint } from '../../entities';
import { EndpointManagementService, FleetFilters } from './endpoint-management.service';
import { EndpointPolicyService } from './endpoint-policy.service';
import { EndpointReportsService } from './endpoint-reports.service';
import { AGENT_STATUSES } from './agent-status';

/**
 * Central endpoint & device management API.
 *
 * ── WHAT IS NOT HERE ─────────────────────────────────────────────────────────
 * `/api/v1/endpoints` already exists and is left exactly as it is — it serves
 * the D1 identity-confidence view, and other screens depend on its shape.
 * This controller mounts alongside it rather than changing it.
 *
 * Read routes take the EXISTING `endpoint:read`. Agent status, module health
 * and isolation come from the SecurityIQ agent's records (agent-status.ts).
 * Enrolment, policy, revocation and response live in Agent Fleet
 * (agent-control); there is no second path to them here.
 */
@ApiTags('endpoint-management')
@Controller('api/v1/endpoint-management')
export class EndpointManagementController {
  constructor(
    private readonly fleet: EndpointManagementService,
    private readonly reports: EndpointReportsService,
    private readonly policy: EndpointPolicyService,
    private readonly audit: AuditService,
    private readonly ctx: TenantContext,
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
  @ApiOperation({ summary: 'Endpoint table: employee, device, OS, agent status, last heartbeat, risk' })
  list(@CurrentUser() principal: Principal, @Query() query: FleetFilters) {
    return this.fleet.list(principal, query);
  }

  @Get('endpoints/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Endpoint detail — employee, device, agents, posture, findings' })
  detail(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.fleet.detail(principal, deviceId);
  }

  @Get('anomalies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Missing, offline, outdated, revoked, isolated, degraded and never-reported agents' })
  anomalies(@CurrentUser() principal: Principal) {
    return this.fleet.anomalies(principal);
  }

  // ── Policy (§7) ────────────────────────────────────────────────────────────

  @Get('policy')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Agent policy device groups and what each agent module enforces' })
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
      agentStatuses: AGENT_STATUSES,
    };
  }
}
