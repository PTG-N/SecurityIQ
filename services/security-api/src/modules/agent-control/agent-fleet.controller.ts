import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentCommandService, toWireCommand } from './agent-command.service';
import { AgentFleetService } from './agent-fleet.service';
import { autoQuarantineView } from './wire/auto-quarantine';

/**
 * Read APIs for the console's "Agent Fleet" section (decision 12), and the
 * restore of an AUTOMATIC quarantine (decision 10). Same rules as the admin
 * controller: user principals, capability checks, the tenancy interceptor
 * binds the tenant and every query goes through `ctx.manager` with the
 * principal's tenant. Shapes of the console's routes are those of
 * docs/agent/proposals/console-missing-apis.md.
 */
@ApiTags('agent-control')
@Controller('api/v1/agent-control/admin')
export class AgentFleetController {
  constructor(
    private readonly ctx: TenantContext,
    private readonly fleet: AgentFleetService,
    private readonly commands: AgentCommandService,
  ) {}

  @Get('fleet/overview')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet overview: devices by status, connectivity, health, isolation and key state; module health; versions; groups' })
  overview(@CurrentUser() p: Principal) {
    return this.fleet.overview(this.ctx.manager, p.tenantId);
  }

  /**
   * console-missing-apis.md §1. Query: `q` (hostname or device id,
   * case-insensitive, at most 200 characters), `state` (online|stale|
   * isolated|revoked|reenrolment_needed), `device_group` (exact), `limit`
   * (1–500, default 50), `offset`. Ordered by hostname, then device id.
   */
  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Device list with states, health, last heartbeat, isolation and key state; search, filters, paging' })
  devices(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    return this.fleet.devices(this.ctx.manager, p.tenantId, query ?? {});
  }

  @Get('fleet/devices/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'One device: states, target and applied policy, recent commands with results, automatic quarantines' })
  device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query() query: Record<string, unknown>) {
    return this.fleet.device(this.ctx.manager, p.tenantId, String(deviceId ?? ''), query ?? {});
  }

  // ── Automatic quarantine (decision 10) ──────────────────────────────────

  /** Query: `device_id`, `outcome` (quarantined|failed), `q` (path, hash, detection, hostname), `limit`, `offset`. */
  @Get('quarantines')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Files the agents quarantined automatically (file, hash, detection, restore state)' })
  quarantines(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    return this.fleet.autoQuarantines(this.ctx.manager, p.tenantId, query ?? {});
  }

  @Get('devices/:deviceId/quarantines')
  @Requires('endpoint:read')
  @ApiOperation({ summary: "One device's automatic quarantines" })
  deviceQuarantines(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query() query: Record<string, unknown>) {
    return this.fleet.autoQuarantines(this.ctx.manager, p.tenantId, query ?? {}, String(deviceId ?? ''));
  }

  /**
   * Issue RESTORE_FILE for a file the device quarantined automatically.
   * Body: `reason` (required), optional `lifetime_seconds`. Needs
   * `response:execute`; one person, audited (decision 11). The quarantine
   * id must be one the device reported; nothing else comes from the body.
   */
  @Post('devices/:deviceId/quarantines/:quarantineId/restore')
  @Requires('response:execute')
  @ApiOperation({ summary: 'Restore an automatically quarantined file (RESTORE_FILE); reason required; audited' })
  async restore(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Param('quarantineId') quarantineId: string,
    @Body() body: { reason?: string; lifetime_seconds?: number },
  ) {
    const r = await this.commands.issueAutoQuarantineRestore(this.ctx.manager, {
      tenantId: p.tenantId, deviceId: String(deviceId ?? ''), quarantineId: String(quarantineId ?? ''),
      reason: String(body?.reason ?? ''), actor: p.userId, lifetimeSeconds: body?.lifetime_seconds,
    });
    return { ...toWireCommand(r.command), status: r.command.status, quarantine: autoQuarantineView(r.item) };
  }

  // ── Policies ────────────────────────────────────────────────────────────

  /** Query: `device_group` (absent = tenant default). The policy those devices receive, with its sections. */
  @Get('policies/target')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The policy a device group receives (its own newest, else the tenant default), with contents' })
  policyTarget(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    return this.fleet.policyFor(this.ctx.manager, p.tenantId, query ?? {});
  }

  /** console-missing-apis.md §3. Declared after `policies/target`, which it would otherwise match. */
  @Get('policies/:version')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'One published policy version, with its contents' })
  policyVersion(@CurrentUser() p: Principal, @Param('version') version: string) {
    return this.fleet.policyVersion(this.ctx.manager, p.tenantId, String(version ?? ''));
  }

  @Get('policy-groups')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Device groups with a policy (null = tenant default): newest version and devices targeted' })
  policyGroups(@CurrentUser() p: Principal) {
    return this.fleet.policyGroups(this.ctx.manager, p.tenantId);
  }

  // ── Releases, software, rotation ────────────────────────────────────────

  /** console-missing-apis.md §4. Query: optional `kind` (ARTIFACT_KIND_…). Newest first. */
  @Get('artifacts')
  @Requires('endpoint:read')
  @ApiOperation({ summary: "This tenant's pushed artefact releases (rule bundles, YARA and hash sets, catalogues, agent binary)" })
  releases(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    return this.fleet.releases(this.ctx.manager, p.tenantId, query ?? {});
  }

  /** console-missing-apis.md §5. */
  @Get('software-packages')
  @Requires('endpoint:read')
  @ApiOperation({ summary: "This tenant's software catalogue (packages it published)" })
  softwarePackages(@CurrentUser() p: Principal) {
    return this.fleet.softwarePackages(this.ctx.manager, p.tenantId);
  }

  /** console-missing-apis.md §6. 404 when no rotation is active. */
  @Get('command-key/rotations/active/devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Devices not yet on the active rotation key (pending or flagged for re-enrolment)' })
  rotationPending(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    return this.fleet.rotationPendingDevices(this.ctx.manager, p.tenantId, query ?? {});
  }
}
