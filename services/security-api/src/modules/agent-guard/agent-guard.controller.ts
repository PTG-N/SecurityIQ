import { Body, Controller, Get, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentGuardService } from './guard.service';
import { AgentRolloutService } from './rollout.service';
import { AgentTamperService } from './tamper.service';

type Q = Record<string, unknown>;
const obj = (b: unknown): Q => (b && typeof b === 'object' && !Array.isArray(b) ? (b as Q) : {});

/**
 * Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md, scope/agentctl.md):
 * agent control and guardrails. Reads need endpoint:read; changes
 * endpoint:agent_manage; approving a two-person request response:approve
 * and a different identity than the requester (also a CHECK in the table).
 */
@ApiTags('agent-guard')
@Controller('api/v1/agent-guard')
export class AgentGuardController {
  constructor(
    private readonly svc: AgentGuardService,
    private readonly rollouts: AgentRolloutService,
    private readonly tamperSvc: AgentTamperService,
    private readonly ctx: TenantContext,
  ) {}

  @Get('settings') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Guardrail settings, the hard limits they must stay within, and where offline codes come from' })
  settings(@CurrentUser() p: Principal) { return this.svc.settings(this.ctx.manager, p.tenantId); }

  @Put('settings') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Change guardrail settings within the hard limits (refused beyond them); republishes the agentctl section' })
  updateSettings(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.updateSettings(this.ctx.manager, p.tenantId, p.userId, b); }

  @Get('decisions') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Every guardrail decision: outcome, rule, device_id, limit, offset' })
  decisions(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.decisions(this.ctx.manager, p.tenantId, q); }

  @Get('protected-assets') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Protected devices, tags, processes and paths; the devices they cover' })
  protectedAssets(@CurrentUser() p: Principal) { return this.svc.protectedAssets(this.ctx.manager, p.tenantId); }

  @Post('protected-assets') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Protect {kind: device|tag|process|path, value, reason}; removal is a two-person request (protected_removal)' })
  addProtected(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.addProtected(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Get('requests') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Two-person requests (kind, state); secrets are never listed' })
  requests(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.requests(this.ctx.manager, p.tenantId, q); }

  @Post('requests') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Request {kind, reason, params}: uninstall_token, offline_code, kill_switch, protected_override, protected_removal, blast_radius, group_safe_mode' })
  createRequest(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.createRequest(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('requests/:id/approve') @Requires('response:approve')
  @ApiOperation({ summary: 'Approve as a second person and carry it out (token, code, kill switch, override, ...)' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.approveRequest(this.ctx.manager, p.tenantId, p.userId, id); }

  @Post('requests/:id/reject') @Requires('response:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() b: unknown) { return this.svc.rejectRequest(this.ctx.manager, p.tenantId, p.userId, id, obj(b)); }

  @Get('requests/:id/secret') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'The uninstall token or offline code of an approved request: requester or approver only, audited' })
  secret(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.requestSecret(this.ctx.manager, p.tenantId, p.userId, id); }

  @Get('kill-switches') @Requires('endpoint:read')
  killSwitches(@CurrentUser() p: Principal) { return this.svc.killSwitches(this.ctx.manager, p.tenantId); }

  @Get('safe-mode') @Requires('endpoint:read')
  safeMode(@CurrentUser() p: Principal) { return this.svc.safeMode(this.ctx.manager, p.tenantId); }

  @Post('devices/:deviceId/safe-mode') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'SET_SAFE_MODE {state: on|off, reason} to one device (groups: request group_safe_mode)' })
  setSafeMode(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Body() b: unknown) {
    return this.svc.setDeviceSafeMode(this.ctx.manager, p.tenantId, p.userId, id, obj(b));
  }

  @Get('devices/:deviceId/guard') @Requires('endpoint:read')
  @ApiOperation({ summary: 'One device: guard state the agent reported, module states, protection, safe mode, offline code' })
  deviceGuard(@CurrentUser() p: Principal, @Param('deviceId') id: string) { return this.svc.deviceGuard(this.ctx.manager, p.tenantId, id); }

  @Get('modules') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Module on/off per group and each module state per device' })
  modules(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.modules(this.ctx.manager, p.tenantId, q); }

  @Put('modules') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Turn modules on or off for a group {device_group, modules: {name: true|false|null}} (signed policy)' })
  setModules(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.setModules(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Get('breakers') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Circuit breakers the agents reported (latest per device and module)' })
  breakers(@CurrentUser() p: Principal) { return this.svc.breakers(this.ctx.manager, p.tenantId); }

  @Post('breakers/reset') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'RESET_CIRCUIT_BREAKER {device_id, module|all}' })
  resetBreaker(@CurrentUser() p: Principal, @Body() b: unknown) { return this.svc.resetBreaker(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Get('tamper') @Requires('endpoint:read')
  @ApiOperation({ summary: 'agent_tamper events (days, device_id)' })
  tamper(@CurrentUser() p: Principal, @Query() q: Q) { return this.svc.tamper(this.ctx.manager, p.tenantId, q); }

  @Post('tamper/sweep') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Run the tamper and silence alert sweep now (it also runs every minute)' })
  tamperSweep(@CurrentUser() p: Principal) { return this.tamperSvc.alertsFor(this.ctx.manager, p.tenantId); }

  @Get('rollouts') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Staged agent-binary rollouts and group version pins' })
  listRollouts(@CurrentUser() p: Principal) { return this.rollouts.list(this.ctx.manager, p.tenantId); }

  @Post('rollouts') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Roll out a published agent version {version, rings?, soak_minutes?, thresholds?, pilot_groups?}' })
  createRollout(@CurrentUser() p: Principal, @Body() b: unknown) { return this.rollouts.create(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('rollouts/evaluate') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Evaluate ring health now (it also runs every minute): advance, complete or roll back' })
  evaluate(@CurrentUser() p: Principal) { return this.rollouts.evaluate(this.ctx.manager, p.tenantId); }

  @Post('rollouts/:id/:action') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'pause | resume | halt | rollback {reason}' })
  transition(@CurrentUser() p: Principal, @Param('id') id: string, @Param('action') action: string, @Body() b: unknown) {
    return this.rollouts.transition(this.ctx.manager, p.tenantId, p.userId, id, action, obj(b));
  }

  @Get('pins') @Requires('endpoint:read')
  async pins(@CurrentUser() p: Principal) { return { items: (await this.rollouts.list(this.ctx.manager, p.tenantId)).pins }; }

  @Put('pins') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Pin a group to a version {device_group, version|null, reason}' })
  setPin(@CurrentUser() p: Principal, @Body() b: unknown) { return this.rollouts.setPin(this.ctx.manager, p.tenantId, p.userId, obj(b)); }

  @Post('publish') @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Republish the agentctl section to every group now' })
  publish(@CurrentUser() p: Principal) { return this.svc.publishAgentctl(this.ctx.manager, p.tenantId, p.userId); }
}
