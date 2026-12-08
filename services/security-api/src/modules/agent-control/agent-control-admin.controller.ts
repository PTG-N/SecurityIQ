import { Body, Controller, Get, NotFoundException, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentCertificate, AgentHeartbeat, AgentPolicy, DeviceAgent } from '../../entities';
import { AgentCommandService, toWireCommand } from './agent-command.service';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { AgentPolicyService } from './agent-policy.service';

/**
 * Operator endpoints for the agent control plane. Normal user principals,
 * normal capability checks; the tenancy interceptor binds the tenant, so
 * every query here goes through `ctx.manager`.
 *
 * Deliberately absent: any way to issue a response action (kill, quarantine,
 * isolate…) directly. Those go through the response layer, its eight decision
 * gates and the dispatcher — there is no shortcut around them here.
 */
@ApiTags('agent-control')
@Controller('api/v1/agent-control/admin')
export class AgentControlAdminController {
  constructor(
    private readonly ctx: TenantContext,
    private readonly enrolment: AgentEnrolmentService,
    private readonly commands: AgentCommandService,
    private readonly policies: AgentPolicyService,
  ) {}

  @Post('enrolment-tokens')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create a single-use enrolment token (shown once)' })
  createToken(@CurrentUser() p: Principal, @Body() body: { label?: string; ttl_hours?: number }) {
    return this.enrolment.createToken(this.ctx.manager, p.tenantId, p.userId,
      typeof body?.label === 'string' ? body.label : null, Number(body?.ttl_hours ?? 24));
  }

  @Post('enrolment-tokens/:id/revoke')
  @Requires('endpoint:agent_manage')
  async revokeToken(@CurrentUser() p: Principal, @Param('id') id: string) {
    await this.enrolment.revokeToken(this.ctx.manager, p.tenantId, p.userId, id);
    return { revoked: true };
  }

  @Get('devices/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Agent enrolment, latest heartbeat and certificates for one device' })
  async device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) {
    const m = this.ctx.manager;
    const agent = await m.findOne(DeviceAgent, { where: { tenantId: p.tenantId, deviceId } });
    if (!agent) throw new NotFoundException(`Device ${deviceId} has no enrolled agent.`);
    const heartbeat = await m.findOne(AgentHeartbeat, { where: { tenantId: p.tenantId, deviceId } });
    const certificates = await m.find(AgentCertificate, {
      where: { tenantId: p.tenantId, deviceId }, order: { createdAt: 'DESC' }, take: 20,
      select: ['id', 'status', 'serial', 'fingerprintSha256', 'notBefore', 'notAfter', 'revokedAt', 'revocationReason', 'createdAt'],
    });
    const latestPolicy = await m.findOne(AgentPolicy, { where: { tenantId: p.tenantId }, order: { version: 'DESC' } });
    return {
      agent: { deviceId, hostname: agent.hostname, platform: agent.platform, agentVersion: agent.agentVersion,
        keyBackend: agent.keyBackend, status: agent.status, enrolledAt: agent.enrolledAt, lastHeartbeatAt: agent.lastHeartbeatAt },
      heartbeat,
      certificates,
      policy: { latest: latestPolicy?.version ?? null, applied: heartbeat?.policyVersionApplied ?? null, errors: heartbeat?.policyErrors ?? null },
    };
  }

  @Get('devices/:deviceId/commands')
  @Requires('endpoint:read')
  async listCommands(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query('limit') limit?: string) {
    const rows = await this.commands.listForDevice(this.ctx.manager, p.tenantId, deviceId, Number(limit ?? 100) || 100);
    return { items: rows.map((c) => ({ ...toWireCommand(c), status: c.status, result: c.result,
      issued_by: c.issuedBy, delivered_at: c.deliveredAt, delivery_count: c.deliveryCount,
      finished_at: c.finishedAt, response_action_id: c.responseActionId })) };
  }

  @Post('devices/:deviceId/commands')
  @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Issue a command that needs no approval (REFRESH_POLICY, RUN_APPROVED_QUERY, SCAN_PATH)' })
  async issueCommand(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string,
    @Body() body: { type?: string; params?: Record<string, unknown>; lifetime_seconds?: number },
  ) {
    const command = await this.commands.issueOperatorCommand(this.ctx.manager, {
      tenantId: p.tenantId, deviceId, type: String(body?.type ?? ''), params: body?.params ?? {},
      lifetimeSeconds: body?.lifetime_seconds, actor: p.userId,
    });
    return { ...toWireCommand(command), status: command.status };
  }

  @Post('devices/:deviceId/certificates/:id/revoke')
  @Requires('endpoint:agent_manage')
  async revokeCertificate(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Param('id') id: string,
    @Body() body: { reason?: string },
  ) {
    await this.enrolment.revokeCertificate(this.ctx.manager, p.tenantId, p.userId, deviceId, id, String(body?.reason ?? ''));
    return { revoked: true };
  }

  @Post('policies')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish a new signed agent policy version for the tenant' })
  async publishPolicy(@CurrentUser() p: Principal, @Body() body: { sections?: unknown }) {
    const policy = await this.policies.publish(this.ctx.manager, p.tenantId, p.userId, body?.sections);
    return { version: String(policy.version), sections: Object.keys(policy.sections) };
  }
}
