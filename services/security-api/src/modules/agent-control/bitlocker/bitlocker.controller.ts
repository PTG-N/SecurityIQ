import { Body, Controller, Get, Header, HttpCode, Param, Post, Put, Query, Req, Res, UseGuards } from '@nestjs/common';
import { ApiExcludeController, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../../common/auth/principal';
import { TenantContext } from '../../../common/tenancy/tenant-context';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-request.guard';
import { AgentDeviceContext } from '../agent-tenancy';
import { BitLockerService } from './bitlocker.service';

/**
 * BitLocker escrow and retrieval (decision 17, SME MGT-02.1;
 * docs/agent/BITLOCKER-RANSOMWARE.md 2). Console: BitLocker.
 * Turning BitLocker on is the gated response action ENABLE_BITLOCKER
 * (POST /api/v1/response/actions; two people, eight gates).
 */
@ApiTags('bitlocker')
@Controller('api/v1/agent-control/admin/bitlocker')
export class BitLockerController {
  constructor(private readonly ctx: TenantContext, private readonly bl: BitLockerService) {}

  @Get('fleet')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet encryption and escrow status, MGT-02.1 control per device (no key material)' })
  fleet(@CurrentUser() p: Principal) {
    return this.bl.fleet(this.ctx.manager, p.tenantId);
  }

  @Get('devices/:id')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'One device: volumes, protectors, escrow history and escrow events (no key material)' })
  device(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.bl.device(this.ctx.manager, p.tenantId, id);
  }

  @Post('devices/:id/escrow')
  @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Issue ESCROW_BITLOCKER_KEY (optionally add a recovery password protector when policy allows)' })
  escrow(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.bl.escrowNow(this.ctx.manager, p, id, body);
  }

  @Get('compliance')
  @Requires('report:read')
  @ApiOperation({ summary: 'RPT-01: control MGT-02.1 "disk encrypted and recovery key escrowed" per device; ?format=csv' })
  async compliance(@CurrentUser() p: Principal, @Query('format') format: string | undefined, @Res({ passthrough: true }) res: any) {
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="bitlocker-mgt-02-1.csv"');
      return this.bl.complianceCsv(this.ctx.manager, p.tenantId);
    }
    return this.bl.complianceReport(this.ctx.manager, p.tenantId);
  }

  @Get('posture-inputs')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'ZTA-02 posture input per device: disk encrypted, recovery key escrowed' })
  posture(@CurrentUser() p: Principal) {
    return this.bl.postureInputs(this.ctx.manager, p.tenantId);
  }

  @Get('policy')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The bitlocker policy section of a device group (escrow key id; the key itself is server-set)' })
  policy(@CurrentUser() p: Principal, @Query('device_group') group?: string) {
    return this.bl.getPolicy(this.ctx.manager, p.tenantId, group ?? null);
  }

  @Put('policy')
  @Requires('config:write')
  @ApiOperation({ summary: 'Publish the bitlocker section (enabled, allow_add_protector, report_interval); the server inserts the escrow key' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.bl.publishPolicy(this.ctx.manager, p, body);
  }

  @Get('settings')
  @Requires('endpoint:read')
  settings(@CurrentUser() p: Principal) {
    return this.bl.settings(this.ctx.manager, p.tenantId);
  }

  @Put('settings')
  @Requires('config:write')
  @ApiOperation({ summary: 'Tenant settings: automatic escrow, rotate a key after it was viewed' })
  saveSettings(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.bl.saveSettings(this.ctx.manager, p, body);
  }

  @Post('auto-escrow/run')
  @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Run the automatic escrow pass now (it also runs every ten minutes)' })
  autoEscrow(@CurrentUser() p: Principal) {
    return this.bl.runAutoEscrow(this.ctx.manager, p.tenantId, p.userId);
  }

  @Get('recovery-requests')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Recovery requests: who asked, why, who approved, when viewed (never the key)' })
  async requests(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.bl.listRequests(this.ctx.manager, p.tenantId, Number(limit ?? 100)) };
  }

  @Post('recovery-requests')
  @Requires('bitlocker:recover')
  @ApiOperation({ summary: 'Ask to view a recovery key: reason required, ticket optional; rate-limited; needs a second person' })
  request(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.bl.request(this.ctx.manager, p, body);
  }

  @Post('recovery-requests/:id/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a recovery request (not by its requester)' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.bl.approve(this.ctx.manager, p, id, body);
  }

  @Post('recovery-requests/:id/reject')
  @Requires('response:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.bl.reject(this.ctx.manager, p, id, body);
  }

  @Post('recovery-requests/:id/reveal')
  @HttpCode(200)
  @Requires('bitlocker:recover')
  @Header('Cache-Control', 'no-store')
  @Header('Pragma', 'no-cache')
  @ApiOperation({ summary: 'View the key once (requester, within 30 minutes of approval); audited; rotated afterwards when set' })
  reveal(@CurrentUser() p: Principal, @Param('id') id: string, @Req() req: any) {
    return this.bl.reveal(this.ctx.manager, p, id, req?.ip ?? '');
  }
}

/** The agent's escrow call (WIRE.md "BitLocker key escrow"). */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control/bitlocker')
export class BitLockerAgentController {
  constructor(private readonly bl: BitLockerService) {}

  @Post('escrow')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(8192)
  escrow(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.bl.agentEscrow(device, body);
  }
}
