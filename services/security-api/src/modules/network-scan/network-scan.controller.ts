import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { NetworkScanService } from './network-scan.service';

/**
 * Network scans (console: Vulnerability -> Network scans). Normal user
 * principals; the tenancy interceptor binds the tenant, so every query
 * goes through `ctx.manager`.
 */
@ApiTags('network-scan')
@Controller('api/v1/network-scan')
export class NetworkScanController {
  constructor(private readonly ctx: TenantContext, private readonly scans: NetworkScanService) {}

  @Get('ranges')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Approved scan ranges (active and retired)' })
  ranges(@CurrentUser() p: Principal) {
    return this.scans.listRanges(this.ctx.manager, p.tenantId);
  }

  @Post('ranges')
  @Requires('config:write')
  @ApiOperation({ summary: 'Approve a CIDR range for scanning; audited' })
  addRange(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.addRange(this.ctx.manager, p, body ?? {});
  }

  @Post('ranges/:id/retire')
  @Requires('config:write')
  @ApiOperation({ summary: 'Retire an approved range; jobs not yet sent that need it are not dispatched' })
  retireRange(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.scans.retireRange(this.ctx.manager, p, id, body ?? {});
  }

  @Get('scanners')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scanner nodes, their --allow lists and health' })
  scanners(@CurrentUser() p: Principal) {
    return this.scans.listScanners(this.ctx.manager, p.tenantId);
  }

  @Post('scanners/tokens')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'A single-use enrolment token for one scanner node (shown once)' })
  scannerToken(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.createScannerToken(this.ctx.manager, p, body ?? {});
  }

  @Post('scanners/:deviceId/revoke')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Revoke a scanner: its certificates, its identity and its pending jobs' })
  revokeScanner(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: Record<string, unknown>) {
    return this.scans.revokeScanner(this.ctx.manager, p, deviceId, body ?? {});
  }

  @Get('jobs')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scan jobs with status, newest first' })
  jobs(@CurrentUser() p: Principal, @Query('status') status?: string, @Query('limit') limit?: string) {
    return this.scans.listJobs(this.ctx.manager, p.tenantId, status, Number(limit ?? 100) || 100);
  }

  @Get('jobs/:key')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One scan job: hosts seen and findings' })
  job(@CurrentUser() p: Principal, @Param('key') key: string) {
    return this.scans.getJob(this.ctx.manager, p.tenantId, key);
  }

  @Post('jobs')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Request an ad-hoc scan ("Start scan"); waits for approval by another person' })
  createJob(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.createJob(this.ctx.manager, p, body ?? {});
  }

  @Post('jobs/:key/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a scan job (not your own)' })
  approveJob(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.scans.approveJob(this.ctx.manager, p, key, body ?? {});
  }

  @Post('jobs/:key/reject')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Reject a scan job' })
  rejectJob(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.scans.rejectJob(this.ctx.manager, p, key, body ?? {});
  }

  @Post('jobs/:key/cancel')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Cancel a scan job not yet sent to its scanner' })
  cancelJob(@CurrentUser() p: Principal, @Param('key') key: string, @Body() body: Record<string, unknown>) {
    return this.scans.cancelJob(this.ctx.manager, p, key, body ?? {});
  }

  @Get('schedules')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Recurring scans' })
  schedules(@CurrentUser() p: Principal) {
    return this.scans.listSchedules(this.ctx.manager, p.tenantId);
  }

  @Post('schedules')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Request a recurring scan; runs once approved by another person' })
  createSchedule(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.scans.createSchedule(this.ctx.manager, p, body ?? {});
  }

  @Post('schedules/:id/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve a recurring scan (not your own)' })
  approveSchedule(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.scans.decideSchedule(this.ctx.manager, p, id, true, body ?? {});
  }

  @Post('schedules/:id/reject')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Reject a recurring scan' })
  rejectSchedule(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.scans.decideSchedule(this.ctx.manager, p, id, false, body ?? {});
  }

  @Post('schedules/:id/disable')
  @Requires('scan:execute')
  @ApiOperation({ summary: 'Disable a recurring scan' })
  disableSchedule(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) {
    return this.scans.disableSchedule(this.ctx.manager, p, id, body ?? {});
  }

  @Get('hosts')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Hosts seen by network scans with open findings (findings by host)' })
  hosts(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return this.scans.hosts(this.ctx.manager, p.tenantId, Number(limit ?? 500) || 500);
  }

  @Get('hosts/:address/findings')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Network findings of one host, open first' })
  hostFindings(@CurrentUser() p: Principal, @Param('address') address: string) {
    return this.scans.hostFindings(this.ctx.manager, p.tenantId, address);
  }
}
