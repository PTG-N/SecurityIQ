import { Body, Controller, Get, HttpCode, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { VulnIntelService } from './vuln-intel.service';

/**
 * Agent-based CVE matching (decision 14, batch V1). Additive routes under
 * /api/v1/vulnerability/cve; the existing /api/v1/vulnerability routes are
 * untouched. Reads need risk:read; accepting a finding and re-matching need
 * risk:prioritize; feed imports need config:write. Documented in
 * src/modules/vuln-intel/README.md.
 */
@ApiTags('vulnerability')
@Controller('api/v1/vulnerability/cve')
export class VulnIntelController {
  constructor(private readonly ctx: TenantContext, private readonly svc: VulnIntelService) {}

  @Get('summary')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Open findings by severity and KEV, devices affected, inventory coverage, feed freshness' })
  summary(@CurrentUser() p: Principal) {
    return this.svc.summary(this.ctx.manager, p.tenantId);
  }

  /** Query: state (open|fixed|accepted|all, default open), severity, kev=true, device_id, component, confidence, match_source, q, limit (≤500), offset. */
  @Get('findings')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Fleet-wide CVE findings from agent inventory, KEV and highest severity first' })
  findings(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.svc.findings(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Get('top-software')
  @Requires('risk:read')
  @ApiOperation({ summary: 'The most vulnerable installed software across the fleet (open findings)' })
  topSoftware(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.svc.topSoftware(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Get('devices/:deviceId')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One device: its inventory snapshot, findings and the gated remediation for each' })
  device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query() q: Record<string, unknown>) {
    return this.svc.device(this.ctx.manager, p.tenantId, deviceId, q ?? {});
  }

  @Get('feeds')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Feed status: last import, freshness (fresh|stale|missing|failing|running), offline bundles' })
  feeds() {
    return this.svc.feedStatus();
  }

  /** Body: { feeds?: ("osv"|"nvd"|"msrc"|"kev")[] } for an online import, or { bundle: "<name in VULN_FEED_BUNDLE_DIR>" }. */
  @Post('feeds/import')
  @HttpCode(202)
  @Requires('config:write')
  @ApiOperation({ summary: 'Start a feed import (online or offline bundle); progress in GET feeds' })
  importFeeds(@CurrentUser() p: Principal, @Body() body: any) {
    return this.svc.requestImport(this.ctx.manager, p.tenantId, p.userId, body ?? {});
  }

  @Post('findings/:id/accept')
  @Requires('risk:prioritize')
  @ApiOperation({ summary: 'Accept the risk of an open finding (reason required, optional until date)' })
  accept(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: any) {
    return this.svc.accept(this.ctx.manager, p.tenantId, p.userId, id, body ?? {});
  }

  @Post('findings/:id/reopen')
  @Requires('risk:prioritize')
  @ApiOperation({ summary: 'Reopen an accepted finding' })
  reopen(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.svc.reopen(this.ctx.manager, p.tenantId, p.userId, id);
  }

  @Post('rematch')
  @Requires('risk:prioritize')
  @ApiOperation({ summary: 'Re-match every device of the tenant at the next matcher pass' })
  rematch(@CurrentUser() p: Principal) {
    return this.svc.rematch(this.ctx.manager, p.tenantId, p.userId);
  }
}
