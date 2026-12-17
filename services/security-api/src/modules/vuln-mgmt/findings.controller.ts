import { Body, Controller, Get, Param, Patch, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { DispositionDto } from './dto';
import { FindingsService } from './findings.service';

/** Findings across agent CVE matching, the network scanner and container scans (decision 15). */
@ApiTags('vulnerability')
@Controller('api/v1/findings')
export class FindingsController {
  constructor(private readonly ctx: TenantContext, private readonly findings: FindingsService) {}

  // Declared before :findingKey so "scan-runs" is never read as a key.
  @Get('scan-runs')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Scan run completeness: network and web jobs, container scans, agent inventory matches' })
  scanRuns(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) {
    return this.findings.scanRuns(this.ctx.manager, p.tenantId, q ?? {});
  }

  @Get('scan-runs/:id')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One scan run (nsj-…, cis-… or inv:<deviceId>) with its completeness' })
  scanRun(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.findings.scanRun(this.ctx.manager, p.tenantId, id);
  }

  @Get(':findingKey')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Finding detail: evidence, risk (CVSS, EPSS, KEV), disposition and validation SLA' })
  detail(@CurrentUser() p: Principal, @Param('findingKey') key: string) {
    return this.findings.detail(this.ctx.manager, p.tenantId, key);
  }

  @Patch(':findingKey/disposition')
  @Requires('risk:prioritize')
  @ApiOperation({ summary: 'Set the disposition: accepted_risk (expiry required), false_positive, fixed (validated by rescan), open; audited' })
  setDisposition(@CurrentUser() p: Principal, @Param('findingKey') key: string, @Body() body: DispositionDto) {
    return this.findings.setDisposition(this.ctx.manager, p, key, (body ?? {}) as unknown as Record<string, unknown>);
  }

  @Get(':findingKey/dispositions')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Disposition history, newest first' })
  dispositions(@CurrentUser() p: Principal, @Param('findingKey') key: string) {
    return this.findings.dispositions(this.ctx.manager, p.tenantId, key);
  }

  @Get(':findingKey/observations')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Observation history: every scan or inventory that saw, closed or reopened the finding' })
  observations(@CurrentUser() p: Principal, @Param('findingKey') key: string, @Query() q: Record<string, unknown>) {
    return this.findings.observations(this.ctx.manager, p.tenantId, key, q ?? {});
  }
}
