import { Body, Controller, Get, HttpCode, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AllowDto, BulkDto, FalsePositiveDto, FeedSettingsDto, ProtectionDto, PublishDto, ReasonDto } from './dto';
import { TiService } from './ti.service';

/**
 * Threat intelligence, production routes (lane ti, docs/agent/THREAT-INTEL.md 6).
 * The soc lane's routes under the same prefix (feeds, status, sync,
 * reputation, hash-lookup, campaigns, threat-actors, tlp-clearance,
 * bundle-keys) are unchanged; these paths never collide with them.
 */
@ApiTags('threat-intel')
@Controller('api/v1/integrations/threat-intel')
export class TiController {
  constructor(private readonly svc: TiService) {}

  @Get('overview') @Requires('behavior:read')
  @ApiOperation({ summary: 'Indicators, feed health, curation, device protection coverage, matches and blocks, KEV context' })
  overview(@CurrentUser() p: Principal) { return this.svc.overview(p); }

  @Get('feeds/catalogue') @Requires('integration:read')
  @ApiOperation({ summary: 'Built-in feeds: licence, schedule, confidence, caps, health, last import, counts' })
  catalogue(@CurrentUser() p: Principal) { return this.svc.catalogue(p); }

  @Put('feeds/:id/settings') @Requires('config:write')
  @ApiOperation({ summary: 'Switch a built-in feed on or off or change its confidence (licence-gated feeds need licence_ack)' })
  setFeed(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: FeedSettingsDto) { return this.svc.setFeed(p, id, body); }

  @Get('feeds/:id/imports') @Requires('integration:read')
  @ApiOperation({ summary: 'Import history of one feed' })
  imports(@CurrentUser() p: Principal, @Param('id') id: string, @Query() q: Record<string, unknown>) { return this.svc.feedImports(p, id, q); }

  @Post('feeds/:id/sync') @HttpCode(200) @Requires('config:write')
  @ApiOperation({ summary: 'Fetch and import one built-in feed now (online servers)' })
  syncFeed(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.syncFeed(p, id); }

  @Get('indicators/search') @Requires('behavior:read')
  @ApiOperation({ summary: 'Search indicators by value, type, source, score and state (live, expired, revoked, false_positive)' })
  search(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.search(p, q); }

  @Post('indicators/bulk') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Expire or revoke indicators in bulk by typed filter (audited)' })
  bulk(@CurrentUser() p: Principal, @Body() body: BulkDto) { return this.svc.bulk(p, body); }

  @Get('indicators/:id/detail') @Requires('behavior:read')
  @ApiOperation({ summary: 'Indicator with provenance, score breakdown, sightings, matches, allow-list cover, device protection and device events' })
  detail(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.detail(p, id); }

  @Post('indicators/:id/false-positive') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Mark an indicator false positive (stops server matching and leaves the device set); allow: true also allow-lists the value' })
  markFp(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: FalsePositiveDto) { return this.svc.markFalsePositive(p, id, body); }

  @Post('indicators/:id/false-positive/clear') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Clear a false-positive mark' })
  clearFp(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: ReasonDto) { return this.svc.clearFalsePositive(p, id, body); }

  @Get('matches') @Requires('behavior:read')
  @ApiOperation({ summary: 'Server-side indicator matches and the blocks and audits agents reported' })
  matches(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.matches(p, q); }

  @Post('matches/:id/false-positive') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Mark the indicator of a match false positive' })
  matchFp(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: FalsePositiveDto) { return this.svc.matchFalsePositive(p, id, body); }

  @Get('allow-list') @Requires('behavior:read')
  @ApiOperation({ summary: 'Known-good hashes, domains and addresses that never match or block' })
  allowList(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.allowList(p, q); }

  @Post('allow-list') @Requires('detection:tune')
  @ApiOperation({ summary: 'Add an allow-list entry (reason required, optional expiry)' })
  addAllow(@CurrentUser() p: Principal, @Body() body: AllowDto) { return this.svc.addAllow(p, body); }

  @Post('allow-list/:id/remove') @HttpCode(200) @Requires('detection:tune')
  @ApiOperation({ summary: 'Remove an allow-list entry (reason required)' })
  removeAllow(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: ReasonDto) { return this.svc.removeAllow(p, id, body); }

  @Get('protection') @Requires('behavior:read')
  @ApiOperation({ summary: 'Device-side protection layers (hash, domain, ip), caps and the latest published set' })
  protection(@CurrentUser() p: Principal) { return this.svc.protection(p); }

  @Put('protection') @Requires('config:write')
  @ApiOperation({ summary: 'Change the layers (off, audit, block; minimum confidence), caps or auto-publish (audited)' })
  setProtection(@CurrentUser() p: Principal, @Body() body: ProtectionDto) { return this.svc.setProtection(p, body); }

  @Post('protection/publish') @HttpCode(200) @Requires('config:write')
  @ApiOperation({ summary: 'Publish the signed indicator set to agents now (skipped when unchanged unless force)' })
  publish(@CurrentUser() p: Principal, @Body() body: PublishDto) { return this.svc.publish(p, body); }

  @Get('protection/versions') @Requires('behavior:read')
  @ApiOperation({ summary: 'Published indicator-set versions' })
  versions(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.versions(p, q); }

  @Get('protection/devices') @Requires('behavior:read')
  @ApiOperation({ summary: 'Per device: the indicator-set version it holds, the update state, prevent/webfilter/firewall status' })
  devices(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.devices(p, q); }
}
