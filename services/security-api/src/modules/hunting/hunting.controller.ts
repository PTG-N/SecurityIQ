import { Controller, Get, Param, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { HuntQuery, HuntingService } from './hunting.service';

/**
 * Threat hunting (§10).
 *
 * Read-only by construction: hunting is investigation, and an investigation
 * surface that can mutate state is one that can destroy the evidence it was
 * opened to examine. `behavior:read` is the analyst capability that already
 * gates detection reads.
 */
@ApiTags('hunting')
@Controller('api/v1/hunt')
export class HuntingController {
  constructor(private readonly hunting: HuntingService) {}

  @Get()
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Search events, alerts, vulnerabilities and assets' })
  search(@Query() query: HuntQuery) {
    return this.hunting.search(query);
  }

  @Get('facets')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Filter values that actually exist in this tenant' })
  facets() {
    return this.hunting.facets();
  }

  @Get('asset/:deviceId')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Everything connected to one asset' })
  pivot(@Param('deviceId') deviceId: string) {
    return this.hunting.pivotOnAsset(deviceId);
  }
}
