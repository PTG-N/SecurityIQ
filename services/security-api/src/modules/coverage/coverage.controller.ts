import { Controller, Get } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CAPABILITY_MAP, COVERAGE_NOTE, SECURITYIQ_CONTRIBUTION, coverageSummary } from './capability-map';

@ApiTags('coverage')
@Controller('api/v1/coverage')
export class CoverageController {
  @Get()
  @Requires('report:read')
  @ApiOperation({ summary: 'Incumbent → SecurityIQ agent capability coverage map' })
  coverage() {
    return {
      summary: coverageSummary(),
      mappings: CAPABILITY_MAP,
      securityIqContribution: SECURITYIQ_CONTRIBUTION,
      note: COVERAGE_NOTE,
    };
  }
}
