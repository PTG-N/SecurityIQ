import { Controller, Get, Param, Post } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { GraphInsightsService } from './graph-insights.service';
import { GraphProjectionService } from './graph-projection.service';

@ApiTags('graph')
@Controller('api/v1/graph')
export class GraphController {
  constructor(
    private readonly insights: GraphInsightsService,
    private readonly projection: GraphProjectionService,
  ) {}

  @Get('status')
  @Requires('graph:query')
  status() {
    return this.insights.available();
  }

  @Get('common-failures')
  @Requires('graph:query')
  @ApiOperation({ summary: 'Controls failed by the most endpoints — common-cause analysis' })
  commonFailures(@CurrentUser() principal: Principal) {
    return this.insights.commonFailures(principal);
  }

  @Get('controls/:ruleId/endpoints')
  @Requires('graph:query')
  @ApiOperation({ summary: 'Endpoints violating a control' })
  endpoints(@CurrentUser() principal: Principal, @Param('ruleId') ruleId: string) {
    return this.insights.endpointsViolating(principal, ruleId);
  }

  @Get('endpoints/:deviceId/controls')
  @Requires('graph:query')
  @ApiOperation({ summary: 'Controls an endpoint currently fails' })
  controls(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.insights.controlsFailedBy(principal, deviceId);
  }

  // GET endpoints/:deviceId/blast-radius moved to the soc module
  // (AttackGraphController): it is built in Postgres from observed agent
  // logons and connections, with no graph database (decision 15).

  @Post('rebuild')
  @Requires('config:write')
  @ApiOperation({ summary: 'Reset the projection checkpoint and rebuild from the outbox' })
  rebuild() {
    return this.projection.rebuild();
  }
}
