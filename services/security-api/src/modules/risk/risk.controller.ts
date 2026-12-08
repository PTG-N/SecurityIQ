import { Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { RiskService } from './risk.service';

@ApiTags('risk')
@Controller('api/v1/risk')
export class RiskController {
  constructor(private readonly risk: RiskService) {}

  @Get('cases')
  @Requires('risk:read')
  @ApiOperation({ summary: 'Risk cases, highest priority first' })
  list(@CurrentUser() principal: Principal, @Query() query: any) {
    return this.risk.list(principal, query);
  }

  @Get('cases/:caseKey')
  @Requires('risk:read')
  @ApiOperation({ summary: 'One risk case with its score breakdown and SLA state' })
  get(@CurrentUser() principal: Principal, @Param('caseKey') caseKey: string) {
    return this.risk.get(principal, caseKey);
  }

  @Post('assess/:deviceId')
  @Requires('risk:prioritize')
  @ApiOperation({ summary: 'Compute or refresh the risk case for an endpoint' })
  assess(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.risk.assessEndpoint(principal, deviceId);
  }

  @Post('cases/:caseKey/acknowledge')
  @Requires('case:write')
  @ApiOperation({ summary: 'Acknowledge a case and stop the acknowledge SLA clock' })
  acknowledge(@CurrentUser() principal: Principal, @Param('caseKey') caseKey: string) {
    return this.risk.acknowledge(principal, caseKey);
  }
}
