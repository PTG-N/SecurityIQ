import { Controller, Get, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { DataSecurityService } from './data-security.service';
import { POLICY_RULES } from '../policy-engine/rules';

@ApiTags('data-security')
@Controller('api/v1/data-security')
export class DataSecurityController {
  constructor(private readonly dataSecurity: DataSecurityService) {}

  @Get('summary')
  @Requires('report:read')
  @ApiOperation({ summary: 'Data-security posture summary' })
  summary(@CurrentUser() principal: Principal) {
    return this.dataSecurity.summary(principal);
  }

  @Get('decisions')
  @Requires('policy:read')
  @ApiOperation({ summary: 'Recorded policy decisions, newest first' })
  decisions(@CurrentUser() principal: Principal, @Query() query: any) {
    return this.dataSecurity.decisions(principal, query);
  }

  @Get('movement')
  @Requires('comms:read')
  @ApiOperation({ summary: 'Observed data movement by destination and trust state' })
  movement(@CurrentUser() principal: Principal) {
    return this.dataSecurity.movement(principal);
  }

  @Get('assets')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Discovered data assets' })
  assets(@CurrentUser() principal: Principal) {
    return this.dataSecurity.assets(principal);
  }

  @Get('policy-rules')
  @Requires('policy:read')
  @ApiOperation({ summary: 'The deterministic policy rule catalogue' })
  rules() {
    return {
      items: POLICY_RULES.map((r) => ({ ruleId: r.ruleId, name: r.name, appliesTo: r.appliesTo })),
      note: 'Every rule is a pure predicate. The most restrictive matching decision wins; no model participates.',
    };
  }
}
