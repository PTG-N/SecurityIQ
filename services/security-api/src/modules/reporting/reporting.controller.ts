import { Controller, Get } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { ReportingService } from './reporting.service';

@ApiTags('reporting')
@Controller('api/v1/reporting')
export class ReportingController {
  constructor(private readonly reporting: ReportingService) {}

  @Get('scorecard')
  @Requires('report:read')
  @ApiOperation({ summary: 'KPI scorecard — measured value against configurable target' })
  scorecard(@CurrentUser() principal: Principal) {
    return this.reporting.scorecard(principal);
  }

  @Get('risk-posture')
  @Requires('dashboard:exec')
  @ApiOperation({ summary: 'Executive risk posture distribution' })
  posture(@CurrentUser() principal: Principal) {
    return this.reporting.riskPosture(principal);
  }

  @Get('audit-integrity')
  @Requires('audit:read')
  @ApiOperation({ summary: 'Audit chain contiguity check' })
  audit(@CurrentUser() principal: Principal) {
    return this.reporting.auditIntegrity(principal);
  }
}
