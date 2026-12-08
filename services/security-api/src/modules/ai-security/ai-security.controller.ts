import { Controller, Get, Param, Post } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AiSecurityService } from './ai-security.service';

@ApiTags('ai-security')
@Controller('api/v1/ai-security')
export class AiSecurityController {
  constructor(private readonly aiSecurity: AiSecurityService) {}

  @Get('posture')
  @Requires('agent:read')
  @ApiOperation({ summary: 'AI security posture across the agent estate' })
  posture(@CurrentUser() principal: Principal) {
    return this.aiSecurity.posture(principal);
  }

  @Get('data-access')
  @Requires('agent:read')
  @ApiOperation({ summary: 'Which agents touched sensitive data' })
  dataAccess(@CurrentUser() principal: Principal) {
    return this.aiSecurity.dataAccess(principal);
  }

  @Post(':agentKey/reevaluate')
  @Requires('agent:constrain')
  @ApiOperation({ summary: "Re-evaluate an agent's recorded actions against current policy" })
  reevaluate(@CurrentUser() principal: Principal, @Param('agentKey') agentKey: string) {
    return this.aiSecurity.reevaluateAgent(principal, agentKey);
  }
}
