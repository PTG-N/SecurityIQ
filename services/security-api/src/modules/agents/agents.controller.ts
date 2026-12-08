import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AgentsService } from './agents.service';

@ApiTags('ai-agents')
@Controller('api/v1/agents')
export class AgentsController {
  constructor(private readonly agents: AgentsService) {}

  @Get()
  @Requires('agent:read')
  @ApiOperation({ summary: 'AI agent inventory, highest risk first' })
  list(@CurrentUser() principal: Principal, @Query() query: any) {
    return this.agents.list(principal, query);
  }

  @Get('inventory')
  @Requires('agent:read')
  @ApiOperation({ summary: 'Inventory counts: known, unowned, shadow, inactive, constrained' })
  inventory(@CurrentUser() principal: Principal) {
    return this.agents.inventory(principal);
  }

  @Get(':agentKey')
  @Requires('agent:read')
  @ApiOperation({ summary: 'Agent passport, traces, granted-vs-used, intent verification' })
  get(@CurrentUser() principal: Principal, @Param('agentKey') agentKey: string) {
    return this.agents.get(principal, agentKey);
  }

  @Post('register')
  @Requires('agent:register')
  @ApiOperation({ summary: 'Register an agent and its declared capabilities' })
  register(@CurrentUser() principal: Principal, @Body() dto: any) {
    return this.agents.register(principal, dto);
  }

  @Post(':agentKey/rescore')
  @Requires('agent:read')
  @ApiOperation({ summary: 'Recompute agent risk from observed behaviour' })
  rescore(@CurrentUser() principal: Principal, @Param('agentKey') agentKey: string, @Body() body: any) {
    return this.agents.rescore(principal, agentKey, body?.identityConfidence ?? 90);
  }
}
