import { Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { RulesService } from './rules.service';

@ApiTags('rules')
@Controller('api/v1/rules')
export class RulesController {
  constructor(private readonly rules: RulesService) {}

  @Get()
  @Requires('rule:author')
  list(@CurrentUser() principal: Principal) {
    return this.rules.list(principal);
  }

  @Public()
  @Get('bundle')
  @ApiOperation({ summary: 'Signed rule bundle for agents (draft/deprecated stripped)' })
  bundle(@Query('platform') platform?: string) {
    return this.rules.bundle(platform);
  }

  @Get(':ruleKey/shadow-metrics')
  @Requires('rule:author')
  @ApiOperation({ summary: 'Measured shadow behaviour before activation' })
  metrics(@CurrentUser() principal: Principal, @Param('ruleKey') ruleKey: string) {
    return this.rules.shadowMetrics(principal, ruleKey);
  }

  @Post(':ruleKey/transition/:to')
  @Requires('rule:approve')
  @ApiOperation({ summary: 'Move a rule through its lifecycle (draft→simulate→shadow→active)' })
  transition(
    @CurrentUser() principal: Principal,
    @Param('ruleKey') ruleKey: string,
    @Param('to') to: string,
  ) {
    return this.rules.transition(principal, ruleKey, to);
  }
}
