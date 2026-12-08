import { Body, Controller, Get, Param, Post } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { SCENARIOS } from './scenario.types';
import { ScenariosService } from './scenarios.service';

@ApiTags('scenarios')
@Controller('api/v1/scenarios')
export class ScenariosController {
  constructor(private readonly scenarios: ScenariosService) {}

  @Get()
  @Requires('scenario:run')
  @ApiOperation({ summary: 'Available demonstration scenarios' })
  list() {
    return {
      items: SCENARIOS,
      note: 'Scenarios execute the real services — connectors, policy engine, decision gates, risk engine and audit. Nothing is simulated inside SecurityIQ.',
    };
  }

  @Post(':key/run')
  @Requires('scenario:run')
  @ApiOperation({ summary: 'Execute a scenario and return its step-by-step result' })
  run(
    @CurrentUser() principal: Principal,
    @Param('key') key: string,
    @Body() body: { fresh?: boolean },
  ) {
    return this.scenarios.run(principal, key, body?.fresh ?? false);
  }

  @Post('reset')
  @Requires('scenario:run')
  @ApiOperation({ summary: 'Clear scenario state so a run is repeatable' })
  async reset(@CurrentUser() principal: Principal) {
    await this.scenarios.reset(principal.tenantId);
    return { reset: true };
  }
}
