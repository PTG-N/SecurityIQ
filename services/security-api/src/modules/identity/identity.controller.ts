import { Controller, Get, Param, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { IdentityService } from './identity.service';

@ApiTags('endpoints')
@Controller('api/v1/endpoints')
export class IdentityController {
  constructor(private readonly identity: IdentityService) {}

  @Get()
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'List endpoints, lowest identity confidence first' })
  list(@CurrentUser() principal: Principal, @Query() query: any) {
    return this.identity.list(principal, {
      band: query.band, state: query.state,
      limit: query.limit ? parseInt(query.limit, 10) : undefined,
    });
  }

  @Get('fleet-compliance')
  @Requires('report:read')
  @ApiOperation({ summary: 'Per-rule compliance rollup across the fleet' })
  fleet(@CurrentUser() principal: Principal) {
    return this.identity.fleetCompliance(principal);
  }

  @Get(':deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Endpoint identity profile, posture and rule results' })
  get(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.identity.get(principal, deviceId);
  }
}
