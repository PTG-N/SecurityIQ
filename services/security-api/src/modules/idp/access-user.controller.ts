import { Body, Controller, HttpCode, Post, UseGuards } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { Public } from '../../common/auth/capabilities.guard';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-control/agent-request.guard';
import { AgentDeviceContext } from '../agent-control/agent-tenancy';
import { IdentityService } from './identity.service';

const SIGNIN_JSON_BYTES = 4096;

/**
 * Agent routes of the private-access sign-in (lane idp, WIRE.md "User
 * sign-in for private access"): authenticated like every agent call.
 */
@ApiExcludeController()
@Public()
@Controller('api/v1/agent-control/access-user')
export class AccessUserController {
  constructor(private readonly ids: IdentityService) {}

  @Post('start')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(SIGNIN_JSON_BYTES)
  start(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.ids.deviceStart(device, body);
  }

  @Post('redeem')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(SIGNIN_JSON_BYTES)
  redeem(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.ids.deviceRedeem(device, body);
  }

  @Post('logout')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('other')
  @AgentJsonBody(SIGNIN_JSON_BYTES)
  logout(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.ids.deviceLogout(device, body);
  }
}
