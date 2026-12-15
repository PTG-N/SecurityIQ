import { Body, Controller, HttpCode, Param, Post, UseGuards } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { Public } from '../../common/auth/capabilities.guard';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-control/agent-request.guard';
import { AgentDeviceContext } from '../agent-control/agent-tenancy';
import { NetworkScanAgentService } from './network-scan-agent.service';
import { RESULT_MAX_BYTES } from './wire/results';

const SMALL = 64 * 1024;

/**
 * Scanner-node routes (docs/agent/WIRE.md "Network scanner"). They live
 * under /api/v1/agent-control/ so the mTLS proxy, the body handling and
 * AgentRequestGuard (client certificate + request signature with the
 * enrolled key) apply exactly as to agent routes. `@Public()` only opts out
 * of the USER capability guard: a scanner is a device, not a user.
 */
@ApiExcludeController()
@Public()
@UseGuards(AgentRequestGuard)
@Controller('api/v1/agent-control/scanner')
export class NetworkScanAgentController {
  constructor(private readonly scanner: NetworkScanAgentService) {}

  @Post('register')
  @HttpCode(200)
  @AgentRate('other')
  @AgentJsonBody(SMALL)
  register(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.scanner.register(device, body);
  }

  @Post('heartbeat')
  @HttpCode(200)
  @AgentRate('session')
  @AgentJsonBody(SMALL)
  heartbeat(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown) {
    return this.scanner.heartbeat(device, body);
  }

  @Post('jobs/next')
  @HttpCode(200)
  @AgentRate('session')
  @AgentJsonBody(SMALL)
  next(@AgentDevice() device: AgentDeviceContext) {
    return this.scanner.next(device);
  }

  @Post('jobs/:key/ack')
  @HttpCode(200)
  @AgentRate('other')
  @AgentJsonBody(SMALL)
  ack(@AgentDevice() device: AgentDeviceContext, @Param('key') key: string, @Body() body: unknown) {
    return this.scanner.ack(device, key, body);
  }

  @Post('jobs/:key/results')
  @HttpCode(200)
  @AgentRate('events')
  @AgentJsonBody(RESULT_MAX_BYTES)
  results(@AgentDevice() device: AgentDeviceContext, @Param('key') key: string, @Body() body: unknown) {
    return this.scanner.results(device, key, body);
  }
}
