import { Module } from '@nestjs/common';
import { DlpService } from './dlp.service';
import { NetworkSecurityService } from './network-security.service';
import { DlpController, NetworkSecurityController, PerimeterController, PerimeterGatewayController } from './perimeter.controller';
import { PerimeterService } from './perimeter.service';

/**
 * Perimeter (web gateway, DNS security, network security, private-access
 * view) and endpoint data loss prevention, decision 15
 * (docs/agent/scope/netdata.md). Builds on the @Global AgentControlModule's
 * exported services (policy, commands, events, host firewall).
 */
@Module({
  controllers: [PerimeterController, NetworkSecurityController, DlpController, PerimeterGatewayController],
  providers: [PerimeterService, NetworkSecurityService, DlpService],
  exports: [DlpService],
})
export class PerimeterModule {}
