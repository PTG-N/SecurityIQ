import { Module } from '@nestjs/common';
import { NetworkScanAgentController } from './network-scan-agent.controller';
import { NetworkScanAgentService } from './network-scan-agent.service';
import { NetworkScanController } from './network-scan.controller';
import { NetworkScanService } from './network-scan.service';

/**
 * The in-house network scanner's control plane (decision 14, 1b;
 * docs/agent/SCANNER.md). Agent-control is @Global and exports the request
 * guard, the command-key service and enrolment, which this module reuses.
 */
@Module({
  controllers: [NetworkScanController, NetworkScanAgentController],
  providers: [NetworkScanService, NetworkScanAgentService],
  exports: [NetworkScanService],
})
export class NetworkScanModule {}
