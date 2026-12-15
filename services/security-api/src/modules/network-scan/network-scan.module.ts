import { Module } from '@nestjs/common';
import { NetworkScanAgentController } from './network-scan-agent.controller';
import { NETSCAN_CVE_MATCHER, NetworkScanAgentService } from './network-scan-agent.service';
import { VulnIntelCpeMatcher } from './cpe-cve-matcher';
import { NetworkScanController } from './network-scan.controller';
import { NetworkScanService } from './network-scan.service';

/**
 * The in-house network scanner's control plane (decision 14, 1b;
 * docs/agent/SCANNER.md). Agent-control is @Global and exports the request
 * guard, the command-key service and enrolment, which this module reuses.
 */
@Module({
  controllers: [NetworkScanController, NetworkScanAgentController],
  // CPE -> CVE through the agent CVE matching's feed tables (vuln-intel).
  providers: [NetworkScanService, NetworkScanAgentService, { provide: NETSCAN_CVE_MATCHER, useClass: VulnIntelCpeMatcher }],
  exports: [NetworkScanService],
})
export class NetworkScanModule {}
