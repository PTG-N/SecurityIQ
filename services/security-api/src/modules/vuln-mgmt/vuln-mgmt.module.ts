import { Module } from '@nestjs/common';
import { NetworkScanModule } from '../network-scan/network-scan.module';
import { VulnIntelModule } from '../vuln-intel/vuln-intel.module';
import { ContainersService } from './containers/containers.service';
import { ExposureService } from './exposure.service';
import { FindingsController } from './findings.controller';
import { FindingsService } from './findings.service';
import { VulnScansController } from './scans.controller';
import { ScansService } from './scans.service';
import { VulnSchedulesController } from './schedules.controller';
import { SchedulesService } from './schedules.service';

/**
 * Vulnerability management (decision 15, lane vulnmgmt;
 * docs/agent/scope/vulnmgmt.md): findings with dispositions and
 * observations, scan requests, schedules, web scans and container image
 * scans, over agent CVE matching (vuln-intel) and the network scanner.
 * Agent-control is @Global (AgentCommandService).
 */
@Module({
  imports: [NetworkScanModule, VulnIntelModule],
  controllers: [FindingsController, VulnScansController, VulnSchedulesController],
  providers: [FindingsService, ContainersService, ScansService, SchedulesService, ExposureService],
})
export class VulnMgmtModule {}
