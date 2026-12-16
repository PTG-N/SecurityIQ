import { Module } from '@nestjs/common';
import { AlertsModule } from '../alerts/alerts.module';
import { AlertWorkflowService } from './alert-workflow.service';
import { AttackGraphService } from './attack-graph.service';
import { IncidentsService } from './incidents.service';
import { SocPipelineService } from './pipeline.service';
import { SecurityOverviewService } from './security-overview.service';
import {
  AlertWorkflowController, AttackGraphController, IncidentsController, IocMatchingController, SecurityOverviewController, ThreatIntelController,
} from './soc.controllers';
import { ThreatIntelService } from './threat-intel/threat-intel.service';

/** SOC workflow: alert workflow, incidents, threat intelligence, IOC matching, attack paths, overview (decision 15). */
@Module({
  imports: [AlertsModule],
  controllers: [AlertWorkflowController, IncidentsController, ThreatIntelController, IocMatchingController, AttackGraphController, SecurityOverviewController],
  providers: [SocPipelineService, AlertWorkflowService, IncidentsService, ThreatIntelService, AttackGraphService, SecurityOverviewService],
  exports: [SocPipelineService, ThreatIntelService],
})
export class SocModule {}
