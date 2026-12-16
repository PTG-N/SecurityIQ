import { Module } from '@nestjs/common';
import { AgentControlModule } from '../agent-control/agent-control.module';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { ConfigEnforcementService } from '../agent-control/config/config.service';
import { FirewallService } from '../agent-control/firewall/firewall.service';
import { ResponseModule } from '../response/response.module';
import { AgentJobsService } from './agent-jobs.service';
import { FleetOpsService } from './fleet-ops.service';
import { HygieneService } from './hygiene.service';
import {
  AgentJobsController, EndpointDeploymentController, EndpointPostureController, EndpointViewsController, ItHygieneController,
  MaintenanceWindowController, SensorRolloutController, SoftwareDeploymentController,
} from './itops.controllers';
import { MaintenanceWindowService } from './maintenance-window.service';
import { PatchService } from './patch.service';
import { SoftwareDeploymentService } from './software-deployment.service';

/**
 * Decision 15, scope lane itops: IT hygiene, endpoint posture, patch and
 * software deployment, endpoint management operations, sensor rollout and
 * read-only agent jobs, on the SecurityIQ agent's own data.
 *
 * AgentPolicyService, ConfigEnforcementService and FirewallService are
 * agent-control classes that module does not export; they are provided here
 * again over the exported AgentCommandService and CommandKeyService (both
 * stateless readers apart from the policy re-sign cache).
 */
@Module({
  imports: [AgentControlModule, ResponseModule],
  controllers: [
    EndpointViewsController, ItHygieneController, EndpointPostureController, MaintenanceWindowController,
    SoftwareDeploymentController, EndpointDeploymentController, SensorRolloutController, AgentJobsController,
  ],
  providers: [
    AgentPolicyService, ConfigEnforcementService, FirewallService,
    HygieneService, PatchService, MaintenanceWindowService, SoftwareDeploymentService, FleetOpsService, AgentJobsService,
  ],
})
export class ItOpsModule {}
