import { Module } from '@nestjs/common';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import {
  AgentTelemetryController, AvController, InvestigationController, LiveQueryController, MalwareController, ProtectionController,
  ResponseLifecycleController, TelemetryProfileController,
} from './detect.controller';
import { AvService } from './av.service';
import { InvestigationService } from './investigation.service';
import { LiveQueryService } from './live-query.service';
import { ProtectionService } from './protection.service';
import { ResponseLifecycleService } from './response-lifecycle.service';
import { TelemetryProfileService } from './telemetry-profile.service';
import { UploadScanService } from './upload-scan.service';

/**
 * Detect lane (decision 15, docs/agent/scope/detect.md): antivirus, malware
 * scanning, protection overviews, device investigation, telemetry profiles,
 * live query, the scoped agent telemetry ingest and the response lifecycle
 * additions. Everything reads SecurityIQ data. AgentCommandService,
 * AgentRequestGuard, CommandKeyService and ArtifactStore come from the
 * @Global agent-control module; AgentEventsService and AgentPolicyService
 * are stateless over the database and are provided here as well.
 */
@Module({
  controllers: [
    AvController, MalwareController, ProtectionController, LiveQueryController, TelemetryProfileController,
    InvestigationController, ResponseLifecycleController, AgentTelemetryController,
  ],
  providers: [
    AvService, UploadScanService, ProtectionService, InvestigationService, LiveQueryService, TelemetryProfileService,
    ResponseLifecycleService, AgentEventsService, AgentPolicyService,
  ],
})
export class DetectModule {}
