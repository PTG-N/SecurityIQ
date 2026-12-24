import { Global, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  AgentCertificate, AgentCommand, AgentEnrolmentToken, AgentHeartbeat, AgentPolicy, DeviceAgent,
  Endpoint, Evidence, PostureSnapshot, ResponseAction, RuleResult, Tenant,
} from '../../entities';
import { AgentArtefactUploadService } from './agent-artefact-upload.service';
import { AgentAuditService } from './agent-audit.service';
import { AuditService } from '../../common/audit/audit.service';
import { SerialisedAuditService } from './serialised-audit.service';
import { AgentPostureService } from './agent-posture.service';
import { AgentSoftwareCatalogService } from './agent-software-catalog.service';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { DataSecurityModule } from '../data-security/data-security.module';
import { DetectionModule } from '../detection/detection.module';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';
import { AgentCommandService } from './agent-command.service';
import { AGENT_CONTROL_CONFIG, AgentControlConfig, loadAgentControlConfig } from './agent-control.config';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentFleetController } from './agent-fleet.controller';
import { AgentFleetService } from './agent-fleet.service';
import { AgentControlController } from './agent-control.controller';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { AgentEventsService } from './agent-events.service';
import { AgentPolicyService } from './agent-policy.service';
import { AgentReadinessService } from './agent-readiness.service';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { AgentRequestGuard } from './agent-request.guard';
import { AgentSessionService } from './agent-session.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { ArtefactUploadStore } from './artifacts/artefact-upload-store';
import { ArtifactStore, BlobArtifactStore, FilesystemArtifactStore } from './artifacts/artifact-store';
import { AzureBlobArtifactFiles } from './artifacts/azure-blob-stores';
import { createArtefactUploadStore, createArtifactFiles } from './artifacts/storage-backend';
import { CommandKeyService } from './keys/command-key.service';
import { AgentKeyRotationService } from './agent-key-rotation.service';
import { AgentKeyResignService } from './agent-key-resign.service';
import { DeviceCaService } from './keys/device-ca.service';
import { AccessAdminController, AccessGatewayController } from './access/access.controller';
import { AccessService } from './access/access.service';
import { ConfigAdminController } from './config/config.controller';
import { ConfigEnforcementService } from './config/config.service';
import { AssistController, AssistRelayController } from './assist/assist.controller';
import { AssistService } from './assist/assist.service';
import { DeviceControlController } from './device-control/device-control.controller';
import { DeviceControlService } from './device-control/device-control.service';
import { FirewallAdminController } from './firewall/firewall.controller';
import { FirewallService } from './firewall/firewall.service';
import { AppControlController } from './app-control/app-control.controller';
import { AppControlService } from './app-control/app-control.service';
import { BitLockerAgentController, BitLockerController } from './bitlocker/bitlocker.controller';
import { BitLockerService } from './bitlocker/bitlocker.service';
import { RansomwareController } from './ransomware/ransomware.controller';
import { RansomwareService } from './ransomware/ransomware.service';
import { ExperienceAdminController } from './experience/experience.controller';
import { ExperienceService } from './experience/experience.service';

/**
 * The in-house endpoint agent's control plane (docs/agent/WIRE.md).
 *
 * @Global so DispatcherService can take AgentCommandService as an @Optional
 * dependency without the response module importing this one: the response
 * layer keeps ownership of authorisation, and this module only executes.
 */
@Global()
@Module({
  imports: [
    TypeOrmModule.forFeature([
      AgentCertificate, AgentCommand, AgentEnrolmentToken, AgentHeartbeat, AgentPolicy,
      DeviceAgent, Endpoint, Evidence, PostureSnapshot, ResponseAction, RuleResult, Tenant,
    ]),
    // Posture reports (SR-01) run the same detection and data-security
    // evaluation as the v1 ingest path.
    DetectionModule,
    DataSecurityModule,
  ],
  // Access*: private access and web filtering (decision 14, access/).
  // DeviceControl*: device control (decision 14 F1, device-control/); FirewallAdminController: host firewall (batch F2, firewall/).
  controllers: [AgentControlController, AgentControlAdminController, AgentFleetController, AccessAdminController, AccessGatewayController,
    DeviceControlController, FirewallAdminController,
    // Configuration enforcement (decision 14, batch F3, config/).
    ConfigAdminController,
    // Digital experience monitoring (decision 14, batch D1, experience/).
    ExperienceAdminController,
    // View-only remote assistance (decision 14, batch D2, assist/).
    AssistController, AssistRelayController,
    // Windows App Control (decision 17, SME EPP-01, app-control/).
    AppControlController,
    // BitLocker escrow and the ransomware guard (decision 17, SME MGT-02.1, EPP-04; bitlocker/, ransomware/).
    BitLockerController, BitLockerAgentController, RansomwareController],
  providers: [
    { provide: AGENT_CONTROL_CONFIG, useFactory: () => loadAgentControlConfig(process.env) },
    // AGENT_STORAGE_BACKEND: local disk (default) or Azure Blob, for both
    // release artefacts / software packages and agent artefact uploads.
    {
      provide: ArtifactStore,
      useFactory: (config: AgentControlConfig) => {
        const files = createArtifactFiles(config);
        return files instanceof AzureBlobArtifactFiles ? new BlobArtifactStore(files) : new FilesystemArtifactStore(config);
      },
      inject: [AGENT_CONTROL_CONFIG],
    },
    // Agent → server bundles, per tenant (WIRE.md "Artefact upload").
    {
      provide: ArtefactUploadStore,
      useFactory: (config: AgentControlConfig) => createArtefactUploadStore(config),
      inject: [AGENT_CONTROL_CONFIG],
    },
    // Every audit write of this module takes the tenant's audit-chain lock
    // and retries a sequence clash under a savepoint (serialised-audit.service.ts;
    // proposals/control-plane-audit-sequence-race.md). Not exported: other
    // modules keep the common AuditService.
    SerialisedAuditService,
    { provide: AuditService, useExisting: SerialisedAuditService },
    AccessService,
    DeviceControlService,
    ConfigEnforcementService,
    AssistService,
    AgentArtefactUploadService,
    AgentArtifactReleaseService,
    AgentAuditService,
    AgentCommandService,
    AgentEnrolmentService,
    AgentEventsService,
    AgentFleetService,
    AgentKeyRotationService,
    AgentKeyResignService,
    AgentPolicyService,
    AgentPostureService,
    AgentRateLimitService,
    AgentReadinessService,
    AgentRequestGuard,
    AgentSessionService,
    AgentSoftwareCatalogService,
    AgentTenantSettingsService,
    AgentWakeupService,
    CommandKeyService,
    DeviceCaService,
    FirewallService,
    ExperienceService,
    AppControlService,
    BitLockerService,
    RansomwareService,
  ],
  // AgentCommandService for the dispatcher. The rest for the network-scan
  // module (decision 14): its scanner routes are agent-control routes
  // (same guard, rate limits, command key) and scanners enrol here.
  exports: [
    AgentCommandService, AgentRequestGuard, AgentRateLimitService, AGENT_CONTROL_CONFIG, AgentAuditService,
    CommandKeyService, AgentEnrolmentService,
    // Decision 15: the perimeter module (modules/perimeter) publishes policy
    // sections, stores gateway access logs and requests host-firewall rollouts.
    AgentPolicyService, AgentEventsService, FirewallService,
    // Decision 15 (detect lane): server-side upload scans read the published rule sets.
    ArtifactStore,
    // Lane ti: the threat-intelligence module publishes the signed indicator set.
    AgentArtifactReleaseService,
  ],
})
export class AgentControlModule {}
