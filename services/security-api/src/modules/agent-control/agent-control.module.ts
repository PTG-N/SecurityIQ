import { Global, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  AgentCertificate, AgentCommand, AgentEnrolmentToken, AgentHeartbeat, AgentPolicy, DeviceAgent,
  Endpoint, Evidence, ResponseAction, Tenant,
} from '../../entities';
import { AgentCommandService } from './agent-command.service';
import { AGENT_CONTROL_CONFIG, loadAgentControlConfig } from './agent-control.config';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentControlController } from './agent-control.controller';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { AgentEventsService } from './agent-events.service';
import { AgentPolicyService } from './agent-policy.service';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { AgentRequestGuard } from './agent-request.guard';
import { AgentSessionService } from './agent-session.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { ArtifactStore, FilesystemArtifactStore } from './artifacts/artifact-store';
import { CommandKeyService } from './keys/command-key.service';
import { DeviceCaService } from './keys/device-ca.service';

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
      DeviceAgent, Endpoint, Evidence, ResponseAction, Tenant,
    ]),
  ],
  controllers: [AgentControlController, AgentControlAdminController],
  providers: [
    { provide: AGENT_CONTROL_CONFIG, useFactory: () => loadAgentControlConfig(process.env) },
    { provide: ArtifactStore, useClass: FilesystemArtifactStore },
    AgentCommandService,
    AgentEnrolmentService,
    AgentEventsService,
    AgentPolicyService,
    AgentRateLimitService,
    AgentRequestGuard,
    AgentSessionService,
    AgentWakeupService,
    CommandKeyService,
    DeviceCaService,
  ],
  exports: [AgentCommandService],
})
export class AgentControlModule {}
