import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Alert, Detection, Endpoint, Evidence, LiveQueryRun, MalwareScan,
  MitreTechnique, ProcessEvent, ResponseAction, SecurityEvent, SessionEvent,
} from '../../entities';
import { CorrelationModule } from '../correlation/correlation.module';
import { EndpointSecurityController } from './endpoint-security.controller';
import { EndpointSecurityService } from './endpoint-security.service';
import { IncidentViewService } from './incident-view.service';
import { EdrResponseService } from './edr-response.service';

/**
 * The endpoint-security domain (Phase 2's abstraction layer).
 *
 * Since decision 13 every number here comes from the SecurityIQ agent's data
 * (device_agent, agent_heartbeat, security_event from the agent, posture
 * rule results) and the SecurityIQ detection engine.
 *
 * `EdrResponseService` is exported because `ResponseModule`'s dispatcher needs
 * the `edr_delegate` execution path. It is the only export with a write effect,
 * and it decides nothing — the eight gates upstream do.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([
      Alert, Detection, Endpoint, Evidence, LiveQueryRun, MalwareScan,
      MitreTechnique, ProcessEvent, ResponseAction, SecurityEvent, SessionEvent,
    ]),
    CorrelationModule,
  ],
  controllers: [EndpointSecurityController],
  providers: [
    EndpointSecurityService,
    IncidentViewService,
    EdrResponseService,
  ],
  exports: [EdrResponseService, IncidentViewService],
})
export class EndpointSecurityModule {}
