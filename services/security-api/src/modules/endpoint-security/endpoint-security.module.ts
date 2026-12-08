import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Alert, Detection, Endpoint, Evidence, LiveQueryRun, MalwareScan,
  MitreTechnique, ProcessEvent, ResponseAction, SecurityEvent, SessionEvent,
} from '../../entities';
import { ConnectorsModule } from '../connectors/connectors.module';
import { CorrelationModule } from '../correlation/correlation.module';
import { EndpointSecurityController } from './endpoint-security.controller';
import { EndpointSecurityService } from './endpoint-security.service';
import { IncidentViewService } from './incident-view.service';
import { LiveQueryService } from './live-query.service';
import { MalwareService } from './malware.service';
import { EdrResponseService } from './edr-response.service';

/**
 * The endpoint-security domain (Phase 2's abstraction layer).
 *
 * ── WHY A DOMAIN MODULE RATHER THAN VENDOR MODULES ───────────────────────────
 * Nothing outside this module and the connector adapters knows what Wazuh,
 * Velociraptor, osquery or ClamAV are. The controller returns SecurityIQ
 * shapes; the services speak to adapters; the adapters own the vendor schemas.
 * That is what makes replacing a backend a change to one file rather than a
 * change to the frontend.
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
    ConnectorsModule,
    CorrelationModule,
  ],
  controllers: [EndpointSecurityController],
  providers: [
    EndpointSecurityService,
    IncidentViewService,
    LiveQueryService,
    MalwareService,
    EdrResponseService,
  ],
  exports: [EdrResponseService, MalwareService, LiveQueryService, IncidentViewService],
})
export class EndpointSecurityModule {}
