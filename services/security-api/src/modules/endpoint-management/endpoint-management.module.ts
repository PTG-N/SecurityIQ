import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Alert, Detection, DeviceAgent, Endpoint, IdentityPrincipal,
  Location, Tenant, Vulnerability,
} from '../../entities';
import { ConnectorsModule } from '../connectors/connectors.module';
import { DeploymentService } from './deployment/deployment.service';
import { EndpointManagementController } from './endpoint-management.controller';
import { EndpointManagementService } from './endpoint-management.service';
import { EndpointPolicyService } from './endpoint-policy.service';
import { EndpointReportsService } from './endpoint-reports.service';
import { WazuhSyncService } from './wazuh-sync.service';

/**
 * Central endpoint & device management.
 *
 * SecurityIQ is the control plane; Wazuh is the endpoint-security engine. This
 * module holds the projection between them, the fleet views, the report set and
 * the deployment adapter abstraction.
 *
 * It creates NO entity. Employee is `identity_principal`, device is `endpoint`,
 * agent is `device_agent` plus the Wazuh projection on `endpoint` — all of
 * which existed before this module did.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([
      Alert, Detection, DeviceAgent, Endpoint, IdentityPrincipal,
      Location, Tenant, Vulnerability,
    ]),
    ConnectorsModule,
  ],
  controllers: [EndpointManagementController],
  providers: [
    EndpointManagementService,
    EndpointReportsService,
    EndpointPolicyService,
    WazuhSyncService,
    DeploymentService,
  ],
  exports: [EndpointManagementService, WazuhSyncService, DeploymentService],
})
export class EndpointManagementModule {}
