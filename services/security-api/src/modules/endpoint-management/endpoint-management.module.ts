import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Alert, Detection, DeviceAgent, Endpoint, IdentityPrincipal,
  Location, Tenant, Vulnerability,
} from '../../entities';
import { EndpointManagementController } from './endpoint-management.controller';
import { EndpointManagementService } from './endpoint-management.service';
import { EndpointPolicyService } from './endpoint-policy.service';
import { EndpointReportsService } from './endpoint-reports.service';

/**
 * Central endpoint & device management, on the SecurityIQ agent's records
 * (decision 13): fleet views, anomalies, policy visibility and the report set.
 *
 * It creates NO entity. Employee is `identity_principal`, device is `endpoint`,
 * agent is `device_agent` with its latest `agent_heartbeat`.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([
      Alert, Detection, DeviceAgent, Endpoint, IdentityPrincipal,
      Location, Tenant, Vulnerability,
    ]),
  ],
  controllers: [EndpointManagementController],
  providers: [
    EndpointManagementService,
    EndpointReportsService,
    EndpointPolicyService,
  ],
  exports: [EndpointManagementService],
})
export class EndpointManagementModule {}
