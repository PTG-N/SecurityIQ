import { Module } from '@nestjs/common';
import { ConnectorsController } from './connectors.controller';
import { ConnectorsService } from './connectors.service';
import { NormalizerService } from './normalizer.service';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Endpoint,
  Evidence,
  Integration,
  PostureSnapshot,
  Tenant,
} from '../../entities';
import { IntegrationRegistryService } from './integration-registry.service';
import { DashboardSsoService } from './dashboard-sso.service';
import { VelociraptorConnector } from './adapters/velociraptor.connector';
import { VelociraptorProxyController } from './velociraptor-proxy.controller';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      Endpoint,
      Evidence,
      Integration,
      PostureSnapshot,
      Tenant,
    ]),
  ],
  controllers: [
    ConnectorsController,
    VelociraptorProxyController,
  ],
  providers: [
    ConnectorsService,
    NormalizerService,
    IntegrationRegistryService,
    VelociraptorConnector, DashboardSsoService],
  exports: [
    ConnectorsService,
    NormalizerService,
    IntegrationRegistryService,
    VelociraptorConnector, DashboardSsoService],
})
export class ConnectorsModule { }