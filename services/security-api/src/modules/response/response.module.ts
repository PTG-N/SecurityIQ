import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { DecisionGateEvaluation, Endpoint, Evidence, ResponseAction, RiskCase, Tenant } from '../../entities';
import { ResponseController } from './response.controller';
import { ResponseService } from './response.service';
import { DispatcherService } from './dispatcher.service';
import { ConnectorsModule } from '../connectors/connectors.module';
import { EndpointSecurityModule } from '../endpoint-security/endpoint-security.module';

@Module({
  imports: [
    TypeOrmModule.forFeature([ResponseAction, RiskCase, Endpoint, DecisionGateEvaluation, Evidence, Tenant]),
    ConnectorsModule,
    // Supplies the `edr_delegate` execution path to DispatcherService. Response
    // keeps ownership of authorisation; endpoint-security only executes.
    EndpointSecurityModule,
  ],
  controllers: [ResponseController],
  providers: [ResponseService, DispatcherService],
  exports: [ResponseService, DispatcherService],
})
export class ResponseModule {}
