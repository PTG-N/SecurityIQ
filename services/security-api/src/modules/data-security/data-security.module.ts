import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ConnectionEvent, DataAsset, Endpoint, PolicyDecision, RuleResult } from '../../entities';
import { DataSecurityController } from './data-security.controller';
import { DataSecurityService } from './data-security.service';

@Module({
  imports: [TypeOrmModule.forFeature([DataAsset, PolicyDecision, ConnectionEvent, Endpoint, RuleResult])],
  controllers: [DataSecurityController],
  providers: [DataSecurityService],
  exports: [DataSecurityService],
})
export class DataSecurityModule {}
