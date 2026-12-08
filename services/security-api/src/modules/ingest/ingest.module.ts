import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  DeviceAgent, Endpoint, Evidence, PostureSnapshot, RuleResult, Tenant,
} from '../../entities';
import { IngestController } from './ingest.controller';
import { IngestService } from './ingest.service';
import { DetectionModule } from '../detection/detection.module';
import { DataSecurityModule } from '../data-security/data-security.module';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      DeviceAgent, Endpoint, Evidence, PostureSnapshot, RuleResult, Tenant,
    ]),
    DetectionModule,
    DataSecurityModule,
  ],
  controllers: [IngestController],
  providers: [IngestService],
  exports: [IngestService],
})
export class IngestModule {}
