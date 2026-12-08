import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import {
  Alert, Detection, Endpoint, PostureSnapshot, ResponseAction, RiskCase,
  SecurityEvent, Vulnerability,
} from '../../entities';
import { CorrelationController } from './correlation.controller';
import { CorrelationService } from './correlation.service';

@Module({
  imports: [TypeOrmModule.forFeature([
    Alert, Detection, Endpoint, PostureSnapshot, ResponseAction, RiskCase,
    SecurityEvent, Vulnerability,
  ])],
  controllers: [CorrelationController],
  providers: [CorrelationService],
  exports: [CorrelationService],
})
export class CorrelationModule {}
