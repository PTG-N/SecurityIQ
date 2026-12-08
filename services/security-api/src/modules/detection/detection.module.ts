import { Module } from '@nestjs/common';
import { AlertsModule } from '../alerts/alerts.module';
import { DetectionController } from './detection.controller';
import { DetectionEngine } from './detection.engine';
import { DetectionService } from './detection.service';

@Module({
  imports: [AlertsModule],
  controllers: [DetectionController],
  providers: [DetectionEngine, DetectionService],
  exports: [DetectionEngine, DetectionService],
})
export class DetectionModule {}
