import { Module } from '@nestjs/common';
import { AlertsModule } from '../alerts/alerts.module';
import { DetectionContentEngine } from './content-engine.service';
import { DetectionContentController } from './content.controller';
import { DetectionContentService } from './content.service';
import { DetectionLibrary } from './library.provider';

/**
 * Sigma-style detection content (decision 17, SME EDR-02 and NFR-11;
 * docs/agent/DETECTION-CONTENT.md): library, lifecycle, exceptions,
 * dispositions, coverage, signed rule sets and the server engine. Uses the
 * @Global event store and agent-control artefact releases.
 */
@Module({
  imports: [AlertsModule],
  controllers: [DetectionContentController],
  providers: [DetectionLibrary, DetectionContentService, DetectionContentEngine],
  exports: [DetectionContentService, DetectionLibrary],
})
export class DetectionContentModule {}
