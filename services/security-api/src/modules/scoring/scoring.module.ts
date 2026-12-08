import { Module } from '@nestjs/common';
import { ScoringController } from './scoring.controller';
import { ScoringService } from './scoring.service';

/**
 * Scoring is deterministic arithmetic, not ML. It lives in the API rather than
 * the Python service so it is synchronous, unit-testable against the published
 * worked examples, and always available as the guaranteed floor even when the
 * AI service is down.
 */
@Module({
  controllers: [ScoringController],
  providers: [ScoringService],
  exports: [ScoringService],
})
export class ScoringModule {}
