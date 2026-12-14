import { Module } from '@nestjs/common';
import { CoverageController } from './coverage.controller';

/** The incumbent → SecurityIQ agent coverage map (decision 13). Static data, no tables. */
@Module({ controllers: [CoverageController] })
export class CoverageModule {}
