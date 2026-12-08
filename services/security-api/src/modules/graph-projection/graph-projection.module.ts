import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { GraphCheckpoint } from '../../entities';
import { GraphController } from './graph.controller';
import { GraphInsightsService } from './graph-insights.service';
import { GraphProjectionService } from './graph-projection.service';
import { Neo4jService } from './neo4j.service';

@Module({
  imports: [TypeOrmModule.forFeature([GraphCheckpoint])],
  controllers: [GraphController],
  providers: [Neo4jService, GraphProjectionService, GraphInsightsService],
  exports: [Neo4jService, GraphInsightsService],
})
export class GraphProjectionModule {}
