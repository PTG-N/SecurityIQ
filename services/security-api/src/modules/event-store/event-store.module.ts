import { Global, Logger, Module } from '@nestjs/common';
import { EventPipelineController } from './event-pipeline.controller';
import { EventPipelineService, INGEST_PUBLISHER } from './event-pipeline.service';
import { AgentEventStore, ClickHouseEventStore, ClickHouseHttp, PostgresEventStore } from './event-store';
import { EVENT_STORE_CONFIG, EventStoreConfig, loadEventStoreConfig } from './event-store.config';
import { IngestPublisher } from './ingest-publisher';

/**
 * Agent event store (docs/agent/EVENT-PIPELINE.md). @Global: every module
 * that reads agent events injects AgentEventStore; agent-control injects
 * the publisher. The backend is chosen once, at start-up, from
 * AGENT_EVENT_STORE (postgres | pipeline).
 */
@Global()
@Module({
  controllers: [EventPipelineController],
  providers: [
    { provide: EVENT_STORE_CONFIG, useFactory: () => {
      const cfg = loadEventStoreConfig();
      new Logger('event-store').log(cfg.mode === 'pipeline'
        ? `agent events: pipeline (ingest ${cfg.ingestUrl}, ClickHouse ${cfg.clickhouseUrl} as ${cfg.clickhouseUser})`
        : 'agent events: PostgreSQL (security_event)');
      return cfg;
    } },
    { provide: AgentEventStore, inject: [EVENT_STORE_CONFIG], useFactory: (cfg: EventStoreConfig) =>
      (cfg.mode === 'pipeline' ? new ClickHouseEventStore(new ClickHouseHttp(cfg), cfg.clickhouseDatabase) : new PostgresEventStore()) },
    { provide: INGEST_PUBLISHER, inject: [EVENT_STORE_CONFIG], useFactory: (cfg: EventStoreConfig) =>
      (cfg.mode === 'pipeline' ? new IngestPublisher(cfg) : null) },
    EventPipelineService,
  ],
  exports: [EVENT_STORE_CONFIG, AgentEventStore, INGEST_PUBLISHER, EventPipelineService],
})
export class EventStoreModule {}
