import { Injectable, Logger } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectRepository } from '@nestjs/typeorm';
import { EntityManager, IsNull, Repository } from 'typeorm';
import { OutboxEvent } from '../../entities/outbox-event.entity';

export type OutboxHandler = (event: OutboxEvent) => Promise<void>;

/**
 * Transactional outbox.
 *
 * The event and the state change commit together or not at all. That is the
 * whole point: without it there is a window where Neo4j shows a containment the
 * relational store never recorded, or the audit log misses an action the graph
 * asserts happened. For a security product that window is not acceptable.
 *
 * Delivery is at-least-once, so every consumer must be idempotent.
 */
@Injectable()
export class OutboxService {
  private readonly logger = new Logger('outbox');
  private readonly handlers = new Map<string, OutboxHandler[]>();

  constructor(@InjectRepository(OutboxEvent) private readonly repo: Repository<OutboxEvent>) {}

  /** Emit INSIDE the caller's transaction. */
  async emit(
    manager: EntityManager,
    event: {
      tenantId: string;
      aggregate: string;
      aggregateId: string;
      eventType: string;
      payload: Record<string, unknown>;
    },
  ): Promise<void> {
    await manager.save(OutboxEvent, manager.create(OutboxEvent, event));
  }

  /** Register an in-process consumer. */
  subscribe(eventType: string, handler: OutboxHandler): void {
    const existing = this.handlers.get(eventType) ?? [];
    existing.push(handler);
    this.handlers.set(eventType, existing);
  }

  @Cron('*/10 * * * * *')
  async relay(): Promise<void> {
    const pending = await this.repo.find({
      where: { publishedAt: IsNull() },
      order: { id: 'ASC' },
      take: 100,
    });
    if (!pending.length) return;

    let delivered = 0;
    for (const event of pending) {
      try {
        for (const handler of this.handlers.get(event.eventType) ?? []) {
          await handler(event);
        }
        event.publishedAt = new Date();
        event.attempts += 1;
        await this.repo.save(event);
        delivered++;
      } catch (err) {
        event.attempts += 1;
        event.lastError = String(err).slice(0, 1000);
        await this.repo.save(event);
        this.logger.error(`relay failed for event ${event.id} (${event.eventType}): ${err}`);
      }
    }
    if (delivered) this.logger.log(`relayed ${delivered}/${pending.length} event(s)`);
  }
}
