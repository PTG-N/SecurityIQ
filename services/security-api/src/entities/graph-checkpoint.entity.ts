import { Column, Entity, PrimaryColumn, UpdateDateColumn } from 'typeorm';

/**
 * Graph projection position.
 *
 * The graph is DERIVED and rebuildable: reset this to 0 and the whole Neo4j
 * store reconstructs from the outbox. That property is what allows the graph
 * schema to evolve without a migration dance.
 */
@Entity('graph_checkpoint')
export class GraphCheckpoint {
  @PrimaryColumn({ type: 'text' })
  consumer: string;

  @Column({ name: 'last_event_id', type: 'bigint', default: 0 })
  lastEventId: string;

  @Column({ name: 'events_processed', type: 'bigint', default: 0 })
  eventsProcessed: string;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
