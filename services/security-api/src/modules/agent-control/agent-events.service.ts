import { BadRequestException, Injectable, Logger, PayloadTooLargeException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AgentDeviceContext, withTenant } from './agent-tenancy';
import {
  EVENT_SCHEMA_VERSION, MAX_BATCH_BYTES, MAX_EVENTS_PER_BATCH, WireEvent, toSecurityEventRow, validateEvent,
} from './wire/events';

export interface UploadAck {
  accepted: number;
  rejected: number;
  rejection_reasons: string[];
}

/** security_event columns written for agent telemetry, in insert order. */
const COLUMNS = [
  'tenant_id', 'event_key', 'source', 'source_event_id', 'source_rule_id', 'event_type', 'severity',
  'occurred_at', 'device_id', 'hostname', 'user_name', 'source_ip', 'destination_ip', 'source_port',
  'destination_port', 'process_name', 'process_path', 'command_line', 'file_path', 'file_hash',
  'rule_id', 'rule_description', 'mitre_technique', 'mitre_tactic', 'registry_key', 'registry_value',
  'response_status', 'raw_event', 'metadata',
] as const;
const JSON_COLUMNS = new Set(['raw_event', 'metadata']);
const CHUNK = 500;
const MAX_REASONS = 20;

/**
 * EventBatch → security_event (source 'AGENT').
 *
 * Every event is validated against the closed type list and its required
 * payload, and must name the authenticated device. Invalid events are counted
 * in `rejected` and never stored. Valid events are inserted idempotently on
 * (tenant_id, event_key): the agent's spool delivers at least once, so a
 * re-sent event is accepted again without a second row.
 */
@Injectable()
export class AgentEventsService {
  private readonly logger = new Logger('agent-events');

  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  async upload(device: AgentDeviceContext, body: unknown, rawBytes: number): Promise<UploadAck> {
    if (rawBytes > MAX_BATCH_BYTES) throw new PayloadTooLargeException(`Batches are limited to ${MAX_BATCH_BYTES} bytes.`);
    const batch = (typeof body === 'object' && body !== null ? body : {}) as Record<string, any>;
    if (batch.device_id !== device.deviceId) throw new BadRequestException('Batch device_id does not match the authenticated device.');
    const schema = String(batch.schema_version ?? '');
    if (schema.split('.')[0] !== EVENT_SCHEMA_VERSION.split('.')[0]) {
      throw new BadRequestException(`Unsupported event schema version '${schema}'; this server accepts ${EVENT_SCHEMA_VERSION.split('.')[0]}.x.`);
    }
    const events: unknown[] = Array.isArray(batch.events) ? batch.events : [];
    if (events.length > MAX_EVENTS_PER_BATCH) throw new PayloadTooLargeException(`Batches are limited to ${MAX_EVENTS_PER_BATCH} events.`);

    const { rows, rejected, reasons } = AgentEventsService.prepare(device, batch, events);
    if (rows.length) {
      await withTenant(this.dataSource, device.tenantId, (m) => this.insert(m, rows));
    }
    if (rejected || Number(batch.dropped) > 0) {
      this.logger.warn(`device ${device.deviceId}: ${rows.length} accepted, ${rejected} rejected, ${Number(batch.dropped) || 0} dropped on device`);
    }
    return { accepted: rows.length, rejected, rejection_reasons: reasons };
  }

  /** Validate and map. Pure apart from the inputs; exposed for specs. */
  static prepare(device: AgentDeviceContext, batch: Record<string, any>, events: unknown[]) {
    const rows: Record<string, unknown>[] = [];
    const reasons: string[] = [];
    const seen = new Set<string>();
    let rejected = 0;
    events.forEach((e, i) => {
      const errs = validateEvent(e, device.deviceId);
      if (errs.length) {
        rejected++;
        if (reasons.length < MAX_REASONS) reasons.push(`event ${i}: ${errs.join('; ')}`);
        return;
      }
      const ev = e as WireEvent;
      if (seen.has(ev.event_key as string)) return; // duplicate inside one batch: accepted once
      seen.add(ev.event_key as string);
      rows.push(toSecurityEventRow(ev, {
        tenantId: device.tenantId,
        schemaVersion: String(batch.schema_version ?? ''),
        agentVersion: String(batch.agent_version ?? '').slice(0, 64),
      }));
    });
    return { rows, rejected, reasons };
  }

  private async insert(manager: EntityManager, rows: Record<string, unknown>[]): Promise<void> {
    for (let i = 0; i < rows.length; i += CHUNK) {
      const chunk = rows.slice(i, i + CHUNK);
      const params: unknown[] = [];
      const tuples = chunk.map((row) => {
        const slots = COLUMNS.map((col) => {
          const v = row[col];
          params.push(JSON_COLUMNS.has(col) && v !== null && v !== undefined ? JSON.stringify(v) : v ?? null);
          return `$${params.length}`;
        });
        return `(${slots.join(', ')})`;
      });
      // Column names are the fixed list above; only values are parameters.
      await manager.query(
        `INSERT INTO security_event (${COLUMNS.join(', ')}) VALUES ${tuples.join(', ')}
           ON CONFLICT (tenant_id, event_key) DO NOTHING`,
        params,
      );
    }
  }
}
