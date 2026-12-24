import { BadRequestException, Inject, Injectable, Logger, Optional, PayloadTooLargeException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AgentDeviceContext, withTenant } from './agent-tenancy';
import {
  EVENT_SCHEMA_VERSION, MAX_BATCH_BYTES, MAX_EVENTS_PER_BATCH, WireEvent, isContainerInventory, isExperience, isInventoryHistory, isInventorySnapshot, toChangeEventRow,
  toSecurityEventRow, validateEvent,
} from './wire/events';
import { parseSnapshotPart } from '../vuln-intel/inventory/snapshot';
import { StoredPart, storeSnapshotParts } from '../vuln-intel/inventory/store';
import { PreparedExperience, prepareExperience, storeExperience } from './experience/experience-store';
import { ContainerPart, parseContainerPart } from '../vuln-mgmt/containers/inventory';
import { storeContainerParts } from '../vuln-mgmt/containers/store';
import { AUTO_QUARANTINE_COLUMNS, INSERT_AUTO_QUARANTINE_SQL, toAutoQuarantineRow } from './wire/auto-quarantine';
import { eventId } from '../event-store/event-id';
import { isRawTelemetryRow } from '../event-store/event-query';
import { EVENT_STORE_CONFIG, EventStoreConfig } from '../event-store/event-store.config';
import { INGEST_PUBLISHER, recordAgentLoss } from '../event-store/event-pipeline.service';
import { IngestPublisher } from '../event-store/ingest-publisher';

export interface UploadAck {
  accepted: number;
  rejected: number;
  rejection_reasons: string[];
}

/** security_event columns written for agent telemetry, in insert order. */
const COLUMNS = [
  'id', 'tenant_id', 'event_key', 'source', 'source_event_id', 'source_rule_id', 'event_type', 'severity',
  'occurred_at', 'device_id', 'hostname', 'user_name', 'source_ip', 'destination_ip', 'source_port',
  'destination_port', 'process_name', 'process_path', 'command_line', 'file_path', 'file_hash',
  'rule_id', 'rule_description', 'mitre_technique', 'mitre_tactic', 'registry_key', 'registry_value',
  'response_status', 'raw_event', 'metadata',
] as const;
const JSON_COLUMNS = new Set(['raw_event', 'metadata', 'prior_state', 'current_state']);

/** change_event columns written for inventory history, in insert order. */
const CHANGE_COLUMNS = [
  'tenant_id', 'change_key', 'subject_type', 'subject_id', 'change_type', 'field_name',
  'prior_state', 'current_state', 'first_observed_at', 'actor', 'source',
] as const;
const CHUNK = 500;
const MAX_REASONS = 20;
/** Server-only bound (the agent's keys are UUID-like); also the ingest service's limit. */
export const MAX_EVENT_KEY = 512;

/**
 * EventBatch → security_event (source 'AGENT').
 *
 * Every event is validated against the closed type list and its required
 * payload, and must name the authenticated device. Invalid events are counted
 * in `rejected` and never stored. Valid events are inserted idempotently on
 * (tenant_id, event_key): the agent's spool delivers at least once, so a
 * re-sent event is accepted again without a second row.
 *
 * `inventory_change` events are asset-inventory history, not telemetry: they
 * are written to `change_event` (prior/current state) and never to
 * security_event, so detections, alerts and correlation never see them.
 *
 * An automatic quarantine (decision 10: `response_action`, `automatic: true`,
 * `raw_event.action` QUARANTINE_FILE) is stored in security_event like any
 * event AND recorded in `agent_auto_quarantine` (file, hash, detection,
 * quarantine id), in the same transaction, for the console and RESTORE_FILE.
 *
 * `inventory_snapshot` parts (decision 14, CVE matching) go to the vuln-intel
 * inventory store in the same transaction (never to security_event); a part
 * whose raw_event is malformed is rejected like any invalid event.
 *
 * `experience_sample` and `experience_probe` (decision 14, batch D1) go to
 * the experience tables and their hourly rollups in the same transaction
 * (experience/experience-store.ts), never to security_event.
 *
 * `container_inventory` parts (decision 15, container image scans) go to the
 * vuln-mgmt container store in the same transaction, never to
 * security_event; matching runs later, outside the upload path.
 *
 * Event pipeline (AGENT_EVENT_STORE=pipeline, docs/agent/EVENT-PIPELINE.md):
 * every telemetry row is first published to the ingest service (NATS
 * JetStream -> ClickHouse) and the high-volume raw types are NOT written to
 * security_event; the signal types still are. A pipeline that cannot take
 * the batch is a 503: nothing is acknowledged and the agent re-sends it from
 * its spool. In both modes the batch's `dropped` count and the events
 * refused by validation are added to agent_event_loss (EDR-01.3).
 */
@Injectable()
export class AgentEventsService {
  private readonly logger = new Logger('agent-events');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Optional() @Inject(EVENT_STORE_CONFIG) private readonly storeConfig?: EventStoreConfig,
    @Optional() @Inject(INGEST_PUBLISHER) private readonly publisher?: IngestPublisher | null,
  ) {}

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

    const { rows, changes, autoQuarantines, snapshots, experience, containers, rejected, reasons } = AgentEventsService.prepare(device, batch, events);
    const dropped = Math.max(0, Math.floor(Number(batch.dropped)) || 0);
    const pipeline = this.storeConfig?.mode === 'pipeline';
    if (pipeline && !this.publisher) throw new Error('AGENT_EVENT_STORE=pipeline without an ingest publisher');
    if (pipeline && rows.length) {
      // First: only once the pipeline holds the rows does PostgreSQL get
      // its part. A failure here is a 503 and the agent re-sends the batch.
      await this.publisher!.publish({
        tenantId: device.tenantId, deviceId: device.deviceId, receivedAt: new Date(), schemaVersion: String(batch.schema_version ?? ''),
        agentVersion: String(batch.agent_version ?? ''), dropped, rows,
      });
    }
    const pgRows = pipeline ? rows.filter((r) => !isRawTelemetryRow(r as any)) : rows;
    if (pgRows.length || changes.length || snapshots.length || experience.length || containers.length || rejected || dropped) {
      await withTenant(this.dataSource, device.tenantId, async (m) => {
        if (pgRows.length) await this.insert(m, pgRows);
        if (changes.length) await this.insertChanges(m, changes);
        for (const q of autoQuarantines) await m.query(INSERT_AUTO_QUARANTINE_SQL, AUTO_QUARANTINE_COLUMNS.map((c) => q[c] ?? null));
        if (snapshots.length) await storeSnapshotParts(m, device.tenantId, device.deviceId, snapshots);
        if (experience.length) await storeExperience(m, device.tenantId, device.deviceId, experience);
        if (containers.length) await storeContainerParts(m, device.tenantId, device.deviceId, containers);
        if (dropped) await recordAgentLoss(m, device.tenantId, device.deviceId, 'device_dropped', dropped);
        if (rejected) await recordAgentLoss(m, device.tenantId, device.deviceId, 'server_rejected', rejected);
      });
    }
    if (autoQuarantines.length) {
      this.logger.log(`device ${device.deviceId}: ${autoQuarantines.length} automatic quarantine report(s)`);
    }
    if (rejected || Number(batch.dropped) > 0) {
      this.logger.warn(`device ${device.deviceId}: ${rows.length} accepted, ${rejected} rejected, ${Number(batch.dropped) || 0} dropped on device`);
    }
    return { accepted: rows.length + changes.length + snapshots.length + experience.length + containers.length, rejected, rejection_reasons: reasons };
  }

  /** Validate and map. Pure apart from the inputs; exposed for specs. */
  static prepare(device: AgentDeviceContext, batch: Record<string, any>, events: unknown[]) {
    const rows: Record<string, unknown>[] = [];
    const changes: Record<string, unknown>[] = [];
    const autoQuarantines: Record<string, unknown>[] = [];
    const snapshots: StoredPart[] = [];
    const experience: PreparedExperience[] = [];
    const containers: ContainerPart[] = [];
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
      if (String(ev.event_key).length > MAX_EVENT_KEY) {
        rejected++;
        if (reasons.length < MAX_REASONS) reasons.push(`event ${i}: event_key is longer than ${MAX_EVENT_KEY} characters`);
        return;
      }
      if (seen.has(ev.event_key as string)) return; // duplicate inside one batch: accepted once
      seen.add(ev.event_key as string);
      const ctx = {
        tenantId: device.tenantId,
        schemaVersion: String(batch.schema_version ?? ''),
        agentVersion: String(batch.agent_version ?? '').slice(0, 64),
      };
      if (isInventorySnapshot(ev.event_type)) {
        const part = parseSnapshotPart(ev.raw_event);
        if (typeof part === 'string') {
          rejected++;
          if (reasons.length < MAX_REASONS) reasons.push(`event ${i}: ${part}`);
          return;
        }
        snapshots.push({ part, hostname: typeof ev.hostname === 'string' ? ev.hostname.slice(0, 256) : null, agentVersion: ctx.agentVersion || null });
        return;
      }
      if (isContainerInventory(ev.event_type)) {
        const part = parseContainerPart(ev.raw_event);
        if (typeof part === 'string') {
          rejected++;
          if (reasons.length < MAX_REASONS) reasons.push(`event ${i}: ${part}`);
          return;
        }
        containers.push(part);
        return;
      }
      if (isExperience(ev.event_type)) {
        const x = prepareExperience(ev);
        if (typeof x === 'string') {
          rejected++;
          if (reasons.length < MAX_REASONS) reasons.push(`event ${i}: ${x}`);
          return;
        }
        experience.push(x);
        return;
      }
      if (isInventoryHistory(ev.event_type)) changes.push(toChangeEventRow(ev, ctx));
      else rows.push({ id: eventId(device.tenantId, String(ev.event_key)), ...toSecurityEventRow(ev, ctx) });
      const aq = toAutoQuarantineRow(ev, device.tenantId);
      if (aq) autoQuarantines.push(aq);
    });
    return { rows, changes, autoQuarantines, snapshots, experience, containers, rejected, reasons };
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

  /**
   * change_event has no unique key on change_key, so idempotency (the spool
   * re-sends) is a NOT EXISTS on (tenant, source, change_key). Rows are
   * inserted one statement per chunk; duplicates inside a chunk were already
   * removed by prepare().
   */
  private async insertChanges(manager: EntityManager, rows: Record<string, unknown>[]): Promise<void> {
    for (let i = 0; i < rows.length; i += CHUNK) {
      const chunk = rows.slice(i, i + CHUNK);
      const params: unknown[] = [];
      const tuples = chunk.map((row) => {
        const slots = CHANGE_COLUMNS.map((col) => {
          const v = row[col];
          params.push(JSON_COLUMNS.has(col) && v !== null && v !== undefined ? JSON.stringify(v) : v ?? null);
          const cast = col === 'tenant_id' ? '::uuid' : col === 'first_observed_at' ? '::timestamptz'
            : JSON_COLUMNS.has(col) ? '::jsonb' : '::text';
          return `$${params.length}${cast}`;
        });
        return `(${slots.join(', ')})`;
      });
      await manager.query(
        `INSERT INTO change_event (${CHANGE_COLUMNS.join(', ')})
         SELECT v.* FROM (VALUES ${tuples.join(', ')}) AS v(${CHANGE_COLUMNS.join(', ')})
          WHERE NOT EXISTS (SELECT 1 FROM change_event c
                             WHERE c.tenant_id = v.tenant_id AND c.source = v.source AND c.change_key = v.change_key)`,
        params,
      );
    }
  }
}
