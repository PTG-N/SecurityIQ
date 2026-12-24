import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { toEntityShape } from '../event-store/event-query';
import { BadRequestException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import * as crypto from 'crypto';
import { Alert, AlertStatus, Detection, EventSource, SecurityEvent, Severity } from '../../entities';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Principal } from '../../common/auth/principal';

/**
 * The unified alert surface (§33).
 *
 * Two ways in, and both land in the same table:
 *
 *   raiseFromDetection  SecurityIQ's own rule engine reached a conclusion
 *   raiseFromSource     an external system (Wazuh today) already had one
 *
 * Deduplication is by `alertKey`. Re-observing the same condition extends
 * `lastSeenAt` rather than inserting a near-identical row — a laptop sweeping
 * hourly would otherwise produce twenty-four copies of the same finding a day,
 * and an analyst queue that grows by construction is one nobody reads.
 */

/** Transitions an analyst is allowed to make (§9, §33). */
const ALLOWED_TRANSITIONS: Record<AlertStatus, AlertStatus[]> = {
  new: ['acknowledged', 'investigating', 'closed'],
  acknowledged: ['investigating', 'resolved', 'closed'],
  investigating: ['resolved', 'closed'],
  resolved: ['closed', 'investigating'],
  closed: [],
};

export interface RaiseFromSourceInput {
  source: EventSource;
  sourceEventId?: string | null;
  sourceRuleId?: string | null;
  title: string;
  description?: string | null;
  severity: Severity;
  confidence?: number;
  deviceId?: string | null;
  userName?: string | null;
  mitreTechnique?: string | null;
  mitreTactic?: string | null;
  occurredAt: Date;
  eventIds?: string[];
  evidenceIds?: string[];
  metadata?: Record<string, unknown>;
}

export interface AlertFilter {
  severity?: string;
  source?: string;
  status?: string;
  deviceId?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

@Injectable()
export class AlertsService {
  private readonly logger = new Logger('alerts');

  constructor(private readonly ctx: TenantContext, private readonly store: AgentEventStore = new PostgresEventStore()) {}

  /**
   * Raise an alert from an internal detection.
   *
   * The alert inherits the detection's severity and MITRE mapping rather than
   * recomputing them — two subtly different opinions about the same detection
   * is worse than one.
   */
  async raiseFromDetection(
    manager: EntityManager,
    tenantId: string,
    detection: Detection,
  ): Promise<Alert> {
    const alertKey = `AGENT:${detection.detectionKey}`;
    return this.upsert(manager, {
      tenantId,
      alertKey,
      title: detection.name,
      // The engine's own explanation, carried across so the analyst sees WHY
      // rather than only WHAT.
      description: detection.explanation ?? null,
      source: 'AGENT',
      sourceEventId: detection.detectionKey,
      sourceRuleId: detection.ruleId,
      detectionId: detection.id,
      severity: detection.severity as Severity,
      confidence: Number(detection.confidence ?? 1),
      deviceId: detection.deviceId,
      userName: null,
      mitreTechnique: detection.mitreTechnique,
      mitreTactic: detection.mitreTactic,
      eventIds: [],
      // `evidence` holds evidence objects; the alert stores their ids.
      evidenceIds: (detection.evidence ?? [])
        .map((e) => (typeof e === 'string' ? e : (e as { id?: string })?.id))
        .filter((id): id is string => !!id),
      observedAt: detection.detectedAt,
      metadata: {},
    });
  }

  /** Raise an alert normalised from an external source (§9). */
  async raiseFromSource(
    manager: EntityManager,
    tenantId: string,
    input: RaiseFromSourceInput,
  ): Promise<Alert> {
    // A source that supplies its own event id keys on that; otherwise fall back
    // to a content hash so the same condition still deduplicates.
    const discriminator = input.sourceEventId
      ?? crypto.createHash('sha256')
        .update([input.source, input.sourceRuleId, input.deviceId, input.title].join('|'))
        .digest('hex').slice(0, 32);

    return this.upsert(manager, {
      tenantId,
      alertKey: `${input.source}:${discriminator}`,
      title: input.title,
      description: input.description ?? null,
      source: input.source,
      sourceEventId: input.sourceEventId ?? null,
      sourceRuleId: input.sourceRuleId ?? null,
      detectionId: null,
      severity: input.severity,
      confidence: input.confidence ?? 1,
      deviceId: input.deviceId ?? null,
      userName: input.userName ?? null,
      mitreTechnique: input.mitreTechnique ?? null,
      mitreTactic: input.mitreTactic ?? null,
      eventIds: input.eventIds ?? [],
      evidenceIds: input.evidenceIds ?? [],
      observedAt: input.occurredAt,
      metadata: input.metadata ?? {},
    });
  }

  private async upsert(
    manager: EntityManager,
    fields: Omit<Partial<Alert>, 'firstSeenAt' | 'lastSeenAt'> & {
      tenantId: string; alertKey: string; observedAt: Date;
    },
  ): Promise<Alert> {
    const { observedAt, ...rest } = fields;

    const existing = await manager.findOne(Alert, {
      where: { tenantId: fields.tenantId, alertKey: fields.alertKey },
    });

    if (existing) {
      existing.lastSeenAt = observedAt > existing.lastSeenAt ? observedAt : existing.lastSeenAt;
      // Severity can escalate on re-observation but never silently de-escalate:
      // an analyst who triaged a HIGH should not find it downgraded under them.
      if (severityRank(rest.severity as Severity) > severityRank(existing.severity)) {
        existing.severity = rest.severity as Severity;
      }
      // Merge evidence without duplicating.
      existing.evidenceIds = [...new Set([...existing.evidenceIds, ...(rest.evidenceIds ?? [])])];
      existing.eventIds = [...new Set([...existing.eventIds, ...(rest.eventIds ?? [])])];
      return manager.save(Alert, existing);
    }

    return manager.save(Alert, manager.create(Alert, {
      ...rest,
      firstSeenAt: observedAt,
      lastSeenAt: observedAt,
      status: 'new',
    }));
  }

  /** Filtered, paginated list (§33, §50). */
  async list(filter: AlertFilter = {}) {
    const limit = Math.min(Math.max(Number(filter.limit) || 50, 1), 500);
    const offset = Math.max(Number(filter.offset) || 0, 0);

    const qb = this.ctx.manager.createQueryBuilder(Alert, 'a');
    if (filter.severity) qb.andWhere('a.severity = :severity', { severity: filter.severity });
    if (filter.source) qb.andWhere('a.source = :source', { source: filter.source });
    if (filter.status) qb.andWhere('a.status = :status', { status: filter.status });
    if (filter.deviceId) qb.andWhere('a.deviceId = :deviceId', { deviceId: filter.deviceId });
    if (filter.since) qb.andWhere('a.lastSeenAt >= :since', { since: new Date(filter.since) });
    if (filter.until) qb.andWhere('a.lastSeenAt <= :until', { until: new Date(filter.until) });

    const [rows, total] = await qb
      .orderBy('a.lastSeenAt', 'DESC')
      .take(limit)
      .skip(offset)
      .getManyAndCount();

    return { total, limit, offset, alerts: rows };
  }

  async get(id: string): Promise<Alert> {
    const alert = await this.ctx.manager.findOne(Alert, { where: { id } });
    if (!alert) throw new NotFoundException(`No alert ${id}`);
    return alert;
  }

  /** Summary counts for the dashboard (§39). */
  async summary() {
    const rows = await this.ctx.manager
      .createQueryBuilder(Alert, 'a')
      .select('a.severity', 'severity')
      .addSelect('a.status', 'status')
      .addSelect('COUNT(*)', 'count')
      .groupBy('a.severity')
      .addGroupBy('a.status')
      .getRawMany();

    const bySeverity: Record<string, number> = {};
    const byStatus: Record<string, number> = {};
    let open = 0;
    let total = 0;

    for (const r of rows) {
      const n = Number(r.count);
      total += n;
      bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + n;
      byStatus[r.status] = (byStatus[r.status] ?? 0) + n;
      if (r.status !== 'resolved' && r.status !== 'closed') open += n;
    }

    return {
      total,
      open,
      critical: bySeverity.critical ?? 0,
      bySeverity,
      byStatus,
      // §40 — say plainly when there is nothing, rather than rendering zeros
      // that look like a measured result.
      dataState: total === 0 ? 'NO DATA' : 'LIVE',
    };
  }

  /**
   * Move an alert through its lifecycle.
   *
   * Transitions are validated rather than assigned freely: an alert that can go
   * from `closed` straight back to `new` makes the audit trail unreadable.
   */
  async transition(
    principal: Principal,
    id: string,
    next: AlertStatus,
    note?: string,
  ): Promise<Alert> {
    const alert = await this.get(id);
    const permitted = ALLOWED_TRANSITIONS[alert.status] ?? [];
    if (!permitted.includes(next)) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/invalid-transition',
        title: 'Invalid alert transition',
        status: 400,
        detail: `An alert in '${alert.status}' cannot move to '${next}'. Allowed: ${permitted.join(', ') || 'none'}.`,
      });
    }

    const now = new Date();
    alert.status = next;
    if (next === 'acknowledged') alert.acknowledgedAt ??= now;
    if (next === 'resolved') alert.resolvedAt = now;
    if (next === 'closed') alert.closedAt = now;
    if (!alert.assignedTo && next !== 'closed') alert.assignedTo = principal.email;
    if (note) {
      alert.metadata = {
        ...alert.metadata,
        notes: [...((alert.metadata?.notes as unknown[]) ?? []), {
          at: now.toISOString(), by: principal.email, note,
        }],
      };
    }

    return this.ctx.manager.save(Alert, alert);
  }

  /**
   * Raise alerts for detections that do not have one yet.
   *
   * Needed because detections predate the alert table, and because a detection
   * upserted while the alert pipeline was down would otherwise never surface.
   * Idempotent: `upsert` keys on alertKey, so running it twice changes nothing.
   */
  async reconcileFromDetections(): Promise<{ examined: number; raised: number }> {
    const manager = this.ctx.manager;
    const detections = await manager.find(Detection, { order: { detectedAt: 'DESC' }, take: 1000 });

    let raised = 0;
    for (const detection of detections) {
      const key = `AGENT:${detection.detectionKey}`;
      const existing = await manager.findOne(Alert, {
        where: { tenantId: detection.tenantId, alertKey: key },
      });
      if (existing) continue;
      await this.raiseFromDetection(manager, detection.tenantId, detection);
      raised += 1;
    }

    if (raised) this.logger.log(`reconcile raised ${raised} alert(s) from existing detections`);
    return { examined: detections.length, raised };
  }

  /** Events referenced by an alert, for the detail view. */
  async relatedEvents(id: string): Promise<SecurityEvent[]> {
    const alert = await this.get(id);
    if (alert.eventIds.length === 0) return [];
    // From the event store (ClickHouse in pipeline mode; docs/agent/EVENT-PIPELINE.md).
    const rows = await this.store.byIds(alert.tenantId, alert.eventIds, this.ctx.manager);
    return rows.map((e) => toEntityShape(e, alert.tenantId) as unknown as SecurityEvent);
  }
}

const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
export function severityRank(s: Severity | undefined): number {
  return s ? SEVERITY_ORDER.indexOf(s) : -1;
}
export { ALLOWED_TRANSITIONS };
