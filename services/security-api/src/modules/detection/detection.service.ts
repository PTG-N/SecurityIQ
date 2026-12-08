import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { OutboxService } from '../../common/outbox/outbox.service';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AlertsService } from '../alerts/alerts.service';
import { Detection, Evidence, ProcessEvent, SessionEvent } from '../../entities';
import { DetectionEngine } from './detection.engine';
import { ConnectionFact, DetectionContext, ProcessFact, SessionFact } from './techniques';

/**
 * Telemetry → detection pipeline.
 *
 * Normalize → deduplicate → persist → detect → evidence → risk signal.
 */
@Injectable()
export class DetectionService {
  private readonly logger = new Logger('detection');

  constructor(
    private readonly engine: DetectionEngine,
    private readonly ctx: TenantContext,
    private readonly alerts: AlertsService,
    private readonly audit: AuditService,
    private readonly outbox: OutboxService,
  ) {}

  /**
   * Ingest one sweep's EDR telemetry and run detection.
   *
   * Called inside the ingest transaction so telemetry, detections, evidence and
   * the outbox event all commit together.
   */
  async ingestAndDetect(
    manager: EntityManager,
    tenantId: string,
    deviceId: string,
    platform: string,
    tables: Record<string, { rows: any[]; supported?: boolean; error?: string }>,
    observedAt: Date,
  ): Promise<{ detections: number; behavioral: { score: number; drivers: string[] } }> {
    const processes = this.normaliseProcesses(tables, observedAt);
    const sessions = this.normaliseSessions(tables);
    const connections = this.normaliseConnections(tables);

    await this.persistProcesses(manager, tenantId, deviceId, processes, observedAt);
    await this.persistSessions(manager, tenantId, deviceId, sessions, observedAt);

    const ctx: DetectionContext = {
      deviceId, platform, processes, connections, sessions,
      services: tables.services?.rows ?? [],
      observedAt,
    };

    const hits = this.engine.evaluate(ctx);
    const behavioral = this.engine.behavioralScore(hits);

    for (const hit of hits) {
      const key = this.engine.detectionKey(deviceId, hit);

      // Upsert: re-observing the same behaviour updates one record rather than
      // generating a fresh alert every sweep.
      const existing = await manager.findOne(Detection, {
        where: { tenantId, detectionKey: key },
      });

      if (existing) {
        existing.detectedAt = observedAt;
        existing.confidence = hit.confidence;
        await manager.save(Detection, existing);
        continue;
      }

      await manager.save(Detection, manager.create(Detection, {
        tenantId, detectionKey: key,
        ruleId: hit.ruleId, ruleVersion: hit.ruleVersion, name: hit.name,
        deviceId, severity: hit.severity, technique: hit.technique,
        mitreTechnique: hit.mitreTechnique ?? null,
        mitreTactic: hit.mitreTactic ?? null,
        confidence: hit.confidence,
        explanation: hit.explanation,
        evidence: hit.evidence,
        processChain: hit.processChain ?? null,
        actionable: hit.actionable,
        status: 'new',
        detectedAt: observedAt,
      }));

      await manager.save(Evidence, manager.create(Evidence, {
        tenantId,
        evidenceType: 'detection',
        subjectType: 'endpoint', subjectId: deviceId,
        sourceSystem: 'securityiq-detection-engine',
        authority: 'authoritative',
        body: { ruleId: hit.ruleId, technique: hit.technique, evidence: hit.evidence,
                mitre: hit.mitreTechnique, confidence: hit.confidence },
        sensitivity: 'confidential',
        validFrom: observedAt, validTo: null,
        observedAt, source: `detection/${hit.ruleId}`,
        confidence: hit.confidence,
      }));

      if (hit.actionable) {
        await this.outbox.emit(manager, {
          tenantId, aggregate: 'detection', aggregateId: key,
          eventType: 'detection.raised',
          payload: {
            detectionKey: key, deviceId, ruleId: hit.ruleId, name: hit.name,
            severity: hit.severity, technique: hit.technique,
            mitreTechnique: hit.mitreTechnique, confidence: hit.confidence,
            processChain: hit.processChain,
          },
        });
      }
    }

    if (hits.length) {
      this.logger.log(
        `${deviceId}: ${hits.length} detection(s), ${hits.filter((h) => h.actionable).length} actionable, behavioural score ${behavioral.score}`,
      );
    }
    return { detections: hits.length, behavioral };
  }

  // ── Normalisation ──────────────────────────────────────────────────────────

  private normaliseProcesses(tables: Record<string, any>, observedAt: Date): ProcessFact[] {
    const rows = tables.processes?.rows ?? [];
    const tree = new Map<string, any>();
    for (const edge of tables.process_tree?.rows ?? []) {
      tree.set(String(edge.pid), edge);
    }

    return rows.map((r: any): ProcessFact => {
      const edge = tree.get(String(Math.trunc(Number(r.pid))));
      return {
        pid: Math.trunc(Number(r.pid)),
        ppid: r.ppid === undefined || r.ppid === null ? null : Math.trunc(Number(r.ppid)),
        name: String(r.name ?? ''),
        path: r.path ?? null,
        cmdline: r.cmdline ?? null,
        parentName: edge?.parent_name ?? null,
        parentPath: edge?.parent_path ?? null,
        parentKnown: edge ? edge.parent_known !== false : true,
        userName: r.user ?? null,
        uid: r.uid === undefined || r.uid === null ? null : Math.trunc(Number(r.uid)),
      };
    });
  }

  private normaliseSessions(tables: Record<string, any>): SessionFact[] {
    return (tables.logged_in_users?.rows ?? []).map((r: any) => ({
      userName: String(r.user ?? ''),
      sessionType: r.type ?? 'local',
      remoteHost: r.remote_host || null,
    }));
  }

  private normaliseConnections(tables: Record<string, any>): ConnectionFact[] {
    return (tables.network_connections?.rows ?? []).map((r: any) => ({
      process: r.process ?? null,
      remoteAddress: r.remote_address ?? null,
      remotePort: r.remote_port === undefined ? null : Math.trunc(Number(r.remote_port)),
      protocol: r.protocol ?? null,
      direction: r.direction ?? 'outbound',
    }));
  }

  // ── Persistence ────────────────────────────────────────────────────────────

  /**
   * Persist processes, collapsing re-observations.
   *
   * A 700-process laptop sweeping hourly would otherwise write 700 rows an
   * hour forever. Matching on (device, pid, name) and extending
   * `last_observed_at` keeps the table proportional to distinct processes.
   */
  private async persistProcesses(
    manager: EntityManager, tenantId: string, deviceId: string,
    processes: ProcessFact[], observedAt: Date,
  ): Promise<void> {
    for (const p of processes) {
      if (!p.name) continue;

      const existing = await manager.findOne(ProcessEvent, {
        where: { tenantId, deviceId, pid: p.pid, name: p.name },
        order: { firstObservedAt: 'DESC' },
      });

      if (existing) {
        existing.lastObservedAt = observedAt;
        existing.observedAt = observedAt;
        await manager.save(ProcessEvent, existing);
        continue;
      }

      await manager.save(ProcessEvent, manager.create(ProcessEvent, {
        tenantId, deviceId,
        pid: p.pid, ppid: p.ppid, name: p.name, path: p.path,
        cmdline: p.cmdline,
        cmdlineHash: p.cmdline
          ? crypto.createHash('sha256').update(p.cmdline).digest('hex')
          : null,
        parentName: p.parentName, parentPath: p.parentPath,
        parentKnown: p.parentKnown ?? true,
        userName: p.userName, uid: p.uid,
        observedAt, firstObservedAt: observedAt, lastObservedAt: observedAt,
      }));
    }
  }

  private async persistSessions(
    manager: EntityManager, tenantId: string, deviceId: string,
    sessions: SessionFact[], observedAt: Date,
  ): Promise<void> {
    for (const s of sessions) {
      if (!s.userName) continue;
      const existing = await manager.findOne(SessionEvent, {
        where: { tenantId, deviceId, userName: s.userName },
        order: { firstObservedAt: 'DESC' },
      });
      if (existing) {
        existing.lastObservedAt = observedAt;
        existing.observedAt = observedAt;
        await manager.save(SessionEvent, existing);
        continue;
      }
      await manager.save(SessionEvent, manager.create(SessionEvent, {
        tenantId, deviceId,
        userName: s.userName, tty: (s as any).tty ?? null,
        sessionType: s.sessionType ?? 'local', remoteHost: s.remoteHost,
        observedAt, firstObservedAt: observedAt, lastObservedAt: observedAt,
      }));
    }
  }

  // ── Query surface ──────────────────────────────────────────────────────────

  async list(principal: Principal, query: { deviceId?: string; status?: string; actionable?: string } = {}) {
    const qb = this.ctx.manager.createQueryBuilder(Detection, 'd')
      .where('d.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('d.detectedAt', 'DESC')
      .limit(200);
    if (query.deviceId) qb.andWhere('d.deviceId = :deviceId', { deviceId: query.deviceId });
    if (query.status) qb.andWhere('d.status = :status', { status: query.status });
    if (query.actionable === 'true') qb.andWhere('d.actionable = true');
    return { items: await qb.getMany() };
  }

  /** MITRE ATT&CK coverage across observed detections. */
  async attackMatrix(principal: Principal) {
    return this.ctx.manager.query(
      `SELECT mitre_tactic AS tactic, mitre_technique AS technique, technique AS category,
              COUNT(*)::int AS detections,
              COUNT(DISTINCT device_id)::int AS endpoints,
              MAX(severity) AS peak_severity
         FROM detection
        WHERE tenant_id = $1 AND mitre_technique IS NOT NULL
        GROUP BY mitre_tactic, mitre_technique, technique
        ORDER BY detections DESC`,
      [principal.tenantId],
    );
  }

  /** Process tree for one device, for the investigation view. */
  async processTree(principal: Principal, deviceId: string) {
    return this.ctx.manager.query(
      `SELECT pid, ppid, name, parent_name, path, cmdline, user_name,
              parent_known, first_observed_at, last_observed_at
         FROM process_event
        WHERE tenant_id = $1 AND device_id = $2
        ORDER BY ppid NULLS FIRST, pid
        LIMIT 2000`,
      [principal.tenantId, deviceId],
    );
  }

  async updateStatus(principal: Principal, detectionKey: string, status: string) {
    return this.ctx.manager.transaction(async (manager) => {
      const detection = await manager.findOne(Detection, {
        where: { tenantId: principal.tenantId, detectionKey },
      });
      if (!detection) throw new Error(`Detection ${detectionKey} not found`);
      const from = detection.status;
      detection.status = status as any;
      await manager.save(Detection, detection);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'detection.status_changed',
        targetType: 'detection', targetId: detectionKey,
        payload: { from, to: status, ruleId: detection.ruleId },
      });
      return detection;
    });
  }
}
