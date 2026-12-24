import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { DEVICE_ID_RE, toEntityShape } from '../event-store/event-query';
import { Injectable, NotFoundException } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import {
  Alert, Detection, Endpoint, Evidence, MalwareScan, MitreTechnique,
  ProcessEvent, ResponseAction, SecurityEvent, SessionEvent,
} from '../../entities';
import { CorrelationService } from '../correlation/correlation.service';

/**
 * The EDR incident view (Phases 6, 7, 14).
 *
 * ── WHAT THIS IS ─────────────────────────────────────────────────────────────
 * Composition, not new capability. Every fact below already exists in a table
 * some other module owns; the analyst's problem is that answering "what
 * happened" currently means six queries across five screens. This service
 * answers it once.
 *
 * ── THE RULE THAT SHAPES EVERY FIELD ─────────────────────────────────────────
 * Where the current telemetry cannot supply a value, the response says so
 * explicitly with `DATA_NOT_AVAILABLE` rather than returning null, an empty
 * string, or — worst — a plausible guess. A null renders as a blank cell and a
 * blank cell reads as "nothing there"; an analyst who cannot tell "no parent
 * process" from "we did not capture the parent process" will draw the wrong
 * conclusion, and they will draw it confidently.
 */
export const DATA_NOT_AVAILABLE = 'Data not available from current telemetry';

export interface ProcessNode {
  pid: number;
  ppid: number | null;
  name: string;
  path: string | typeof DATA_NOT_AVAILABLE;
  commandLine: string | typeof DATA_NOT_AVAILABLE;
  user: string | typeof DATA_NOT_AVAILABLE;
  hash: string | typeof DATA_NOT_AVAILABLE;
  startTime: string | typeof DATA_NOT_AVAILABLE;
  endpoint: string;
  /** False when the parent was not observed — the tree is rooted, not complete. */
  parentKnown: boolean;
  firstObservedAt: string;
  lastObservedAt: string;
  children: ProcessNode[];
}

@Injectable()
export class IncidentViewService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly correlation: CorrelationService,
    private readonly store: AgentEventStore = new PostgresEventStore(),
  ) {}

  /**
   * Everything about one detection, in one round trip.
   *
   * Answers the questions §6 lists: WHAT, WHEN, WHERE, WHO, HOW, which process,
   * which files, which connections, which technique, what response.
   */
  async detectionContext(principal: Principal, detectionKey: string) {
    const m = this.ctx.manager;

    const detection = await m.findOne(Detection, {
      where: { tenantId: principal.tenantId, detectionKey },
    });
    if (!detection) {
      // Decision 15: an agent detection (prevent: hash sets, YARA, canaries)
      // is a security_event, keyed by its event_key.
      const agentContext = await this.agentDetectionContext(principal, detectionKey);
      if (agentContext) return agentContext;
      throw new NotFoundException({
        type: 'https://securityiq/errors/unknown-detection',
        title: 'Detection not found', status: 404,
        detail: `No detection '${detectionKey}' in this tenant.`,
      });
    }

    const window = this.windowAround(detection.detectedAt);

    const [endpoint, sessions, events, relatedAlerts, evidence, actions, malware] =
      await Promise.all([
        m.findOne(Endpoint, {
          where: { tenantId: principal.tenantId, deviceId: detection.deviceId },
        }),
        m.find(SessionEvent, {
          where: { tenantId: principal.tenantId, deviceId: detection.deviceId },
          order: { lastObservedAt: 'DESC' }, take: 20,
        }),
        this.eventsInWindow(principal.tenantId, detection.deviceId, window),
        m.find(Alert, {
          where: { tenantId: principal.tenantId, deviceId: detection.deviceId },
          order: { lastSeenAt: 'DESC' }, take: 25,
        }),
        m.find(Evidence, {
          where: { tenantId: principal.tenantId, subjectId: detection.deviceId },
          order: { observedAt: 'DESC' }, take: 25,
        }),
        m.find(ResponseAction, {
          where: { tenantId: principal.tenantId, targetId: detection.deviceId },
          order: { requestedAt: 'DESC' }, take: 25,
        }),
        m.find(MalwareScan, {
          where: { tenantId: principal.tenantId, deviceId: detection.deviceId },
          order: { scannedAt: 'DESC' }, take: 25,
        }),
      ]);

    const processes = await this.processesFor(
      principal.tenantId, detection.deviceId, detection.processChain,
    );
    const mitre = await this.mitreFor(detection.mitreTechnique);

    // Network activity comes from events in the window that actually carry an
    // address. Listing every event and calling it network activity would pad
    // the view with rows that answer nothing.
    const network = events
      .filter((e) => e.destinationIp || e.sourceIp)
      .map((e) => ({
        at: e.occurredAt,
        process: e.processName ?? DATA_NOT_AVAILABLE,
        sourceIp: e.sourceIp ?? DATA_NOT_AVAILABLE,
        destinationIp: e.destinationIp ?? DATA_NOT_AVAILABLE,
        destinationPort: e.destinationPort ?? DATA_NOT_AVAILABLE,
        action: e.action ?? DATA_NOT_AVAILABLE,
        source: e.source,
      }));

    const files = [
      ...events.filter((e) => e.filePath).map((e) => ({
        at: e.occurredAt, path: e.filePath, hash: e.fileHash ?? DATA_NOT_AVAILABLE,
        eventType: e.eventType, source: e.source,
      })),
      ...malware.map((s) => ({
        at: s.scannedAt, path: s.filePath ?? DATA_NOT_AVAILABLE,
        hash: s.sha256 ?? DATA_NOT_AVAILABLE,
        eventType: `malware:${s.verdict}${s.malwareName ? ` (${s.malwareName})` : ''}`,
        source: s.scanner.toUpperCase(),
      })),
    ];

    const timeline = await this.correlation.correlateDevice(detection.deviceId, 100);

    return {
      detection: {
        detectionKey: detection.detectionKey,
        name: detection.name,
        ruleId: detection.ruleId,
        ruleVersion: detection.ruleVersion,
        severity: detection.severity,
        technique: detection.technique,
        confidence: detection.confidence,
        explanation: detection.explanation,
        status: detection.status,
        actionable: detection.actionable,
        detectedAt: detection.detectedAt,
        evidence: detection.evidence,
        // Restated so no consumer is tempted to render confidence as risk.
        confidenceNote:
          'Confidence is how well the behaviour matched the rule. It is NOT the probability of '
          + 'compromise, and it is NOT risk.',
      },

      endpoint: endpoint ? {
        deviceId: endpoint.deviceId,
        hostname: endpoint.hostname,
        platform: endpoint.platform,
        osVersion: endpoint.osVersion ?? DATA_NOT_AVAILABLE,
        primaryOwner: endpoint.primaryOwner ?? DATA_NOT_AVAILABLE,
        businessCriticality: endpoint.businessCriticality,
        dataClassification: endpoint.dataClassification,
        networkZone: endpoint.networkZone ?? DATA_NOT_AVAILABLE,
        identityConfidence: endpoint.identityConfidence,
        confidenceBand: endpoint.confidenceBand,
        lastSeenAt: endpoint.lastSeenAt,
      } : null,

      users: sessions.length ? sessions.map((s) => ({
        user: s.userName,
        sessionType: s.sessionType,
        remoteHost: s.remoteHost ?? DATA_NOT_AVAILABLE,
        firstObservedAt: s.firstObservedAt,
        lastObservedAt: s.lastObservedAt,
      })) : [],
      usersNote: sessions.length ? null
        : 'No session telemetry for this endpoint. WHO cannot be established from current data.',

      processTree: processes.tree,
      processNote: processes.note,

      network,
      networkNote: network.length ? null
        : 'No network events with an address in the detection window.',

      files,
      filesNote: files.length ? null : 'No file events in the detection window.',

      mitre,

      relatedEvents: events.slice(0, 100),
      relatedAlerts,
      evidence,
      responseActions: actions.map((a) => ({
        actionKey: a.actionKey, actionType: a.actionType, status: a.status,
        requestedBy: a.requestedBy, approvedBy: a.approvedBy,
        requestedAt: a.requestedAt, executedAt: a.executedAt,
        outcome: a.outcome, failureReason: a.failureReason,
      })),
      malwareScans: malware,

      timeline: timeline.timeline,
      contributors: timeline.contributors,
      isMultiSource: timeline.isMultiSource,

      window: { from: window.from, to: window.to },
      dataState: 'LIVE',
    };
  }

  /**
   * Context for an agent detection (decision 15): the detection event itself,
   * the device's other agent events in the window, its file, quarantine and
   * response history, and the ATT&CK mapping the rule carries.
   */
  private async agentDetectionContext(principal: Principal, eventKey: string) {
    const m = this.ctx.manager;
    const ev = await m.findOne(SecurityEvent, {
      where: { tenantId: principal.tenantId, eventKey, source: 'AGENT' as any, eventType: 'detection' },
    });
    if (!ev || !ev.deviceId) return null;
    const window = this.windowAround(ev.occurredAt);
    const [endpoint, events, actions, quarantines] = await Promise.all([
      m.findOne(Endpoint, { where: { tenantId: principal.tenantId, deviceId: ev.deviceId } }),
      this.eventsInWindow(principal.tenantId, ev.deviceId, window),
      m.find(ResponseAction, { where: { tenantId: principal.tenantId, targetId: ev.deviceId }, order: { requestedAt: 'DESC' }, take: 25 }),
      m.query(`SELECT outcome, quarantine_id, file_path, file_hash, error, occurred_at FROM agent_auto_quarantine
                WHERE tenant_id = $1 AND device_id = $2 AND detection_event_key = $3`, [principal.tenantId, ev.deviceId, eventKey]),
    ]);
    const processes = await this.processesFor(principal.tenantId, ev.deviceId, null);
    const meta = ((ev.metadata ?? {}) as any).agent ?? {};
    return {
      detection: {
        detectionKey: ev.eventKey, origin: 'agent', module: meta.module ?? null, name: ev.ruleDescription ?? ev.ruleId, ruleId: ev.ruleId,
        severity: ev.severity, detectedAt: ev.occurredAt, file: ev.filePath ? { path: ev.filePath, sha256: ev.fileHash } : null,
        process: meta.process ?? null, findings: (ev.rawEvent as any)?.findings ?? [], trigger: (ev.rawEvent as any)?.trigger ?? null,
        autoQuarantine: (ev.rawEvent as any)?.auto_quarantine ?? null,
        recommendedAction: (ev.rawEvent as any)?.recommended_action ?? null,
        confidenceNote: 'An agent detection is a signature, rule or heuristic match on the device; it carries no confidence score.',
      },
      endpoint: endpoint ? {
        deviceId: endpoint.deviceId, hostname: endpoint.hostname, platform: endpoint.platform,
        osVersion: endpoint.osVersion ?? DATA_NOT_AVAILABLE, businessCriticality: endpoint.businessCriticality,
        identityConfidence: endpoint.identityConfidence, confidenceBand: endpoint.confidenceBand, lastSeenAt: endpoint.lastSeenAt,
      } : null,
      processTree: processes.tree,
      processNote: processes.note,
      network: events.filter((e) => e.destinationIp || e.sourceIp).map((e) => ({
        at: e.occurredAt, process: e.processName ?? DATA_NOT_AVAILABLE, destinationIp: e.destinationIp ?? DATA_NOT_AVAILABLE,
        destinationPort: e.destinationPort ?? DATA_NOT_AVAILABLE, eventType: e.eventType })),
      files: events.filter((e) => e.filePath).map((e) => ({ at: e.occurredAt, path: e.filePath, hash: e.fileHash ?? DATA_NOT_AVAILABLE, eventType: e.eventType })),
      mitre: await this.mitreFor(ev.mitreTechnique),
      relatedEvents: events.slice(0, 100),
      quarantines,
      responseActions: actions.map((a) => ({ actionKey: a.actionKey, actionType: a.actionType, status: a.status, requestedAt: a.requestedAt,
        executedAt: a.executedAt, outcome: a.outcome })),
      window: { from: window.from, to: window.to },
      dataState: 'LIVE',
    };
  }

  /**
   * The process tree for one endpoint (Phase 7).
   *
   * Roots are processes whose parent was not itself observed. That is the
   * honest shape of a sampled tree: `parentKnown: false` says the chain
   * continues above what was captured, rather than implying the process was
   * spawned by nothing.
   */
  async processTree(principal: Principal, deviceId: string) {
    const result = await this.processesFor(principal.tenantId, deviceId, null);
    return {
      deviceId,
      tree: result.tree,
      note: result.note,
      telemetryNote:
        'Process telemetry is SAMPLED, not kernel-streamed. A process that started and exited '
        + 'between collection sweeps is not represented here. Fields the collector does not supply '
        + `are reported as "${DATA_NOT_AVAILABLE}" rather than left blank.`,
      dataState: result.tree.length ? 'LIVE' : 'NO DATA',
    };
  }

  // ── Internals ──────────────────────────────────────────────────────────────

  private windowAround(at: Date, minutes = 30): { from: Date; to: Date } {
    return {
      from: new Date(at.getTime() - minutes * 60_000),
      to: new Date(at.getTime() + minutes * 60_000),
    };
  }

  /** The device's agent events in the window, from the event store (docs/agent/EVENT-PIPELINE.md). */
  private async eventsInWindow(
    tenantId: string, deviceId: string, window: { from: Date; to: Date },
  ): Promise<SecurityEvent[]> {
    if (!DEVICE_ID_RE.test(deviceId)) return [];
    const rows = await this.store.find({ tenantId, deviceIds: [deviceId], since: window.from, until: new Date(window.to.getTime() + 1), limit: 200 },
      this.ctx.manager);
    return rows.map((e) => toEntityShape(e, tenantId) as unknown as SecurityEvent);
  }

  private async processesFor(
    tenantId: string, deviceId: string, processChain: unknown[] | null,
  ): Promise<{ tree: ProcessNode[]; note: string | null }> {
    const rows = await this.ctx.manager.find(ProcessEvent, {
      where: { tenantId, deviceId },
      order: { lastObservedAt: 'DESC' },
      take: 2000,
    });

    if (!rows.length) {
      // Decision 15: no posture process table yet; build the tree from the
      // agent's process_start / process_exit telemetry instead.
      const fromTelemetry = await this.processesFromTelemetry(tenantId, deviceId);
      if (fromTelemetry.tree.length) return fromTelemetry;
      return {
        tree: [],
        note: processChain?.length
          ? 'The detection recorded a process chain, but no process telemetry is stored for this '
            + 'endpoint. The chain on the detection record is the only available account.'
          : 'No process telemetry for this endpoint.',
      };
    }

    const nodes = new Map<number, ProcessNode>();
    for (const r of rows) {
      // Sampling can re-observe one pid; the most recent observation wins.
      if (nodes.has(r.pid)) continue;
      nodes.set(r.pid, {
        pid: r.pid,
        ppid: r.ppid,
        name: r.name,
        path: r.path ?? DATA_NOT_AVAILABLE,
        commandLine: r.cmdline ?? DATA_NOT_AVAILABLE,
        user: r.userName ?? DATA_NOT_AVAILABLE,
        // No collector on this path records a process image hash today. Saying
        // so is the point of this field existing at all.
        hash: DATA_NOT_AVAILABLE,
        // The agent reports observation windows, not true process start time.
        startTime: DATA_NOT_AVAILABLE,
        endpoint: deviceId,
        parentKnown: r.parentKnown,
        firstObservedAt: r.firstObservedAt.toISOString(),
        lastObservedAt: r.lastObservedAt.toISOString(),
        children: [],
      });
    }

    const roots: ProcessNode[] = [];
    for (const node of nodes.values()) {
      const parent = node.ppid !== null ? nodes.get(node.ppid) : undefined;
      if (parent && parent.pid !== node.pid) parent.children.push(node);
      else roots.push(node);
    }

    const orphans = roots.filter((r) => !r.parentKnown).length;
    return {
      tree: roots.sort((a, b) => a.pid - b.pid),
      note: orphans
        ? `${orphans} process(es) have a parent that was never observed. Those branches are rooted `
          + 'where collection began, not where execution began.'
        : null,
    };
  }

  /** Process tree from the last 24 h of agent process telemetry (still-running processes only). */
  private async processesFromTelemetry(tenantId: string, deviceId: string): Promise<{ tree: ProcessNode[]; note: string | null }> {
    const rows: any[] = DEVICE_ID_RE.test(deviceId) ? await this.store.find({ tenantId, deviceIds: [deviceId],
      types: ['process_start', 'process_exit'], since: new Date(Date.now() - 86_400_000), limit: 5000, order: 'asc' }, this.ctx.manager) : [];
    const nodes = new Map<number, ProcessNode>();
    for (const r of rows ?? []) {
      const p = typeof r.process === 'string' ? JSON.parse(r.process) : (r.process ?? {});
      const pid = Number(p.pid);
      if (!Number.isInteger(pid)) continue;
      if (r.event_type === 'process_exit') { nodes.delete(pid); continue; }
      const at = new Date(r.occurred_at).toISOString();
      nodes.set(pid, {
        pid, ppid: Number.isInteger(Number(p.ppid)) ? Number(p.ppid) : null, name: r.process_name ?? String(pid),
        path: r.process_path ?? DATA_NOT_AVAILABLE, commandLine: r.command_line ?? DATA_NOT_AVAILABLE, user: r.user_name ?? DATA_NOT_AVAILABLE,
        hash: r.file_hash ?? DATA_NOT_AVAILABLE, startTime: p.process_start_time ?? at, endpoint: deviceId,
        parentKnown: false, firstObservedAt: at, lastObservedAt: at, children: [],
      });
    }
    const roots: ProcessNode[] = [];
    for (const node of nodes.values()) {
      const parent = node.ppid !== null ? nodes.get(node.ppid) : undefined;
      if (parent && parent.pid !== node.pid) { node.parentKnown = true; parent.children.push(node); } else roots.push(node);
    }
    return {
      tree: roots.sort((a, b) => a.pid - b.pid),
      note: nodes.size ? 'Built from the agent\'s process_start and process_exit telemetry of the last 24 hours: processes started '
        + 'earlier are not shown, and roots are where the window begins.' : null,
    };
  }

  /**
   * MITRE context for one technique.
   *
   * REUSED from the seeded reference table, never derived. When a technique id
   * is not in the table the response says so instead of inventing a tactic —
   * §14 and the `mitre_technique` entity comment both require this.
   */
  private async mitreFor(techniqueId: string | null) {
    if (!techniqueId) {
      return {
        technique: null, tactic: null, subtechnique: null,
        note: 'This detection carries no MITRE technique. None was inferred.',
      };
    }

    const m = this.ctx.manager;
    const technique = await m.findOne(MitreTechnique, { where: { techniqueId } });
    if (!technique) {
      return {
        technique: { techniqueId, name: DATA_NOT_AVAILABLE },
        tactic: null, subtechnique: null,
        note: `${techniqueId} is not in the seeded ATT&CK reference data. No mapping was invented.`,
      };
    }

    const parent = technique.parentTechniqueId
      ? await m.findOne(MitreTechnique, { where: { techniqueId: technique.parentTechniqueId } })
      : null;

    return {
      technique: parent ?? technique,
      subtechnique: technique.isSubtechnique ? technique : null,
      tactic: { id: technique.tacticId, name: technique.tacticName },
      url: technique.url,
      description: technique.description,
      note: null,
    };
  }
}
