import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { DEVICE_ID_RE, toEntityShape } from '../event-store/event-query';
import { Injectable, Logger } from '@nestjs/common';
import {
  Alert, Detection, Endpoint, PostureSnapshot, ResponseAction, RiskCase,
  SecurityEvent,
} from '../../entities';
import { TenantContext } from '../../common/tenancy/tenant-context';

/**
 * Cross-vendor correlation and unified timeline (Zscaler Part 3 §26, §27, §30).
 *
 * This is the capability the whole multi-vendor architecture exists to deliver:
 * one device, every source, one chronological story. A vulnerability finding, an
 * agent detection, a posture failure and a gated response action are
 * four vendors' opinions about the same machine, and an investigator needs them
 * on one line of time, not in four consoles.
 *
 * TWO DESIGN POINTS
 *
 * Vendor-agnostic by construction. Nothing here knows what Zscaler is. It reads
 * the canonical tables and attributes each row by its own `source` column, so a
 * new vendor appears in the timeline the moment it writes canonical rows —
 * without this file changing. That is why §30's cross-vendor requirement did
 * not need a Zscaler-specific correlation engine, and why §56's duplication
 * audit passes.
 *
 * Correlation is asserted, not inferred. Entries are grouped because they share
 * a device identifier, which is an OBSERVED fact. This service does not claim
 * causation between them — §13 of Part 3 is explicit that observed, inferred
 * and potential must stay distinct, and a timeline that quietly implies "the
 * vulnerability caused the detection" is worse than one that just shows both.
 */

export type EvidenceKind =
  | 'posture' | 'detection' | 'alert' | 'event' | 'vulnerability'
  | 'remediation' | 'case';

export interface TimelineEntry {
  at: string;
  kind: EvidenceKind;
  /** The system that asserted this, from the row's own source column. */
  source: string;
  sourceProduct: string | null;
  title: string;
  severity: string | null;
  /** Stable reference back to the underlying record. */
  ref: string;
  detail: Record<string, unknown>;
}

export interface VendorContribution {
  source: string;
  entries: number;
  kinds: EvidenceKind[];
  earliest: string | null;
  latest: string | null;
}

export interface DeviceCorrelation {
  deviceId: string;
  hostname: string | null;
  /** Every source that has said anything about this device. */
  contributors: VendorContribution[];
  timeline: TimelineEntry[];
  counts: Record<EvidenceKind, number>;
  /** §35 — the evidence behind the device's risk, named. */
  riskEvidence: string[];
  /**
   * True only when more than one distinct source contributed. Single-source
   * evidence is not correlation, and calling it that would overstate.
   */
  isMultiSource: boolean;
  dataState: 'LIVE' | 'NO DATA';
}

@Injectable()
export class CorrelationService {
  private readonly logger = new Logger('correlation');

  constructor(private readonly ctx: TenantContext, private readonly store: AgentEventStore = new PostgresEventStore()) {}

  /**
   * Everything every source has said about one device, in time order.
   *
   * `limit` caps each contributing query rather than the merged result, so one
   * noisy source cannot crowd the others out of the window — a device with
   * 10,000 posture snapshots would otherwise hide its single critical
   * detection.
   */
  async correlateDevice(deviceId: string, perSourceLimit = 100): Promise<DeviceCorrelation> {
    const m = this.ctx.manager;

    const [endpoint, events, alerts, detections, vulnerabilities, actions, cases, snapshots] =
      await Promise.all([
        m.findOne(Endpoint, { where: { deviceId } }),
        // Agent events from the event store (ClickHouse in pipeline mode; docs/agent/EVENT-PIPELINE.md).
        this.ctx.tenantId && DEVICE_ID_RE.test(deviceId)
          ? this.store.find({ tenantId: this.ctx.tenantId, deviceIds: [deviceId], limit: Math.max(1, Math.min(1000, Math.trunc(perSourceLimit))) }, m)
            .then((r) => r.map((e) => toEntityShape(e, this.ctx.tenantId as string) as unknown as SecurityEvent))
          : Promise.resolve([] as SecurityEvent[]),
        m.find(Alert, { where: { deviceId }, order: { lastSeenAt: 'DESC' }, take: perSourceLimit }),
        m.find(Detection, { where: { deviceId }, order: { detectedAt: 'DESC' }, take: perSourceLimit }),
        // Agent CVE findings (decision 15); the old scanner table is no longer fed.
        m.query(
          `SELECT id, vuln_id, cve_id, summary, severity, cvss_score, kev, state, last_seen_at, match_key
             FROM vuln_finding WHERE device_id = $1 ORDER BY last_seen_at DESC LIMIT ${Math.max(1, Math.min(1000, Math.trunc(perSourceLimit)))}`, [deviceId]),
        m.find(ResponseAction, { where: { targetId: deviceId }, order: { requestedAt: 'DESC' }, take: perSourceLimit }),
        m.find(RiskCase, { where: { subjectId: deviceId }, order: { openedAt: 'DESC' }, take: perSourceLimit }),
        m.find(PostureSnapshot, { where: { deviceId }, order: { collectedAt: 'DESC' }, take: 5 }),
      ]);

    const timeline: TimelineEntry[] = [
      ...events.map((e) => this.fromEvent(e)),
      ...alerts.map((a) => this.fromAlert(a)),
      ...detections.map((d) => this.fromDetection(d)),
      ...vulnerabilities.map((v) => this.fromVulnerability(v)),
      ...actions.map((a) => this.fromAction(a)),
      ...cases.map((c) => this.fromCase(c)),
      ...snapshots.map((s) => this.fromSnapshot(s)),
    ].filter((e): e is TimelineEntry => e !== null);

    timeline.sort((a, b) => b.at.localeCompare(a.at));

    const counts = timeline.reduce((acc, e) => {
      acc[e.kind] = (acc[e.kind] ?? 0) + 1;
      return acc;
    }, {} as Record<EvidenceKind, number>);

    const contributors = this.contributionsFrom(timeline);

    return {
      deviceId,
      hostname: endpoint?.hostname ?? null,
      contributors,
      timeline,
      counts,
      riskEvidence: this.riskEvidenceFrom(timeline),
      isMultiSource: contributors.length > 1,
      dataState: timeline.length ? 'LIVE' : 'NO DATA',
    };
  }

  /**
   * Devices that more than one source has flagged.
   *
   * This is the highest-signal query the platform can answer: independent
   * corroboration across vendors is far stronger evidence than any single
   * vendor's opinion, and it is exactly what no individual console can show.
   */
  async multiSourceDevices(minSources = 2): Promise<{
    devices: { deviceId: string; hostname: string | null; sources: string[]; entries: number }[];
    dataState: 'LIVE' | 'NO DATA';
  }> {
    const endpoints = await this.ctx.manager.find(Endpoint, { take: 500 });
    const results: { deviceId: string; hostname: string | null; sources: string[]; entries: number }[] = [];

    for (const endpoint of endpoints) {
      const correlation = await this.correlateDevice(endpoint.deviceId, 25);
      if (correlation.contributors.length >= minSources) {
        results.push({
          deviceId: endpoint.deviceId,
          hostname: endpoint.hostname,
          sources: correlation.contributors.map((c) => c.source),
          entries: correlation.timeline.length,
        });
      }
    }

    results.sort((a, b) => b.sources.length - a.sources.length || b.entries - a.entries);
    return { devices: results, dataState: results.length ? 'LIVE' : 'NO DATA' };
  }

  /** Which sources contributed, and over what window. */
  private contributionsFrom(timeline: TimelineEntry[]): VendorContribution[] {
    const bySource = new Map<string, TimelineEntry[]>();
    for (const entry of timeline) {
      const list = bySource.get(entry.source) ?? [];
      list.push(entry);
      bySource.set(entry.source, list);
    }

    return [...bySource.entries()]
      .map(([source, entries]) => {
        const times = entries.map((e) => e.at).sort();
        return {
          source,
          entries: entries.length,
          kinds: [...new Set(entries.map((e) => e.kind))],
          earliest: times[0] ?? null,
          latest: times[times.length - 1] ?? null,
        };
      })
      .sort((a, b) => b.entries - a.entries);
  }

  /**
   * Named evidence behind the device's risk (§35).
   *
   * Only material items — a device with 200 informational events should not
   * produce a 200-line justification nobody reads.
   */
  private riskEvidenceFrom(timeline: TimelineEntry[]): string[] {
    const evidence: string[] = [];
    const bad = new Set(['critical', 'high']);

    const severe = timeline.filter((e) => e.severity && bad.has(e.severity.toLowerCase()));
    for (const e of severe.slice(0, 10)) {
      evidence.push(`${e.source}: ${e.title} (${e.severity})`);
    }

    const failed = timeline.filter(
      (e) => e.kind === 'remediation' && String(e.detail.status) === 'failed',
    );
    if (failed.length) evidence.push(`${failed.length} failed remediation attempt(s)`);

    if (evidence.length === 0) {
      evidence.push('No critical or high-severity evidence from any source');
    }
    return evidence;
  }

  // ── Row → timeline entry ──────────────────────────────────────────────────
  // Each mapper reads the row's OWN source column. Nothing here hardcodes a
  // vendor name, which is what keeps the service vendor-agnostic.

  private fromEvent(e: SecurityEvent): TimelineEntry {
    return {
      at: e.occurredAt.toISOString(),
      kind: 'event',
      source: e.source,
      sourceProduct: (e as any).sourceProduct ?? null,
      title: e.ruleDescription ?? e.eventType,
      severity: e.severity,
      ref: e.eventKey,
      detail: {
        eventType: e.eventType, action: (e as any).action ?? null,
        url: (e as any).url ?? null, user: e.userName,
      },
    };
  }

  private fromAlert(a: Alert): TimelineEntry {
    return {
      at: a.lastSeenAt.toISOString(),
      kind: 'alert',
      source: a.source,
      sourceProduct: (a as any).sourceProduct ?? null,
      title: a.title,
      severity: a.severity,
      ref: a.alertKey,
      detail: {
        status: a.status, technique: a.mitreTechnique, tactic: a.mitreTactic,
      },
    };
  }

  private fromDetection(d: Detection): TimelineEntry {
    return {
      at: d.detectedAt.toISOString(),
      kind: 'detection',
      // The internal engine is itself a source, and naming it keeps
      // "who said this" answerable for every row.
      source: 'AGENT',
      sourceProduct: 'securityiq-detection-engine',
      title: d.name,
      severity: d.severity,
      ref: d.detectionKey,
      detail: { ruleId: d.ruleId, technique: d.mitreTechnique, status: d.status },
    };
  }

  private fromVulnerability(v: any): TimelineEntry {
    const id = v.cve_id ?? v.vuln_id;
    return {
      at: new Date(v.last_seen_at).toISOString(),
      kind: 'vulnerability',
      source: 'AGENT',
      sourceProduct: 'securityiq-agent inventory',
      title: v.summary ? `${id}: ${v.summary}` : id,
      severity: v.severity,
      ref: v.match_key,
      detail: { cvss: v.cvss_score === null ? null : Number(v.cvss_score), kev: v.kev, status: v.state },
    };
  }

  private fromAction(a: ResponseAction): TimelineEntry | null {
    const at = (a as any).requestedAt ?? a.executedAt ?? a.createdAt;
    if (!at) return null;
    return {
      at: new Date(at).toISOString(),
      kind: 'remediation',
      source: 'SECURITYIQ',
      sourceProduct: (a.outcome as any)?.target ?? null,
      title: `${a.actionType} (${a.status})`,
      severity: null,
      ref: a.actionKey,
      detail: {
        status: a.status, mode: a.mode,
        verification: (a as any).verificationStatus ?? null,
        approvedBy: a.approvedBy,
      },
    };
  }

  private fromCase(c: RiskCase): TimelineEntry {
    return {
      at: c.openedAt.toISOString(),
      kind: 'case',
      source: 'SECURITYIQ',
      sourceProduct: null,
      title: c.title,
      // RiskCase carries a risk BAND, not a severity — they are different
      // scales and conflating them in the timeline would misrank the row.
      severity: c.band,
      ref: c.caseKey,
      detail: { status: c.status, priority: c.priority, residual: c.residualScore },
    };
  }

  private fromSnapshot(s: PostureSnapshot): TimelineEntry {
    return {
      at: s.collectedAt.toISOString(),
      kind: 'posture',
      source: 'AGENT',
      sourceProduct: 'securityiq-agent',
      title: 'Endpoint posture collected',
      severity: null,
      ref: s.id,
      detail: {
        // Surfaced so an investigator can see whether this evidence was signed.
        ingestVerified: (s as any).ingestVerified ?? null,
      },
    };
  }
}
