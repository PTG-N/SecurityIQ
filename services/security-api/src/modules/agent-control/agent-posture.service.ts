import { HttpException, Injectable, Logger } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { OutboxService } from '../../common/outbox/outbox.service';
import { DeviceAgent, Endpoint, Evidence, PostureSnapshot, RuleResult } from '../../entities';
import { DataSecurityService } from '../data-security/data-security.service';
import { DetectionService } from '../detection/detection.service';
import { deriveIdentityConfidenceInput, EvidenceSource } from '../identity/confidence-inputs';
import { scoreIdentityConfidence } from '../scoring/identity-confidence';
import { AgentDeviceContext, withTenant } from './agent-tenancy';
import { isPostureRefusal, parsePostureBatch } from './wire/posture';
import { keyBackendForScoring } from './wire/key-backend';
import { withAssumedIdentity } from './wire/dev-identity';

/**
 * Posture reports from authenticated agents (SR-01; WIRE.md "Posture
 * reports"). The same writes as the v1 IngestService.ingestOne — snapshot,
 * rule results, evidence, detection, data security, endpoint scores,
 * heartbeat and the outbox event, in one transaction per report — but:
 *
 * - the tenant is the authenticated device's (forced RLS, withTenant), never
 *   the default tenant and never looked up from a device id in the body;
 * - every report must be about the authenticated device;
 * - the snapshot is recorded as verified (request signature + client
 *   certificate checked by AgentRequestGuard), and the identity score sees
 *   the device certificate;
 * - each batch is audited (`agent.posture_reported`).
 */
@Injectable()
export class AgentPostureService {
  private readonly logger = new Logger('agent-posture');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly audit: AuditService,
    private readonly outbox: OutboxService,
    private readonly detection: DetectionService,
    private readonly dataSecurity: DataSecurityService,
  ) {}

  async report(device: AgentDeviceContext, body: unknown): Promise<{ accepted: number; message: string }> {
    const parsed = parsePostureBatch(body, device.deviceId);
    if (isPostureRefusal(parsed)) {
      this.logger.warn(`posture batch from ${device.deviceId} refused (${parsed.status}): ${parsed.reason}`);
      throw new HttpException({ type: 'https://securityiq/errors/agent-posture', title: parsed.reason, status: parsed.status }, parsed.status);
    }
    let accepted = 0;
    let duplicates = 0;
    const failed: string[] = [...parsed.refused];
    for (const report of parsed.reports) {
      try {
        const stored = await withTenant(this.dataSource, device.tenantId, (m) => this.ingestOne(m, device, report));
        if (stored) accepted++;
        else duplicates++;
      } catch (err) {
        this.logger.error(`posture report from ${device.deviceId} failed: ${(err as Error)?.message ?? err}`);
        failed.push('a report could not be stored');
      }
    }
    await withTenant(this.dataSource, device.tenantId, (m) => this.audit.append(m, {
      tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.posture_reported',
      targetType: 'endpoint', targetId: device.deviceId,
      payload: { received: (body as any).reports.length, accepted, duplicates, refused: failed.slice(0, 20), verified: true },
    })).catch((err) => this.logger.error(`posture audit for ${device.deviceId} not written: ${(err as Error)?.message ?? err}`));
    const total = (body as any).reports.length;
    // Duplicates (at-least-once redelivery) count as delivered, so the agent drops them from its spool.
    return { accepted: accepted + duplicates, message: `${accepted + duplicates}/${total} report(s) ingested${failed.length ? `; ${failed.slice(0, 5).join('; ')}` : ''}` };
  }

  /** One report, in the device tenant's transaction. False when it was already stored. */
  private async ingestOne(manager: EntityManager, device: AgentDeviceContext, report: any): Promise<boolean> {
    const tenantId = device.tenantId;
    const deviceId = device.deviceId;
    const collectedAt = new Date(report.collected_at);
    const existing = await manager.findOne(PostureSnapshot, { where: { tenantId, deviceId, collectedAt } });
    if (existing) return false;

    const quality = telemetryQuality(report);
    await manager.save(PostureSnapshot, manager.create(PostureSnapshot, {
      tenantId, deviceId, collectedAt,
      agentVersion: report.agent_version,
      schemaVersion: report.schema_version,
      clockSkewMs: Number(report.snapshot?.clock_skew_ms) || 0,
      tables: report.snapshot?.tables ?? {},
      quality,
      ingestVerified: true,
      ingestSignatureState: 'verified',
    } as any));

    for (const r of report.rule_results ?? []) {
      await manager.save(RuleResult, manager.create(RuleResult, {
        tenantId, deviceId,
        ruleId: r.rule_id, ruleVersion: r.rule_version, ruleStatus: r.rule_status, name: r.name,
        severity: r.severity, domain: r.domain, state: r.state, reason: r.reason || null,
        evidence: Array.isArray(r.evidence) ? r.evidence : [], actionable: !!r.actionable,
        evaluatedAt: new Date(r.evaluated_at), durationMs: Number(r.duration_ms) || 0,
      }));
    }

    // Development / local pilot only (wire/dev-identity.ts; inert in production).
    const { attributes, assumed } = withAssumedIdentity(identityAttributes(report));
    await manager.save(Evidence, manager.create(Evidence, {
      tenantId, evidenceType: 'posture_snapshot', subjectType: 'endpoint', subjectId: deviceId,
      sourceSystem: 'securityiq-agent', authority: 'authoritative',
      body: { summary: report.summary, quality, attributes, verified: true, ...(assumed.length ? { assumedAttributes: assumed } : {}) },
      sensitivity: 'internal', validFrom: collectedAt, validTo: null, observedAt: collectedAt,
      source: `agent/${report.agent_version}`, confidence: 1.0,
    }));

    const tables = (report.snapshot?.tables ?? {}) as any;
    const detected = await this.detection.ingestAndDetect(manager, tenantId, deviceId, report.platform, tables, collectedAt);

    let endpoint = await manager.findOne(Endpoint, { where: { tenantId, deviceId } });
    if (!endpoint) {
      endpoint = manager.create(Endpoint, { tenantId, deviceId, hostname: report.hostname, platform: report.platform, enrollmentStatus: 'enrolled' });
    } else {
      endpoint.enrollmentStatus = 'enrolled';
    }
    for (const key of ['hostname', 'platform', 'osVersion', 'serial', 'managementSystem']) {
      const v = key === 'hostname' || key === 'platform' ? report[key] : attributes[key];
      if (v !== undefined && v !== null) (endpoint as any)[key] = v;
    }
    endpoint = await manager.save(Endpoint, endpoint);

    const dataSecurity = await this.dataSecurity.evaluateMovement(manager, tenantId, deviceId, tables, collectedAt);

    const sources: EvidenceSource[] = [{
      system: 'securityiq-agent', authority: 'authoritative', observedAt: collectedAt,
      claims: { hostname: report.hostname, platform: report.platform, serial: attributes.serial, osVersion: attributes.osVersion },
    }];
    const confidence = scoreIdentityConfidence(deriveIdentityConfidenceInput({
      attributes: { hostname: report.hostname, platform: report.platform, ...attributes },
      sources, keyBackend: keyBackendForScoring(report.key_backend), mdmEnrolled: attributes.mdmEnrolled,
      // The report arrived over mTLS with this device's certificate.
      signedDeviceCertificate: !!device.certificateFingerprint,
    }));
    endpoint.identityConfidence = confidence.score;
    endpoint.confidenceBand = confidence.band;
    endpoint.confidenceBreakdown = confidence as any;
    endpoint.identityState = identityState(confidence.band, attributes) as any;
    endpoint.lastSeenAt = collectedAt;
    endpoint.firstSeenAt = endpoint.firstSeenAt ?? collectedAt;
    endpoint.complianceSummary = {
      ...(report.summary ?? {}), detections: detected.detections, behavioralScore: detected.behavioral.score,
      behavioralDrivers: detected.behavioral.drivers, dataRiskScore: dataSecurity.dataRisk.score,
      dataDecisions: dataSecurity.evaluations.length,
    } as any;
    await manager.save(Endpoint, endpoint);

    await manager.update(DeviceAgent, { tenantId, deviceId },
      { lastHeartbeatAt: new Date(), ruleBundleVersion: report.rule_bundle_version, status: 'active' });

    await this.outbox.emit(manager, {
      tenantId, aggregate: 'endpoint', aggregateId: deviceId, eventType: 'endpoint.posture_reported',
      payload: {
        deviceId, hostname: report.hostname, platform: report.platform,
        identityConfidence: confidence.score, confidenceBand: confidence.band, summary: report.summary,
        behavioralScore: detected.behavioral.score, detections: detected.detections, dataRiskScore: dataSecurity.dataRisk.score,
        failingRules: (report.rule_results ?? []).filter((r: any) => r.state === 'fail' && r.actionable)
          .map((r: any) => ({ ruleId: r.rule_id, severity: r.severity, reason: r.reason })),
        collectedAt: collectedAt.toISOString(), verified: true,
      },
    });
    return true;
  }
}

function telemetryQuality(report: any): Record<string, unknown> {
  const tables = Object.values((report.snapshot?.tables ?? {}) as Record<string, any>);
  const errored = tables.filter((t) => t?.error && t?.supported).length;
  const unsupported = tables.filter((t) => !t?.supported).length;
  const usable = tables.length - errored - unsupported;
  return {
    tablesTotal: tables.length, tablesUsable: usable, tablesErrored: errored, tablesUnsupported: unsupported,
    completenessPct: tables.length ? Math.round((usable / tables.length) * 100) : 0,
    clockSkewMs: Number(report.snapshot?.clock_skew_ms) || 0,
  };
}

function identityAttributes(report: any): Record<string, any> {
  const tables = report.snapshot?.tables ?? {};
  const first = (name: string) => (Array.isArray(tables[name]?.rows) ? tables[name].rows[0] : undefined) ?? {};
  const system = first('system_info');
  const mdm = first('mdm_enrolment');
  return {
    osVersion: system.os_version ?? null, serial: system.serial ?? null,
    managementSystem: mdm.enrolled ? (mdm.vendor ?? 'unknown') : null, mdmEnrolled: !!mdm.enrolled,
    primaryOwner: null, businessUnit: null, networkZone: null,
  };
}

function identityState(band: string, attributes: Record<string, any>): string {
  if (band === 'TRUSTED') return 'trusted';
  if (attributes.mdmEnrolled) return 'managed';
  if (band === 'HIGH') return 'attributed';
  if (band === 'PROVISIONAL') return 'provisional';
  return 'discovered';
}
