import { ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource } from '@nestjs/typeorm';
import * as crypto from 'crypto';
import { DataSource, EntityManager } from 'typeorm';
import { OutboxService } from '../../common/outbox/outbox.service';
import { AuditService } from '../../common/audit/audit.service';
import {
  DeviceAgent, Endpoint, Evidence, PostureSnapshot, RuleResult, Tenant,
} from '../../entities';
import { automationEligibility, scoreIdentityConfidence } from '../scoring/identity-confidence';
import { deriveIdentityConfidenceInput, EvidenceSource } from '../identity/confidence-inputs';
import { DetectionService } from '../detection/detection.service';
import { DataSecurityService } from '../data-security/data-security.service';
import { AgentReport, EnrolDto } from './ingest.dto';

@Injectable()
export class IngestService {
  private readonly logger = new Logger('ingest');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly config: ConfigService,
    private readonly outbox: OutboxService,
    private readonly audit: AuditService,
    private readonly detection: DetectionService,
    private readonly dataSecurity: DataSecurityService,
  ) { }

  /**
   * First-contact enrolment.
   *
   * The token is a shared secret in development. Production replaces this with
   * a per-device, single-use token issued by the MDM at install, and the device
   * key lives in a TPM — see the agent's identity package.
   */
  async enrol(dto: EnrolDto): Promise<{ accepted: boolean; tenant_id?: string; device_id: string; message: string }> {
    const expected = this.config.get<string>('app.agent.enrolmentSecret');
    if (!expected || dto.enrolment_token !== expected) {
      // Constant-length response regardless of why it failed: a token oracle
      // is a token oracle even on an enrolment endpoint.
      throw new ForbiddenException({
        type: 'https://securityiq/errors/enrolment-refused',
        title: 'Enrolment refused', status: 403,
        detail: 'The enrolment token was not accepted.',
      });
    }

    return this.dataSource.transaction(async (manager) => {
      const tenant = await this.defaultTenant(manager);
      await this.bindTenant(manager, tenant.id);

      let agent = await manager.findOne(DeviceAgent, {
        where: { tenantId: tenant.id, deviceId: dto.device_id },
      });

      if (agent && agent.publicKey !== dto.public_key) {
        // A device id is derived from its public key, so a mismatch means
        // either key rotation or impersonation. Refuse and make a human look.
        throw new ForbiddenException({
          type: 'https://securityiq/errors/key-mismatch',
          title: 'Device key mismatch', status: 403,
          detail: `Device ${dto.device_id} is already enrolled with a different public key.`,
        });
      }

      if (!agent) {
        agent = manager.create(DeviceAgent, {
          tenantId: tenant.id,
          deviceId: dto.device_id,
          publicKey: dto.public_key,
          hostname: dto.hostname,
          platform: dto.platform,
          agentVersion: dto.agent_version,
          keyBackend: dto.key_backend ?? 'software',
          enrolledAt: new Date(),
          status: 'active',
        });
      } else {
        agent.hostname = dto.hostname;
        agent.agentVersion = dto.agent_version;
        agent.status = 'active';
      }
      await manager.save(DeviceAgent, agent);

      await this.upsertEndpoint(manager, tenant.id, {
        deviceId: dto.device_id, hostname: dto.hostname, platform: dto.platform,
      });

      await this.audit.append(manager, {
        tenantId: tenant.id, actor: `device:${dto.device_id}`, action: 'agent.enrolled',
        targetType: 'device_agent', targetId: dto.device_id,
        payload: { hostname: dto.hostname, platform: dto.platform, keyBackend: dto.key_backend },
      });

      this.logger.log(`enrolled device ${dto.device_id} (${dto.hostname}) into tenant ${tenant.slug}`);
      return { accepted: true, tenant_id: tenant.id, device_id: dto.device_id, message: 'enrolled' };
    });
  }

  /** Accept a batch of agent reports. Idempotent by (device, collected_at). */
  async ingestBatch(deviceId: string, reports: AgentReport[]): Promise<{ accepted: number; message: string }> {
    let accepted = 0;
    for (const report of reports) {
      try {
        await this.ingestOne(report);
        accepted++;
      } catch (err) {
        this.logger.error(`failed to ingest report from ${deviceId}: ${err}`);
      }
    }
    return { accepted, message: `${accepted}/${reports.length} report(s) ingested` };
  }

  private async ingestOne(report: AgentReport): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      const tenant = await this.tenantForDevice(manager, report.device_id);
      await this.bindTenant(manager, tenant.id);
      const collectedAt = new Date(report.collected_at);

      // Idempotency: at-least-once delivery means the same sweep can arrive twice.
      const existing = await manager.findOne(PostureSnapshot, {
        where: { tenantId: tenant.id, deviceId: report.device_id, collectedAt },
      });
      if (existing) return;

      const quality = this.telemetryQuality(report);

      await manager.save(PostureSnapshot, manager.create(PostureSnapshot, {
        tenantId: tenant.id,
        deviceId: report.device_id,
        collectedAt,
        agentVersion: report.agent_version,
        schemaVersion: report.schema_version,
        clockSkewMs: report.snapshot?.clock_skew_ms ?? 0,
        tables: report.snapshot?.tables ?? {},
        quality,
      }));

      for (const result of report.rule_results ?? []) {
        await manager.save(RuleResult, manager.create(RuleResult, {
          tenantId: tenant.id,
          deviceId: report.device_id,
          ruleId: result.rule_id,
          ruleVersion: result.rule_version,
          ruleStatus: result.rule_status,
          name: result.name,
          severity: result.severity,
          domain: result.domain,
          state: result.state,
          reason: result.reason || null,
          evidence: result.evidence ?? [],
          actionable: !!result.actionable,
          evaluatedAt: new Date(result.evaluated_at),
          durationMs: result.duration_ms ?? 0,
        }));
      }

      const attributes = this.extractIdentityAttributes(report);

      await manager.save(Evidence, manager.create(Evidence, {
        tenantId: tenant.id,
        evidenceType: 'posture_snapshot',
        subjectType: 'endpoint',
        subjectId: report.device_id,
        sourceSystem: 'securityiq-agent',
        // The agent observes the device directly, so its claims about that
        // device are authoritative in a way a CMDB record never is.
        authority: 'authoritative',
        body: { summary: report.summary, quality, attributes },
        sensitivity: 'internal',
        validFrom: collectedAt,
        validTo: null,
        observedAt: collectedAt,
        source: `agent/${report.agent_version}`,
        confidence: 1.0,
      }));

      // EDR telemetry → detection. Runs inside the same transaction, so
      // telemetry, detections, evidence and the outbox event commit together.
      const detected = await this.detection.ingestAndDetect(
        manager, tenant.id, report.device_id, report.platform,
        (report.snapshot?.tables ?? {}) as any, collectedAt,
      );

      const endpoint = await this.upsertEndpoint(manager, tenant.id, {
        deviceId: report.device_id,
        hostname: report.hostname,
        platform: report.platform,
        ...attributes,
      });

      // Data Security evaluates the SAME connection telemetry the agent already
      // reports — no second collection path, no duplicate service.
      const dataSecurity = await this.dataSecurity.evaluateMovement(
        manager, tenant.id, report.device_id,
        (report.snapshot?.tables ?? {}) as any, collectedAt,
      );

      const confidence = this.computeConfidence(report, attributes, collectedAt);
      endpoint.identityConfidence = confidence.score;
      endpoint.confidenceBand = confidence.band;
      endpoint.confidenceBreakdown = confidence as any;
      endpoint.identityState = this.identityState(confidence.band, attributes);
      endpoint.lastSeenAt = collectedAt;
      endpoint.firstSeenAt = endpoint.firstSeenAt ?? collectedAt;
      endpoint.complianceSummary = {
        ...(report.summary as any),
        detections: detected.detections,
        behavioralScore: detected.behavioral.score,
        behavioralDrivers: detected.behavioral.drivers,
        dataRiskScore: dataSecurity.dataRisk.score,
        dataDecisions: dataSecurity.evaluations.length,
      } as any;
      await manager.save(Endpoint, endpoint);

      await manager.update(DeviceAgent,
        { tenantId: tenant.id, deviceId: report.device_id },
        { lastHeartbeatAt: new Date(), ruleBundleVersion: report.rule_bundle_version, status: 'active' },
      );

      // Outbox emission is inside the transaction. The snapshot, the scores,
      // the graph projection and the audit trail all commit together or not
      // at all — there is no state where the graph asserts something the
      // relational store never recorded.
      await this.outbox.emit(manager, {
        tenantId: tenant.id,
        aggregate: 'endpoint',
        aggregateId: report.device_id,
        eventType: 'endpoint.posture_reported',
        payload: {
          deviceId: report.device_id,
          hostname: report.hostname,
          platform: report.platform,
          identityConfidence: confidence.score,
          confidenceBand: confidence.band,
          summary: report.summary,
          behavioralScore: detected.behavioral.score,
          detections: detected.detections,
          dataRiskScore: dataSecurity.dataRisk.score,
          failingRules: (report.rule_results ?? [])
            .filter((r) => r.state === 'fail' && r.actionable)
            .map((r) => ({ ruleId: r.rule_id, severity: r.severity, reason: r.reason })),
          collectedAt: collectedAt.toISOString(),
        },
      });
    });
  }

  /** Telemetry quality (p.13). A snapshot with half its tables erroring is not
   *  the same as a clean one, and the score must be able to see that. */
  private telemetryQuality(report: AgentReport): Record<string, unknown> {
    const tables = Object.values(report.snapshot?.tables ?? {});
    const errored = tables.filter((t) => t.error && t.supported).length;
    const unsupported = tables.filter((t) => !t.supported).length;
    const usable = tables.length - errored - unsupported;
    return {
      tablesTotal: tables.length,
      tablesUsable: usable,
      tablesErrored: errored,
      tablesUnsupported: unsupported,
      completenessPct: tables.length ? Math.round((usable / tables.length) * 100) : 0,
      clockSkewMs: report.snapshot?.clock_skew_ms ?? 0,
    };
  }

  /** Lift identity attributes out of the raw fact tables. */
  private extractIdentityAttributes(report: AgentReport): Record<string, any> {
    const tables = report.snapshot?.tables ?? {};
    const first = (name: string) => tables[name]?.rows?.[0] ?? {};

    const system = first('system_info');
    const mdm = first('mdm_enrolment');

    return {
      osVersion: system.os_version ?? null,
      serial: system.serial ?? null,
      managementSystem: mdm.enrolled ? (mdm.vendor ?? 'unknown') : null,
      mdmEnrolled: !!mdm.enrolled,
      // These come from enrichment sources that do not exist yet; they are
      // null rather than guessed, which is what keeps completeness honest.
      primaryOwner: null,
      businessUnit: null,
      networkZone: null,
    };
  }

  private computeConfidence(report: AgentReport, attributes: Record<string, any>, collectedAt: Date) {
    const sources: EvidenceSource[] = [{
      system: 'securityiq-agent',
      authority: 'authoritative',
      observedAt: collectedAt,
      claims: {
        hostname: report.hostname,
        platform: report.platform,
        serial: attributes.serial,
        osVersion: attributes.osVersion,
      },
    }];

    const input = deriveIdentityConfidenceInput({
      attributes: { hostname: report.hostname, platform: report.platform, ...attributes },
      sources,
      keyBackend: report.key_backend,
      mdmEnrolled: attributes.mdmEnrolled,
      signedDeviceCertificate: false,
    });
    return scoreIdentityConfidence(input);
  }

  /** Lifecycle state (p.8): discovered -> provisional -> attributed -> managed -> trusted. */
  private identityState(band: string, attributes: Record<string, any>): any {
    if (band === 'TRUSTED') return 'trusted';
    if (attributes.mdmEnrolled) return 'managed';
    if (band === 'HIGH') return 'attributed';
    if (band === 'PROVISIONAL') return 'provisional';
    return 'discovered';
  }

  private async upsertEndpoint(
    manager: EntityManager, tenantId: string, patch: Record<string, any>,
  ): Promise<Endpoint> {
    let endpoint = await manager.findOne(Endpoint, {
      where: { tenantId, deviceId: patch.deviceId },
    });

    if (!endpoint) {
      endpoint = manager.create(Endpoint, {
        tenantId,
        deviceId: patch.deviceId,
        hostname: patch.hostname,
        platform: patch.platform,
        enrollmentStatus: 'enrolled',
      });
    } else {
      endpoint.enrollmentStatus = 'enrolled';
    }

    for (const key of [
      'hostname',
      'platform',
      'osVersion',
      'serial',
      'managementSystem',
    ]) {
      if (patch[key] !== undefined && patch[key] !== null) {
        (endpoint as any)[key] = patch[key];
      }
    }

    return manager.save(Endpoint, endpoint);
  }

  /**
   * Development tenant resolution.
   *
   * In production the tenant comes from the device's client certificate, issued
   * at enrolment and bound to the tenant. This shortcut exists so the stack runs
   * on a laptop; it is the one place that must change before multi-tenant use.
   */
  /**
   * Tenant for a reporting device (transition, docs/agent/WIRE.md "Posture
   * reports"). Devices enrolled through agent-control are routed by
   * agent_device_route (no RLS by design); v1-enrolled devices have no route
   * and keep the default tenant exactly as before.
   */
  private async tenantForDevice(manager: EntityManager, deviceId: string): Promise<Tenant> {
    if (typeof deviceId === 'string' && /^DEV-[0-9A-F]{16}$/.test(deviceId)) {
      const rows = await manager.query('SELECT tenant_id FROM agent_device_route WHERE device_id = $1', [deviceId]);
      const routed = rows?.[0]?.tenant_id;
      if (routed) {
        const tenant = await manager.findOne(Tenant, { where: { id: routed } });
        if (tenant) return tenant;
      }
    }
    return this.defaultTenant(manager);
  }

  private async defaultTenant(manager: EntityManager): Promise<Tenant> {
    const tenant = await manager.findOne(Tenant, { where: { slug: 'default' } });
    if (!tenant) {
      throw new ForbiddenException({
        type: 'https://securityiq/errors/no-tenant',
        title: 'No tenant provisioned', status: 403,
        detail: 'Run `npm run seed` to provision the default tenant.',
      });
    }
    return tenant;
  }

  /**
   * This device's own assessment, for the `securityiq-agent status` command.
   *
   * Scoped to ONE device and verified against the enrolled public key, so an
   * agent can read its own record and nothing else. An operator standing at a
   * laptop can then answer "is this device trusted, and why not?" without
   * needing a console login — which is the difference between a control someone
   * can actually check and one they take on faith.
   */
  async deviceStatus(deviceId: string, signature: string, path: string) {
    return this.dataSource.transaction(async (manager) => {
      const tenant = await this.tenantForDevice(manager, deviceId);
      await this.bindTenant(manager, tenant.id);

      const agent = await manager.findOne(DeviceAgent, {
        where: { tenantId: tenant.id, deviceId },
      });
      if (!agent) {
        throw new NotFoundException(`Device ${deviceId} is not enrolled.`);
      }

      // The agent signs the request path with its enrolled key. Without this
      // any caller who learned a device id could read that device's posture.
      if (!signature || !IngestService.verifySignature(agent.publicKey, Buffer.from(path), signature)) {
        throw new ForbiddenException({
          type: 'https://securityiq/errors/bad-signature',
          title: 'Request signature invalid', status: 403,
          detail: 'The request was not signed by the enrolled device key.',
        });
      }

      const endpoint = await manager.findOne(Endpoint, {
        where: { tenantId: tenant.id, deviceId },
      });
      if (!endpoint) throw new NotFoundException(`Endpoint ${deviceId} not found.`);

      const results = await manager.query(
        `SELECT DISTINCT ON (rule_id) rule_id, name, severity, state, reason, actionable
           FROM rule_result WHERE tenant_id = $1 AND device_id = $2
          ORDER BY rule_id, evaluated_at DESC`,
        [tenant.id, deviceId],
      );

      const count = (state: string) => results.filter((r: any) => r.state === state).length;
      const confidence = (endpoint.confidenceBreakdown ?? {}) as any;

      return {
        deviceId,
        hostname: endpoint.hostname,
        platform: endpoint.platform,
        confidence: {
          score: Number(endpoint.identityConfidence),
          band: endpoint.confidenceBand,
          meaning: confidence.meaning ?? '',
          baseScore: confidence.baseScore ?? 0,
          contributions: confidence.contributions ?? [],
          adjustments: confidence.adjustments ?? [],
        },
        automation: automationEligibility(Number(endpoint.identityConfidence)),
        compliance: {
          total: results.length,
          pass: count('pass'),
          fail: count('fail'),
          error: count('error'),
          notApplicable: count('not_applicable'),
          failingActive: results.filter((r: any) => r.state === 'fail' && r.actionable).length,
        },
        failing: results
          .filter((r: any) => r.state === 'fail')
          .map((r: any) => ({
            ruleId: r.rule_id, name: r.name, severity: r.severity, reason: r.reason,
          })),
      };
    });
  }

  /**
   * Bind the tenant to THIS transaction so row-level security admits the writes.
   *
   * The agent ingest path has no user principal, so the request-scoped tenancy
   * interceptor never runs - and RLS correctly refuses every insert. Rather than
   * exempting these tables, the tenant resolved from the device is bound here
   * with is_local = true, so it applies to this transaction only and is
   * discarded on commit. The isolation guarantee stays intact; the ingest path
   * simply proves which tenant it is writing for.
   */
  private async bindTenant(manager: EntityManager, tenantId: string): Promise<void> {
    await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
  }

  /** Verify the Ed25519 signature the agent puts on every request body. */
  static verifySignature(publicKeyHex: string, body: Buffer, signatureHex: string): boolean {
    try {
      const key = crypto.createPublicKey({
        key: Buffer.concat([
          Buffer.from('302a300506032b6570032100', 'hex'), // Ed25519 SPKI prefix
          Buffer.from(publicKeyHex, 'hex'),
        ]),
        format: 'der', type: 'spki',
      });
      return crypto.verify(null, body, key, Buffer.from(signatureHex, 'hex'));
    } catch {
      return false;
    }
  }
}
