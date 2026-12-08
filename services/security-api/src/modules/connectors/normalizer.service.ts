import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { EntityManager } from 'typeorm';
import {
  Detection, Endpoint, Evidence, PostureSnapshot, RuleResult, Tenant, Vulnerability,
} from '../../entities';
import { CanonicalObservation } from './connector';
import { deriveIdentityConfidenceInput, EvidenceSource } from '../identity/confidence-inputs';
import { scoreIdentityConfidence } from '../scoring/identity-confidence';
import { AgentLifecycleState } from '../../entities/endpoint.entity';

/**
 * Normalize external-connector output into SecurityIQ's canonical evidence model.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * The three adapters could already CALL their APIs, but nothing consumed the
 * result: `collect()` was reachable only from a manual endpoint and its
 * observations were returned to the caller and discarded. An adapter that
 * cannot land evidence is a health check with extra steps.
 *
 * ── THE IMPORTANT PROPERTY ───────────────────────────────────────────────────
 * Wazuh-sourced and agent-sourced facts land in the SAME shape, so identity
 * resolution, the rule engine and the detection engine treat them identically.
 * That is what keeps SecurityIQ the intelligence layer rather than a second
 * console bolted onto Wazuh.
 */
@Injectable()
export class NormalizerService {
  private readonly logger = new Logger('normalizer');

  /**
   * Land a batch of observations as evidence, endpoints and posture snapshots.
   *
   * Endpoint matching is by serial then hostname rather than by the connector's
   * own device key: the same physical laptop appears as WAZUH-003 to Wazuh and
   * AWX-fin-wks-027 to AWX, and treating those as two endpoints would double
   * the estate and halve every confidence score.
   */
  async ingest(
    manager: EntityManager,
    tenant: Tenant,
    connectorKey: string,
    observations: CanonicalObservation[],
  ): Promise<{ landed: number; endpointsTouched: string[]; skipped: number }> {
    const touched = new Set<string>();
    let landed = 0;
    let skipped = 0;

    for (const observation of observations) {
      const endpoint = await this.resolveEndpoint(manager, tenant.id, observation);
      if (!endpoint) {
        // No hostname and no serial means nothing to correlate on. Creating a
        // bare endpoint row here would manufacture an asset that does not exist.
        skipped++;
        continue;
      }
      await manager.save(Endpoint, endpoint);

      await manager.save(Evidence, manager.create(Evidence, {
        tenantId: tenant.id,
        evidenceType: `${connectorKey}_observation`,
        subjectType: 'endpoint',
        subjectId: endpoint.deviceId,
        sourceSystem: connectorKey,
        authority: observation.authority,
        body: {
          connector: connectorKey,
          sourceDeviceKey: observation.deviceKey,
          tables: this.summariseTables(observation.tables),
        },
        sensitivity: 'internal',
        validFrom: observation.observedAt,
        validTo: null,
        observedAt: observation.observedAt,
        source: `${connectorKey}/${observation.deviceKey}`,
        confidence: observation.authority === 'authoritative' ? 1.0 : 0.7,
      }));

      // Persist raw tables so a later rule change can be replayed against
      // historical connector evidence without re-collecting it.
      await manager.save(PostureSnapshot, manager.create(PostureSnapshot, {
        tenantId: tenant.id,
        deviceId: endpoint.deviceId,
        collectedAt: observation.observedAt,
        agentVersion: `${connectorKey}-connector`,
        schemaVersion: '1.0.0',
        clockSkewMs: 0,
        tables: observation.tables as any,
        quality: this.quality(observation),
      }));

      this.applyAttributes(endpoint, observation);
      await manager.save(Endpoint, endpoint);

      // Map the security-bearing modules onto EXISTING models. No new entity
      // is introduced for Wazuh — an alert is a detection, an SCA check is a
      // rule result, a CVE is a vulnerability. Anything else would fork the
      // intelligence layer by source.
      await this.landAlerts(manager, tenant.id, endpoint.deviceId, observation);
      await this.landScaChecks(manager, tenant.id, endpoint.deviceId, observation);
      await this.landVulnerabilities(manager, tenant.id, endpoint.deviceId, observation, connectorKey);
      await this.landFimEvidence(manager, tenant.id, endpoint.deviceId, observation, connectorKey);

      touched.add(endpoint.deviceId);
      landed++;
    }

    // Confidence is recomputed AFTER the whole batch, not per observation:
    // cross-source consistency is meaningless until every source for a device
    // has landed.
    for (const deviceId of touched) {
      await this.rescoreConfidence(manager, tenant.id, deviceId);
    }

    if (landed) {
      this.logger.log(
        `${connectorKey}: landed ${landed} observation(s) across ${touched.size} endpoint(s)` +
        `${skipped ? `, skipped ${skipped} uncorrelatable` : ''}`,
      );
    }
    return { landed, endpointsTouched: [...touched], skipped };
  }

  /**
   * Correlate an external observation onto an existing endpoint.
   *
   * Order matters: serial is the strongest identifier, hostname the weakest.
   * Matching on hostname first would merge two rebuilt machines that reused a name.
   */
  private async resolveEndpoint(
    manager: EntityManager, tenantId: string, observation: CanonicalObservation,
  ): Promise<Endpoint | null> {
    const system = (observation.tables.system_info ?? [])[0] ?? {};
    const serial = (system.serial as string) ?? null;
    const hostname = observation.hostname ?? (system.hostname as string) ?? null;

    if (serial) {
      const bySerial = await manager.findOne(Endpoint, { where: { tenantId, serial } });
      if (bySerial) return bySerial;
    }
    if (hostname) {
      const byHostname = await manager.findOne(Endpoint, { where: { tenantId, hostname } });
      if (byHostname) return byHostname;
    }
    if (!hostname && !serial) return null;

    const existing = await manager.findOne(Endpoint, {
      where: { tenantId, deviceId: observation.deviceKey },
    });
    if (existing) return existing;

    // First sighting from an external source. The device id keeps the
    // connector namespace so an endpoint SecurityIQ has never spoken to
    // directly does not look like one it has.
    return manager.create(Endpoint, {
      tenantId,
      deviceId: observation.deviceKey,
      hostname: hostname ?? observation.deviceKey,
      platform: observation.platform ?? (system.platform as string) ?? 'unknown',
      serial,
      identityState: 'discovered',
      firstSeenAt: observation.observedAt,
      lastSeenAt: observation.observedAt,
    });
  }

  private applyAttributes(endpoint: Endpoint, observation: CanonicalObservation): void {
    const system = (observation.tables.system_info ?? [])[0] ?? {};

    if (system.os_version) {
      endpoint.osVersion = String(system.os_version);
    }

    if (system.serial && !endpoint.serial) {
      endpoint.serial = String(system.serial);
    }

    if (observation.platform && endpoint.platform === 'unknown') {
      endpoint.platform = observation.platform;
    }

    // Wazuh agent projection
    const agent = (observation.tables.agent_status ?? [])[0] as any;

    if (agent?.wazuh_agent_id) {
      endpoint.wazuhAgentId = String(agent.wazuh_agent_id);
    }

    if (agent?.status) {
      endpoint.wazuhAgentStatus = String(agent.status);
      const lifecycleMap: Record<string, AgentLifecycleState> = {
        active: 'ACTIVE',
        disconnected: 'OFFLINE',
        never_connected: 'ENROLL',
        pending: 'ENROLL',
      };
      endpoint.agentLifecycleState =
        lifecycleMap[String(agent.status)] ?? null;
    }


    if (agent?.version) {
      endpoint.wazuhAgentVersion = String(agent.version);
    }

    if (Array.isArray(agent?.groups)) {
      endpoint.wazuhGroups = agent.groups.map(String);
    }

    if (agent?.last_keep_alive && !String(agent.last_keep_alive).startsWith('9999-')) {
      endpoint.wazuhLastKeepalive = new Date(agent.last_keep_alive);
    }

    endpoint.wazuhSyncedAt = observation.observedAt;

    endpoint.lastSeenAt = observation.observedAt;
    endpoint.firstSeenAt = endpoint.firstSeenAt ?? observation.observedAt;
  }

  private summariseTables(tables: Record<string, unknown[]>): Record<string, number> {
    return Object.fromEntries(
      Object.entries(tables).map(([name, rows]) => [name, Array.isArray(rows) ? rows.length : 0]),
    );
  }

  private quality(observation: CanonicalObservation): Record<string, unknown> {
    const tables = Object.values(observation.tables);
    const populated = tables.filter((t) => Array.isArray(t) && t.length > 0).length;
    return {
      tablesTotal: tables.length,
      tablesUsable: populated,
      tablesErrored: 0,
      tablesUnsupported: tables.length - populated,
      completenessPct: tables.length ? Math.round((populated / tables.length) * 100) : 0,
      // External connectors report state as of their own last poll, which is
      // not the same as "now". Recording the source keeps freshness honest.
      sourceSystem: observation.sourceSystem,
    };
  }

  /**
   * Recompute D1 confidence using EVERY source that has reported on the device.
   *
   * This is the point of the whole exercise: an agent-only device is capped
   * near 73 because a single source cannot corroborate itself. Adding Wazuh as
   * an independent authoritative source is what lifts cross-source consistency
   * and moves a device toward TRUSTED.
   */
  private async rescoreConfidence(
    manager: EntityManager, tenantId: string, deviceId: string,
  ): Promise<void> {
    const endpoint = await manager.findOne(Endpoint, { where: { tenantId, deviceId } });
    if (!endpoint) return;

    const rows: any[] = await manager.query(
      `SELECT DISTINCT ON (source_system) source_system, authority, observed_at
         FROM evidence
        WHERE tenant_id = $1 AND subject_type = 'endpoint' AND subject_id = $2
          AND expired_at IS NULL
        ORDER BY source_system, observed_at DESC`,
      [tenantId, deviceId],
    );
    if (rows.length === 0) return;

    const sources: EvidenceSource[] = rows.map((r) => ({
      system: r.source_system,
      authority: r.authority,
      observedAt: new Date(r.observed_at),
      claims: {
        hostname: endpoint.hostname,
        platform: endpoint.platform,
        serial: endpoint.serial,
        osVersion: endpoint.osVersion,
      },
    }));

    const result = scoreIdentityConfidence(deriveIdentityConfidenceInput({
      attributes: {
        hostname: endpoint.hostname, platform: endpoint.platform,
        osVersion: endpoint.osVersion, serial: endpoint.serial,
        primaryOwner: endpoint.primaryOwner, businessUnit: endpoint.businessUnit,
        networkZone: endpoint.networkZone, managementSystem: endpoint.managementSystem,
      },
      sources,
      keyBackend: 'software',
      mdmEnrolled: !!endpoint.managementSystem,
      signedDeviceCertificate: false,
    }));

    endpoint.identityConfidence = result.score;
    endpoint.confidenceBand = result.band;
    endpoint.confidenceBreakdown = { ...result, sourceCount: sources.length } as any;
    await manager.save(Endpoint, endpoint);
  }

  /**
   * Wazuh alerts → SecurityIQ detections.
   *
   * Wazuh has already decoded, rule-matched and MITRE-tagged these. Re-running
   * them through SecurityIQ's own engine would double-count; instead they are
   * recorded as detections attributed to Wazuh, with its rule id preserved so a
   * finding is always traceable to the engine that produced it.
   */
  private async landAlerts(
    manager: EntityManager, tenantId: string, deviceId: string, observation: CanonicalObservation,
  ): Promise<void> {
    const alerts = (observation.tables.alerts ?? []) as any[];
    console.log('[NORMALIZER WAZUH] device:', deviceId);
    console.log('[NORMALIZER WAZUH] alerts received:', alerts.length);
    for (const alert of alerts) {
      const ruleId = String(alert.rule?.id ?? alert.rule_id ?? 'unknown');
      const level = Number(alert.rule?.level ?? 0);
      const key = NormalizerService.key('DET-WZ', deviceId, ruleId, alert.id ?? alert.timestamp);

      console.log('[NORMALIZER WAZUH] saving detection:', {
        ruleId,
        level,
        alertId: alert.id,
      });

      const existing = await manager.findOne(Detection, { where: { tenantId, detectionKey: key } });
      if (existing) continue;

      await manager.save(Detection, manager.create(Detection, {
        tenantId, detectionKey: key,
        ruleId: `WAZUH-${ruleId}`, ruleVersion: '1.0',
        name: alert.rule?.description ?? 'Wazuh alert',
        deviceId,
        severity: this.wazuhLevelToSeverity(level),
        technique: 'process_behavior',
        mitreTechnique: alert.rule?.mitre?.id?.[0] ?? null,
        mitreTactic: alert.rule?.mitre?.tactic?.[0] ?? null,
        // Wazuh rule level 0-15 mapped onto a 0-1 match strength. This is
        // detection confidence, not probability of compromise.
        confidence: Math.min(1, level / 15),
        explanation: `Wazuh rule ${ruleId} (level ${level}): ${alert.rule?.description ?? 'no description'}`,
        evidence: [{ source: 'wazuh', ruleId, level, location: alert.location, fullLog: alert.full_log?.slice(0, 500) }],
        // Wazuh's own level 7+ threshold for actionable. Below that it is
        // recorded for context but does not drive risk.
        actionable: level >= 7,
        status: 'new',
        detectedAt: alert.timestamp ? new Date(alert.timestamp) : observation.observedAt,
      }));
    }
  }

  private wazuhLevelToSeverity(level: number): any {
    if (level >= 12) return 'critical';
    if (level >= 7) return 'high';
    if (level >= 4) return 'medium';
    return 'low';
  }

  /**
   * SCA checks → rule results.
   *
   * Wazuh returns passed / failed / "not applicable". That third state is
   * preserved rather than collapsed — the same discipline SecurityIQ's own
   * rule engine applies, and the reason its compliance rate is trustworthy.
   */
  private async landScaChecks(
    manager: EntityManager, tenantId: string, deviceId: string, observation: CanonicalObservation,
  ): Promise<void> {
    const checks = (observation.tables.sca_checks ?? []) as any[];
    for (const check of checks) {
      const ruleId = `SCA-${check.policy_id}-${check.check_id}`;
      const state = this.scaResultToState(check.result);

      const existing = await manager.findOne(RuleResult, {
        where: { tenantId, deviceId, ruleId },
        order: { evaluatedAt: 'DESC' },
      });
      if (existing && existing.state === state) {
        existing.evaluatedAt = observation.observedAt;
        await manager.save(RuleResult, existing);
        continue;
      }

      await manager.save(RuleResult, manager.create(RuleResult, {
        tenantId, deviceId, ruleId, ruleVersion: '1.0', ruleStatus: 'active',
        name: check.title ?? ruleId,
        severity: 'medium', domain: 'D1', state,
        reason: check.rationale ?? null,
        evidence: [{ source: 'wazuh-sca', policyId: check.policy_id, remediation: check.remediation }],
        actionable: true,
        evaluatedAt: observation.observedAt, durationMs: 0,
      }));
    }
  }

  private scaResultToState(result: string): any {
    switch (String(result ?? '').toLowerCase()) {
      case 'passed': return 'pass';
      case 'failed': return 'fail';
      case 'not applicable': return 'not_applicable';
      // An SCA check with no result was not evaluated. That is an error state,
      // not a pass.
      default: return 'error';
    }
  }

  /**
   * Wazuh vulnerability detector → the SAME vulnerability table GVM writes to.
   *
   * `sourceSystem` distinguishes them, so an operator can see which scanner
   * found what without the two engines competing for one row.
   */
  private async landVulnerabilities(
    manager: EntityManager, tenantId: string, deviceId: string,
    observation: CanonicalObservation, connectorKey: string,
  ): Promise<void> {
    // Both scanners land in the SAME table, distinguished by sourceSystem.
    // Wazuh's detector infers from package versions; GVM probes the host
    // directly. They disagree usefully, and forcing them into one row would
    // discard that.
    const vulnerabilities = [
      ...((observation.tables.wazuh_vulnerabilities ?? []) as any[]),
      ...((observation.tables.vulnerabilities ?? []) as any[]),
    ];
    for (const v of vulnerabilities) {
      // GVM findings frequently have no CVE (misconfigurations, weak ciphers).
      // Dropping them would silently lose most of a scan's output.
      const identifier = v.cve || v.name;
      if (!identifier) continue;
      const findingKey = NormalizerService.key(
        'VULN', deviceId, identifier, v.package ?? v.component ?? '',
      );

      const existing = await manager.findOne(Vulnerability, { where: { tenantId, findingKey } });
      if (existing) {
        existing.lastSeenAt = observation.observedAt;
        // Re-observation of a finding previously marked remediated means the
        // remediation did not hold. Reopening it is the honest outcome.
        if (existing.status === 'pending_validation' || existing.status === 'remediating') {
          existing.status = 'open';
        }
        await manager.save(Vulnerability, existing);
        continue;
      }

      const scannedAt = v.detection_time
        ? new Date(v.detection_time)
        : v.scan_ended_at ? new Date(v.scan_ended_at) : observation.observedAt;

      await manager.save(Vulnerability, manager.create(Vulnerability, {
        tenantId, findingKey, deviceId,
        cve: v.cve ?? null,
        name: v.name ?? v.cve ?? 'Unnamed finding',
        cvss: Number(v.cvss ?? 0),
        severity: (v.severity || this.severityFromCvss(Number(v.cvss ?? 0))) as any,
        description: v.condition ?? v.description ?? null,
        affectedComponent: v.package
          ? `${v.package} ${v.version ?? ''}`.trim()
          : (v.component ?? null),
        port: v.port ?? null,
        sourceSystem: connectorKey,
        scannedAt,
        // Scan age is carried from the source, not assumed to be zero. A
        // connector sync of a week-old report is week-old evidence.
        scanAgeHours: Math.max(0, Math.round((Date.now() - scannedAt.getTime()) / 36e5)),
        status: 'open',
        firstSeenAt: observation.observedAt,
        lastSeenAt: observation.observedAt,
      }));
    }
  }

  private severityFromCvss(cvss: number): string {
    if (cvss >= 9) return 'critical';
    if (cvss >= 7) return 'high';
    if (cvss >= 4) return 'medium';
    if (cvss > 0) return 'low';
    return 'info';
  }

  /** FIM events become evidence, not detections — a changed file is a fact. */
  private async landFimEvidence(
    manager: EntityManager, tenantId: string, deviceId: string,
    observation: CanonicalObservation, connectorKey: string,
  ): Promise<void> {
    const events = (observation.tables.file_integrity ?? []) as any[];
    if (events.length === 0) return;

    await manager.save(Evidence, manager.create(Evidence, {
      tenantId,
      evidenceType: 'file_integrity',
      subjectType: 'endpoint', subjectId: deviceId,
      sourceSystem: connectorKey,
      authority: 'authoritative',
      body: {
        eventCount: events.length,
        // Hashes and paths only. FIM never carries file content, and storing it
        // would turn the evidence store into a copy of the estate's files.
        events: events.slice(0, 100).map((e) => ({
          file: e.file, event: e.event, sha256: e.sha256,
          changedAttributes: e.changed_attributes, date: e.date,
        })),
      },
      sensitivity: 'confidential',
      validFrom: observation.observedAt, validTo: null,
      observedAt: observation.observedAt,
      source: `${connectorKey}/syscheck`,
      confidence: 1.0,
    }));
  }

  /** Stable key for connector-sourced records. */
  static key(prefix: string, ...parts: (string | number | null | undefined)[]): string {
    const digest = crypto.createHash('sha256').update(parts.join('|')).digest('hex');
    return `${prefix}-${digest.slice(0, 16).toUpperCase()}`;
  }
}
