import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { validateAgentParams } from '../agent-control/wire/catalogue';
import {
  DeviceRow, ageHours, intParam, moduleState, mustDevice, newKey, num, offlineAfterMinutes, parseJson, reasonParam,
} from './detect-common';

export const SCAN_KINDS = ['quick', 'full', 'custom'] as const;
export type ScanKind = (typeof SCAN_KINDS)[number];
const LOCATION_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const PLATFORMS = ['windows', 'linux', 'darwin'];
const MAX_LOCATIONS_PER_SCAN = 16;

/** Per-device AV facts: agent, heartbeat, prevent health, held rule sets. $1 tenant. */
export const AV_DEVICES_SQL = `
  SELECT a.device_id, coalesce(e.hostname, a.hostname) AS hostname, a.platform, a.status, a.agent_version, a.device_group,
         a.last_heartbeat_at, h.module_health, h.artifacts_held, h.isolated, h.received_at AS heartbeat_at,
         ls.occurred_at AS last_scan_at, ls.raw_event AS last_scan,
         ld.occurred_at AS last_detection_at, ld.rule_id AS last_detection_rule
    FROM device_agent a
    LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
    LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
    LEFT JOIN LATERAL (
      SELECT s.occurred_at, s.raw_event FROM security_event s
       WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT' AND s.event_type = 'scan_result'
         AND s.raw_event ->> 'summary' = 'true'
       ORDER BY s.occurred_at DESC LIMIT 1) ls ON true
    LEFT JOIN LATERAL (
      SELECT s.occurred_at, s.rule_id FROM security_event s
       WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT' AND s.event_type = 'detection'
         AND s.metadata -> 'agent' ->> 'module' = 'prevent'
       ORDER BY s.occurred_at DESC LIMIT 1) ld ON true
   WHERE a.tenant_id = $1
   ORDER BY a.device_id`;

/** Validate a scan-location path for its platform: absolute, local, no '..', no globs. */
export function checkLocationPath(platform: string, path: string): string | null {
  if (!PLATFORMS.includes(platform)) return `platform must be one of ${PLATFORMS.join(', ')}`;
  if (typeof path !== 'string' || !path || path.length > 1024) return 'path is required (at most 1024 characters)';
  if (/[*?[\]]/.test(path)) return 'path may not contain wildcards';
  // The agent's own local_abs_path rules for the platform (SR-04).
  const errs = validateAgentParams('SCAN_PATH', { path }, platform);
  return errs.length ? errs.join('; ') : null;
}

export function deviceAvRow(r: any, now = Date.now(), offlineMin = offlineAfterMinutes()) {
  const held = parseJson<Record<string, { version: string; at: string }>>(r.artifacts_held) ?? {};
  const prevent = moduleState(r.module_health, 'prevent');
  const last = parseJson<any>(r.last_scan);
  const hb = r.last_heartbeat_at ? new Date(r.last_heartbeat_at).getTime() : null;
  const online = r.status === 'active' && hb !== null && now - hb <= offlineMin * 60_000;
  const set = (k: string) => (held[k] ? { version: held[k].version, heldSince: held[k].at, ageHours: ageHours(held[k].at, now) } : null);
  return {
    deviceId: r.device_id,
    hostname: r.hostname,
    platform: r.platform,
    agentStatus: r.status,
    online,
    lastHeartbeatAt: r.last_heartbeat_at,
    installed: r.status === 'active',
    prevent: prevent ? { state: prevent.state, detail: prevent.detail ?? null, since: prevent.since ?? null } : null,
    ruleSets: { yara: set('ARTIFACT_KIND_YARA_SET'), hashes: set('ARTIFACT_KIND_HASH_SET') },
    lastScan: last ? {
      at: r.last_scan_at, kind: last.scan_kind || 'on_demand', trigger: last.trigger ?? null, root: last.root ?? null,
      filesScanned: num(last.files_scanned), malicious: num(last.malicious), suspicious: num(last.suspicious),
      truncated: last.truncated === true, stopReason: last.stop_reason || null,
    } : null,
    lastDetection: r.last_detection_at ? { at: r.last_detection_at, rule: r.last_detection_rule } : null,
    isolated: r.isolated === true,
  };
}

/**
 * Antivirus on the SecurityIQ prevent module (decision 15): status, scans,
 * detections and their remediation. Scans are signed agent commands:
 * SCAN_DEVICE (quick, full) or SCAN_PATH for locations from the approved
 * scan-location list (custom). No free path is ever accepted from the API.
 */
@Injectable()
export class AvService {
  constructor(
    private readonly commands: AgentCommandService,
    private readonly audit: AuditService,
  ) {}

  async devices(m: EntityManager, tenantId: string) {
    const rows = await m.query(AV_DEVICES_SQL, [tenantId]);
    const now = Date.now();
    return (rows ?? []).map((r: any) => deviceAvRow(r, now));
  }

  async endpoints(m: EntityManager, tenantId: string) {
    const items = await this.devices(m, tenantId);
    return {
      items,
      total: items.length,
      dataState: items.length ? 'LIVE' : 'NO DATA',
      note: 'Status is what each SecurityIQ agent reports: prevent module health, the signed rule sets it holds and its scan summaries.',
    };
  }

  async overview(m: EntityManager, tenantId: string) {
    const devices = await this.devices(m, tenantId);
    const active = devices.filter((d: any) => d.installed);
    const healthy = active.filter((d: any) => d.prevent?.state === 'healthy');
    const [counts] = (await m.query(
      `SELECT COUNT(*) FILTER (WHERE event_type = 'scan_result' AND raw_event ->> 'summary' = 'true')::int AS scans,
              COUNT(*) FILTER (WHERE event_type = 'detection')::int AS detections,
              COUNT(DISTINCT device_id) FILTER (WHERE event_type = 'detection')::int AS devices_with_detections,
              COALESCE(SUM(CASE WHEN event_type = 'scan_result' AND raw_event ->> 'summary' = 'true'
                                 AND raw_event ->> 'files_scanned' ~ '^[0-9]{1,12}$'
                                THEN (raw_event ->> 'files_scanned')::bigint END), 0)::bigint AS files_scanned
         FROM security_event
        WHERE tenant_id = $1 AND source = 'AGENT' AND metadata -> 'agent' ->> 'module' = 'prevent'
          AND occurred_at >= now() - interval '7 days'`, [tenantId])) ?? [{}];
    const releases = await m.query(
      `SELECT DISTINCT ON (kind) kind, version, published_at FROM agent_artifact_release
        WHERE tenant_id = $1 AND kind IN ('ARTIFACT_KIND_YARA_SET', 'ARTIFACT_KIND_HASH_SET')
        ORDER BY kind, version_key DESC`, [tenantId]).catch(() => []);
    const [aq] = (await m.query(
      `SELECT COUNT(*) FILTER (WHERE outcome = 'quarantined')::int AS quarantined, COUNT(*) FILTER (WHERE outcome = 'failed')::int AS failed
         FROM agent_auto_quarantine WHERE tenant_id = $1 AND occurred_at >= now() - interval '24 hours'`, [tenantId])) ?? [{}];
    const [queued] = (await m.query(
      `SELECT COUNT(*)::int AS n FROM detect_av_scan s
        WHERE s.tenant_id = $1 AND s.cancelled_at IS NULL AND EXISTS (
          SELECT 1 FROM agent_command c WHERE c.tenant_id = s.tenant_id AND c.id = ANY (s.command_ids)
             AND c.status IN ('queued', 'delivered', 'accepted'))`, [tenantId])) ?? [{}];
    const published = (kind: string) => {
      const r = (releases ?? []).find((x: any) => x.kind === kind);
      return r ? { version: r.version, publishedAt: r.published_at } : null;
    };
    const current = (kind: 'yara' | 'hashes', release: { version: string } | null) =>
      release ? active.filter((d: any) => d.ruleSets[kind]?.version === release.version).length : 0;
    const yara = published('ARTIFACT_KIND_YARA_SET');
    const hashes = published('ARTIFACT_KIND_HASH_SET');
    return {
      service: {
        engine: 'SecurityIQ prevent module: signed hash sets, YARA-subset rules, archive inspection, heuristics, canaries',
        devicesEnrolled: active.length,
        preventHealthy: healthy.length,
        preventDegraded: active.filter((d: any) => d.prevent && d.prevent.state !== 'healthy').length,
        preventNotReported: active.filter((d: any) => !d.prevent).length,
        online: active.filter((d: any) => d.online).length,
      },
      coverage: {
        protectedDevices: healthy.length,
        totalDevices: active.length,
        percent: active.length ? Math.round((healthy.length / active.length) * 100) : null,
      },
      ruleSets: {
        yara: { published: yara, devicesCurrent: current('yara', yara) },
        hashes: { published: hashes, devicesCurrent: current('hashes', hashes) },
      },
      last7d: {
        scans: num(counts?.scans), filesScanned: num(counts?.files_scanned),
        detections: num(counts?.detections), devicesWithDetections: num(counts?.devices_with_detections),
      },
      autoQuarantine24h: { quarantined: num(aq?.quarantined), failed: num(aq?.failed) },
      scansInProgress: num(queued?.n),
      dataState: active.length ? 'LIVE' : 'NO DATA',
    };
  }

  async detections(m: EntityManager, tenantId: string, q: { deviceId?: string; limit?: string; state?: string }) {
    const limit = intParam(q.limit, 100, 1, 500);
    const params: unknown[] = [tenantId, limit];
    let dev = '';
    if (q.deviceId) { params.push(q.deviceId); dev = `AND s.device_id = $${params.length}`; }
    const rows = await m.query(
      `SELECT s.event_key, s.device_id, s.hostname, s.occurred_at, s.severity, s.rule_id, s.rule_description,
              s.file_path, s.file_hash, s.mitre_technique, s.raw_event -> 'auto_quarantine' AS auto_quarantine,
              s.raw_event ->> 'trigger' AS trigger, s.raw_event ->> 'verdict' AS verdict,
              q.outcome AS aq_outcome, q.quarantine_id, q.error AS aq_error,
              EXISTS (SELECT 1 FROM agent_command c WHERE c.tenant_id = s.tenant_id AND c.device_id = s.device_id
                        AND c.type = 'RESTORE_FILE' AND c.status = 'succeeded' AND q.quarantine_id IS NOT NULL
                        AND c.params ->> 'quarantineId' = q.quarantine_id) AS restored,
              (SELECT c.status FROM agent_command c WHERE c.tenant_id = s.tenant_id AND c.device_id = s.device_id
                  AND c.type = 'QUARANTINE_FILE' AND c.params ->> 'path' = s.file_path
                ORDER BY c.issued_at DESC LIMIT 1) AS manual_quarantine
         FROM security_event s
         LEFT JOIN agent_auto_quarantine q ON q.tenant_id = s.tenant_id AND q.device_id = s.device_id
               AND q.detection_event_key = s.event_key
        WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'detection'
          AND s.metadata -> 'agent' ->> 'module' = 'prevent' ${dev}
        ORDER BY s.occurred_at DESC LIMIT $2`, params);
    const items = (rows ?? []).map((r: any) => {
      let remediation = 'not_remediated';
      if (r.restored) remediation = 'restored';
      else if (r.aq_outcome === 'quarantined' || r.manual_quarantine === 'succeeded') remediation = 'quarantined';
      else if (r.aq_outcome === 'failed' || r.manual_quarantine === 'failed') remediation = 'quarantine_failed';
      else if (r.manual_quarantine && ['queued', 'delivered', 'accepted'].includes(r.manual_quarantine)) remediation = 'quarantine_pending';
      return {
        detectionKey: r.event_key, deviceId: r.device_id, hostname: r.hostname, detectedAt: r.occurred_at,
        severity: r.severity, rule: r.rule_id, description: r.rule_description, filePath: r.file_path, sha256: r.file_hash,
        mitreTechnique: r.mitre_technique, trigger: r.trigger, remediation,
        quarantineId: r.quarantine_id ?? null, autoQuarantineError: r.aq_error ?? null,
      };
    });
    const filtered = q.state ? items.filter((i: any) => i.remediation === q.state) : items;
    return { items: filtered, total: filtered.length, dataState: filtered.length ? 'LIVE' : 'NO DATA' };
  }

  // ── Approved scan locations ────────────────────────────────────────────

  async locations(m: EntityManager, tenantId: string) {
    const rows = await m.query(
      `SELECT location_id, label, platform, path, created_by, created_at FROM detect_scan_location
        WHERE tenant_id = $1 ORDER BY platform, location_id`, [tenantId]);
    return (rows ?? []).map((r: any) => ({
      locationId: r.location_id, label: r.label, platform: r.platform, path: r.path, createdBy: r.created_by, createdAt: r.created_at,
    }));
  }

  async addLocation(m: EntityManager, tenantId: string, actor: string, body: any) {
    const locationId = String(body?.locationId ?? '');
    if (!LOCATION_ID_RE.test(locationId)) throw new BadRequestException('locationId: 1-64 of a-z, 0-9, . _ -, starting with a letter or digit.');
    const label = String(body?.label ?? '').trim();
    if (!label || label.length > 128) throw new BadRequestException('label is required (at most 128 characters).');
    const platform = String(body?.platform ?? '');
    const path = String(body?.path ?? '');
    const err = checkLocationPath(platform, path);
    if (err) throw new BadRequestException(`path: ${err}.`);
    const done = await m.query(
      `INSERT INTO detect_scan_location (tenant_id, location_id, label, platform, path, created_by)
       VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, location_id) DO NOTHING RETURNING location_id`,
      [tenantId, locationId, label, platform, path, actor]);
    if (!(Array.isArray(done) ? done : []).length) throw new BadRequestException(`Scan location ${locationId} already exists.`);
    await this.audit.append(m, { tenantId, actor, action: 'detect.scan_location_added', targetType: 'detect_scan_location',
      targetId: locationId, payload: { label, platform, path } });
    return { locationId, label, platform, path };
  }

  async removeLocation(m: EntityManager, tenantId: string, actor: string, locationId: string) {
    const rows = await m.query(`DELETE FROM detect_scan_location WHERE tenant_id = $1 AND location_id = $2 RETURNING path`, [tenantId, locationId]);
    const list = Array.isArray(rows?.[0]) ? rows[0] : rows;
    if (!list?.length) throw new NotFoundException(`No scan location ${locationId}.`);
    await this.audit.append(m, { tenantId, actor, action: 'detect.scan_location_removed', targetType: 'detect_scan_location', targetId: locationId });
    return { removed: locationId };
  }

  async scanConfig(m: EntityManager, tenantId: string) {
    const [pol] = (await m.query(
      `SELECT version, sections ->> 'prevent' AS prevent FROM agent_policy WHERE tenant_id = $1 AND device_group IS NULL
        ORDER BY version DESC LIMIT 1`, [tenantId])) ?? [];
    const prevent = parseJson<any>(pol?.prevent) ?? null;
    const limits = prevent?.limits ?? {};
    return {
      locations: await this.locations(m, tenantId),
      scanKinds: [
        { kind: 'quick', description: 'Drop locations on the device (downloads, desktop, temp, startup folders), shallow', command: 'SCAN_DEVICE scope=quick' },
        { kind: 'full', description: 'The policy\'s schedule paths, else every local fixed volume', command: 'SCAN_DEVICE scope=full' },
        { kind: 'custom', description: 'Locations from the approved list only; a free path is never accepted', command: 'SCAN_PATH per location' },
      ],
      agentLimits: {
        policyVersion: pol?.version ? String(pol.version) : null,
        maxFiles: limits.max_files ?? 200000, maxDepth: limits.max_depth ?? 64, maxFileSizeMb: limits.max_file_size_mb ?? 256,
        maxScanMb: limits.max_scan_mb ?? 16, maxDuration: limits.max_duration ?? '2h',
        exclusions: Array.isArray(prevent?.exclusions) ? prevent.exclusions.length : 0,
        source: pol ? 'tenant default policy (prevent section)' : 'agent defaults (no policy published)',
      },
      uploadLimits: { maxFiles: 8, maxFileBytes: 4 * 1024 * 1024, maxRequestBytes: 8 * 1024 * 1024 },
    };
  }

  // ── Scans ──────────────────────────────────────────────────────────────

  async createScan(m: EntityManager, tenantId: string, actor: string, body: any, source: 'av' | 'malware' | 'agent_job' = 'av') {
    const device = await mustDevice(m, tenantId, String(body?.deviceId ?? ''));
    const kind = String(body?.kind ?? '') as ScanKind;
    if (!(SCAN_KINDS as readonly string[]).includes(kind)) throw new BadRequestException(`kind must be one of ${SCAN_KINDS.join(', ')}.`);
    const reason = reasonParam(body?.reason);
    if (body?.path !== undefined) throw new BadRequestException('A path is never accepted; choose locationIds from the approved scan-location list.');
    let locationIds: string[] = [];
    let paths: string[] = [];
    if (kind === 'custom') {
      const ids = Array.isArray(body?.locationIds) ? body.locationIds.map(String) : [];
      if (!ids.length || ids.length > MAX_LOCATIONS_PER_SCAN || ids.some((i: string) => !LOCATION_ID_RE.test(i))) {
        throw new BadRequestException(`locationIds: 1-${MAX_LOCATIONS_PER_SCAN} approved scan-location ids.`);
      }
      locationIds = [...new Set<string>(ids)];
      const rows = await m.query(
        `SELECT location_id, platform, path FROM detect_scan_location WHERE tenant_id = $1 AND location_id = ANY ($2)`, [tenantId, locationIds]);
      const byId = new Map<string, any>((rows ?? []).map((r: any) => [r.location_id, r]));
      for (const id of locationIds) {
        const loc = byId.get(id);
        if (!loc) throw new BadRequestException(`${id} is not an approved scan location.`);
        if (loc.platform !== device.platform) throw new BadRequestException(`${id} is a ${loc.platform} location; ${device.device_id} runs ${device.platform}.`);
        paths.push(loc.path);
      }
    } else if (body?.locationIds !== undefined) {
      throw new BadRequestException('locationIds are only for custom scans.');
    }
    const commandIds: string[] = [];
    const issue = (type: string, params: Record<string, string>) => this.commands.issueOperatorCommand(m, {
      tenantId, deviceId: device.device_id, type, params, actor,
    });
    if (kind === 'custom') {
      for (const path of paths) commandIds.push((await issue('SCAN_PATH', { path })).id);
    } else {
      commandIds.push((await issue('SCAN_DEVICE', { scope: kind })).id);
    }
    const scanKey = newKey('SCAN');
    await m.query(
      `INSERT INTO detect_av_scan (tenant_id, scan_key, device_id, kind, location_ids, command_ids, requested_by, reason, source)
       VALUES ($1, $2, $3, $4, $5, $6::uuid[], $7, $8, $9)`,
      [tenantId, scanKey, device.device_id, kind, locationIds, commandIds, actor, reason, source]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.av_scan_requested', targetType: 'detect_av_scan', targetId: scanKey,
      payload: { deviceId: device.device_id, kind, locationIds, commandIds, reason, source } });
    return this.scan(m, tenantId, scanKey);
  }

  async listScans(m: EntityManager, tenantId: string, q: { deviceId?: string; limit?: string; source?: string }) {
    const limit = intParam(q.limit, 50, 1, 200);
    const params: unknown[] = [tenantId, limit];
    let where = '';
    if (q.deviceId) { params.push(q.deviceId); where += ` AND device_id = $${params.length}`; }
    if (q.source) { params.push(q.source); where += ` AND source = $${params.length}`; }
    const rows = await m.query(`SELECT scan_key FROM detect_av_scan WHERE tenant_id = $1 ${where} ORDER BY created_at DESC LIMIT $2`, params);
    const items = [];
    for (const r of rows ?? []) items.push(await this.scan(m, tenantId, r.scan_key, false));
    return { items, total: items.length, dataState: items.length ? 'LIVE' : 'NO DATA' };
  }

  async scan(m: EntityManager, tenantId: string, scanKey: string, withFiles = true) {
    const [s] = (await m.query(`SELECT * FROM detect_av_scan WHERE tenant_id = $1 AND scan_key = $2`, [tenantId, scanKey])) ?? [];
    if (!s) throw new NotFoundException(`No scan ${scanKey}.`);
    const ids: string[] = s.command_ids ?? [];
    const cmds = ids.length ? await m.query(
      `SELECT id, type, params, status, result, issued_at, delivered_at, finished_at FROM agent_command
        WHERE tenant_id = $1 AND id = ANY ($2::uuid[]) ORDER BY issued_at`, [tenantId, ids]) : [];
    const summaries = ids.length ? await m.query(
      `SELECT occurred_at, raw_event FROM security_event
        WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type = 'scan_result'
          AND raw_event ->> 'summary' = 'true' AND metadata -> 'agent' ->> 'command_id' = ANY ($3)
        ORDER BY occurred_at`, [tenantId, s.device_id, ids]) : [];
    const files = withFiles && ids.length ? await m.query(
      `SELECT event_key, event_type, occurred_at, severity, file_path, file_hash, rule_id, raw_event ->> 'verdict' AS verdict
         FROM security_event
        WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type IN ('scan_result', 'detection')
          AND coalesce(raw_event ->> 'summary', 'false') <> 'true' AND metadata -> 'agent' ->> 'command_id' = ANY ($3)
        ORDER BY occurred_at LIMIT 500`, [tenantId, s.device_id, ids]) : [];
    const statuses = (cmds ?? []).map((c: any) => c.status);
    const status = scanStatus(statuses, !!s.cancelled_at);
    const totals = { roots: 0, filesScanned: 0, malicious: 0, suspicious: 0, incomplete: 0, errors: 0, truncated: false };
    for (const r of summaries ?? []) {
      const e = parseJson<any>(r.raw_event) ?? {};
      totals.roots++;
      totals.filesScanned += num(e.files_scanned); totals.malicious += num(e.malicious); totals.suspicious += num(e.suspicious);
      totals.incomplete += num(e.incomplete); totals.errors += num(e.errors); totals.truncated ||= e.truncated === true;
    }
    return {
      scanId: s.scan_key, deviceId: s.device_id, kind: s.kind, source: s.source, locationIds: s.location_ids ?? [],
      requestedBy: s.requested_by, reason: s.reason, requestedAt: s.created_at,
      cancelledAt: s.cancelled_at, cancelledBy: s.cancelled_by,
      status, totals: totals.roots ? totals : null,
      commands: (cmds ?? []).map((c: any) => ({
        commandId: c.id, type: c.type, params: parseJson(c.params), status: c.status, issuedAt: c.issued_at,
        deliveredAt: c.delivered_at, finishedAt: c.finished_at, detail: parseJson<any>(c.result)?.detail ?? null,
      })),
      summaries: (summaries ?? []).map((r: any) => ({ at: r.occurred_at, ...(parseJson<any>(r.raw_event) ?? {}) })),
      ...(withFiles ? { files: (files ?? []).map((f: any) => ({
        eventKey: f.event_key, type: f.event_type, at: f.occurred_at, severity: f.severity, path: f.file_path,
        sha256: f.file_hash, rule: f.rule_id, verdict: f.verdict,
      })) } : {}),
    };
  }

  /**
   * Withdraw every still-queued command of the scan. A command the agent has
   * already taken cannot be recalled (no agent cancel primitive); the answer
   * says which ones are still running.
   */
  async cancelScan(m: EntityManager, tenantId: string, actor: string, scanKey: string, body: any) {
    const reason = reasonParam(body?.reason ?? 'cancelled by operator');
    const [s] = (await m.query(`SELECT * FROM detect_av_scan WHERE tenant_id = $1 AND scan_key = $2`, [tenantId, scanKey])) ?? [];
    if (!s) throw new NotFoundException(`No scan ${scanKey}.`);
    if (s.cancelled_at) throw new BadRequestException(`Scan ${scanKey} was already cancelled.`);
    const withdrawn = await withdrawQueued(m, tenantId, s.command_ids ?? []);
    const after = await m.query(`SELECT id, status FROM agent_command WHERE tenant_id = $1 AND id = ANY ($2::uuid[])`, [tenantId, s.command_ids ?? []]);
    const running = (after ?? []).filter((c: any) => ['delivered', 'accepted'].includes(c.status)).map((c: any) => c.id);
    if (!withdrawn.length) {
      throw new BadRequestException(running.length
        ? `Scan ${scanKey} has already been delivered to the agent and cannot be recalled; it stops at its limits (prevent max_duration).`
        : `Scan ${scanKey} has no pending command to cancel.`);
    }
    await m.query(`UPDATE detect_av_scan SET cancelled_at = now(), cancelled_by = $3 WHERE tenant_id = $1 AND scan_key = $2`, [tenantId, scanKey, actor]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.av_scan_cancelled', targetType: 'detect_av_scan', targetId: scanKey,
      payload: { withdrawn, stillRunning: running, reason } });
    return { ...(await this.scan(m, tenantId, scanKey, false)), withdrawn, stillRunning: running };
  }

  /** Ask the agent for a fresh heartbeat (module health, held rule sets) by REFRESH_POLICY. */
  async statusCheck(m: EntityManager, tenantId: string, actor: string, body: any) {
    const device = await mustDevice(m, tenantId, String(body?.deviceId ?? ''));
    const c = await this.commands.issueOperatorCommand(m, { tenantId, deviceId: device.device_id, type: 'REFRESH_POLICY', params: {}, actor });
    return {
      deviceId: device.device_id, commandId: c.id, status: c.status,
      note: 'REFRESH_POLICY makes the agent re-read its policy and report a heartbeat with prevent health and the rule sets it holds. '
        + 'GET av/endpoints shows the result once the agent has answered.',
    };
  }
}

/** One status for a scan from its commands. */
export function scanStatus(statuses: string[], cancelled: boolean): string {
  if (!statuses.length) return 'unknown';
  if (statuses.every((s) => s === 'cancelled')) return 'cancelled';
  if (statuses.some((s) => s === 'queued')) return cancelled ? 'cancelled' : 'pending';
  if (statuses.some((s) => s === 'delivered' || s === 'accepted')) return 'running';
  if (statuses.every((s) => s === 'succeeded')) return 'completed';
  if (statuses.some((s) => s === 'succeeded')) return 'partial';
  if (statuses.some((s) => s === 'expired')) return 'expired';
  return 'failed';
}

/** Withdraw queued commands atomically; returns the ids withdrawn. */
export async function withdrawQueued(m: EntityManager, tenantId: string, ids: string[]): Promise<string[]> {
  if (!ids.length) return [];
  const rows = await m.query(
    `UPDATE agent_command SET status = 'cancelled', finished_at = now(), updated_at = now(),
            result = jsonb_build_object('status', 'cancelled', 'detail', 'withdrawn by the control plane before delivery')
      WHERE tenant_id = $1 AND id = ANY ($2::uuid[]) AND status = 'queued' RETURNING id`, [tenantId, ids]);
  const list = Array.isArray(rows?.[0]) ? rows[0] : rows;
  return (list ?? []).map((r: any) => r.id);
}

export type { DeviceRow };
