import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { Injectable } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AV_DEVICES_SQL, deviceAvRow } from './av.service';
import { intParam, moduleState, num, offlineAfterMinutes, parseJson } from './detect-common';

/** Engine rules (modules/detection/techniques.ts) for scripts and living-off-the-land binaries. */
export const SCRIPT_LOLBIN_RULES = ['R-EDR-001', 'R-EDR-002', 'R-EDR-003', 'R-EDR-005', 'R-EDR-006', 'R-EDR-010'];
/** prevent YARA rules (agent rules/yara) for script cradles. */
export const SCRIPT_YARA_PREFIX = 'SIQ_PowerShell_';
/** Ransomware: prevent canaries and mass modification, YARA ransom notes, engine R-EDR-009. */
export const RANSOMWARE_AGENT_RULES = ['prevent.ransomware.canary', 'prevent.ransomware.mass_modification',
  // Decision 17 (SME EPP-04): the ransomware guard (docs/agent/BITLOCKER-RANSOMWARE.md 3).
  'ransomguard.mass_encryption', 'ransomguard.shadow_copy_deletion', 'ransomguard.canary'];
export const RANSOMWARE_ENGINE_RULES = ['R-EDR-009'];

/** Posture checks that reduce the attack surface, from the agent's rule bundle (rules/baseline.json). */
export const ASR_POSTURE_RULES: Record<string, string> = {
  'EP-CFG-W-LSA': 'LSA protection (credential theft)',
  'EP-CFG-W-DEFENDER': 'Defender real-time protection not disabled by policy',
  'EP-CFG-W-SMB1': 'SMBv1 server disabled (wormable exploits)',
  'EP-CFG-W-RDPNLA': 'Remote Desktop requires NLA',
  'EP-SB-005': 'Secure Boot',
  'EP-INT-004': 'OS integrity protection (macOS SIP)',
  'EP-CFG-M-GATEKEEPER': 'Gatekeeper (unsigned code)',
  'EP-CFG-L-SYSCTL-ASLR': 'Address space layout randomisation',
  'EP-CFG-L-SYSCTL-KPTR': 'Kernel pointer restriction',
  'EP-CFG-L-SYSCTL-DMESG': 'Kernel log restriction',
  'EP-CFG-L-SYSCTL-HLINK': 'Protected hard links',
  'EP-CFG-L-SYSCTL-SLINK': 'Protected symbolic links',
};
/** Posture checks that matter for ransomware recovery and blast radius. */
export const RANSOMWARE_POSTURE_RULES: Record<string, string> = {
  'EP-CFG-W-DEFENDER': 'Defender real-time protection not disabled by policy',
  'EP-CFG-W-SMB1': 'SMBv1 server disabled (ransomware worms)',
  'EP-ADMIN-010': 'Local administrator count within policy',
  'EP-PATCH-009': 'No pending security updates',
  'EP-FW-002': 'Host firewall enabled',
};

/** Agent and engine detections in one shape. $1 tenant, $2 since. */
const DETECTIONS_SQL = `
  SELECT 'agent'::text AS origin, s.event_key AS key, s.device_id, s.hostname, s.occurred_at AS at, s.severity,
         coalesce(s.rule_id, 'detection') AS rule, s.rule_description AS name, s.mitre_technique, s.mitre_tactic,
         s.metadata -> 'agent' ->> 'module' AS module, s.file_path, s.file_hash, s.process_name,
         (SELECT f ->> 'source' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(s.raw_event -> 'findings') = 'array'
             THEN s.raw_event -> 'findings' ELSE '[]'::jsonb END) f LIMIT 1) AS finding_source,
         s.raw_event -> 'auto_quarantine' ->> 'status' AS auto_quarantine
    FROM security_event s
   WHERE s.tenant_id = $1 AND s.source = 'AGENT' AND s.event_type = 'detection' AND s.occurred_at >= $2
  UNION ALL
  SELECT 'engine', d.detection_key, d.device_id, NULL, d.detected_at, d.severity, d.rule_id, d.name, d.mitre_technique, d.mitre_tactic,
         'engine', NULL, NULL, NULL, 'behaviour', NULL
    FROM detection d WHERE d.tenant_id = $1 AND d.detected_at >= $2`;

function since(days: number): Date { return new Date(Date.now() - days * 86_400_000); }

function shapeDetection(r: any) {
  return {
    origin: r.origin, detectionKey: r.key, deviceId: r.device_id, hostname: r.hostname, detectedAt: r.at,
    severity: r.severity, rule: r.rule, name: r.name, mitreTechnique: r.mitre_technique, module: r.module,
    filePath: r.file_path, sha256: r.file_hash, process: r.process_name, autoQuarantine: r.auto_quarantine ?? null,
  };
}

/**
 * Protection views (decision 15): NGAV, per-device protection status,
 * ransomware, exploit protection and sensor integrity, all from what the
 * SecurityIQ agents report and the server's behavioural rules derive.
 */
@Injectable()
export class ProtectionService {
  constructor(private readonly store: AgentEventStore = new PostgresEventStore()) {}

  async detections(m: EntityManager, tenantId: string, days = 30): Promise<any[]> {
    return (await m.query(`${DETECTIONS_SQL} ORDER BY at DESC LIMIT 5000`, [tenantId, since(days)])) ?? [];
  }

  async ngav(m: EntityManager, tenantId: string, q: { days?: string } = {}) {
    const days = intParam(q.days, 30, 1, 90);
    const rows = await this.detections(m, tenantId, days);
    const scanner = rows.filter((r) => r.origin === 'agent' && r.module === 'prevent' && !RANSOMWARE_AGENT_RULES.includes(r.rule));
    const ioc = scanner.filter((r) => r.finding_source === 'hash');
    const behaviour = rows.filter((r) => r.origin === 'engine' || RANSOMWARE_AGENT_RULES.includes(r.rule)
      || (r.origin === 'agent' && r.module !== 'prevent'));
    const [aq] = (await m.query(
      `SELECT COUNT(*) FILTER (WHERE outcome = 'quarantined')::int AS q, COUNT(*) FILTER (WHERE outcome = 'failed')::int AS f
         FROM agent_auto_quarantine WHERE tenant_id = $1 AND occurred_at >= $2`, [tenantId, since(days)])) ?? [{}];
    const bySeverity = (list: any[]) => ['critical', 'high', 'medium', 'low', 'info']
      .map((s) => ({ severity: s, count: list.filter((r) => r.severity === s).length }));
    return {
      windowDays: days,
      scanner: { label: 'prevent: signed hash sets and YARA-subset rules', detections: scanner.length,
        devices: new Set(scanner.map((r) => r.device_id)).size, bySeverity: bySeverity(scanner) },
      ioc: { label: 'hash-set (IOC) matches on the device', detections: ioc.length, devices: new Set(ioc.map((r) => r.device_id)).size },
      behavioural: { label: 'server behavioural rules over agent process telemetry, and prevent ransomware heuristics',
        detections: behaviour.length, devices: new Set(behaviour.map((r) => r.device_id)).size, bySeverity: bySeverity(behaviour) },
      autoQuarantine: { quarantined: num(aq?.q), failed: num(aq?.f) },
      recent: rows.slice(0, 50).map(shapeDetection),
      gaps: [
        'No machine-learning or cloud reputation model: verdicts come from signed hash sets, YARA-subset rules and behavioural rules.',
        'No pre-execution blocking on macOS without an Endpoint Security system extension.',
      ],
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  async protectionStatus(m: EntityManager, tenantId: string) {
    const rows = await m.query(AV_DEVICES_SQL, [tenantId]);
    const now = Date.now();
    const items = (rows ?? []).map((r: any) => {
      const av = deviceAvRow(r, now);
      const tel = moduleState(r.module_health, 'telemetry');
      const resp = moduleState(r.module_health, 'respond');
      const protectedNow = av.installed && av.online && av.prevent?.state === 'healthy' && tel?.state === 'healthy';
      return {
        ...av,
        telemetry: tel ? { state: tel.state, detail: tel.detail ?? null } : null,
        respond: resp ? { state: resp.state, detail: resp.detail ?? null } : null,
        protection: !av.installed ? 'not_installed' : !av.online ? 'offline' : protectedNow ? 'protected' : 'degraded',
      };
    });
    const count = (p: string) => items.filter((i: any) => i.protection === p).length;
    return {
      items, total: items.length,
      summary: { protected: count('protected'), degraded: count('degraded'), offline: count('offline'), notInstalled: count('not_installed') },
      dataState: items.length ? 'LIVE' : 'NO DATA',
    };
  }

  private async postureFor(m: EntityManager, tenantId: string, rules: Record<string, string>) {
    const ids = Object.keys(rules);
    const rows = await m.query(
      `SELECT rule_id, COUNT(*) FILTER (WHERE state = 'pass')::int AS pass, COUNT(*) FILTER (WHERE state = 'fail')::int AS fail,
              COUNT(*) FILTER (WHERE state NOT IN ('pass', 'fail'))::int AS other
         FROM (SELECT DISTINCT ON (device_id, rule_id) device_id, rule_id, state FROM rule_result
                WHERE tenant_id = $1 AND rule_id = ANY ($2) ORDER BY device_id, rule_id, evaluated_at DESC) x
        GROUP BY rule_id`, [tenantId, ids]);
    return ids.map((id) => {
      const r = (rows ?? []).find((x: any) => x.rule_id === id);
      return { ruleId: id, control: rules[id], pass: num(r?.pass), fail: num(r?.fail), notEvaluated: num(r?.other),
        reported: !!r };
    });
  }

  async ransomware(m: EntityManager, tenantId: string, q: { days?: string } = {}) {
    const days = intParam(q.days, 30, 1, 90);
    const rows = await this.detections(m, tenantId, days);
    const hits = rows.filter((r) => RANSOMWARE_AGENT_RULES.includes(r.rule) || RANSOMWARE_ENGINE_RULES.includes(r.rule)
      || /ransom/i.test(String(r.rule)));
    const devices = await m.query(AV_DEVICES_SQL, [tenantId]);
    const active = (devices ?? []).filter((d: any) => d.status === 'active');
    const canaryHealthy = active.filter((d: any) => moduleState(d.module_health, 'prevent')?.state === 'healthy').length;
    const [pol] = (await m.query(
      `SELECT sections ->> 'prevent' AS prevent FROM agent_policy WHERE tenant_id = $1 AND device_group IS NULL ORDER BY version DESC LIMIT 1`,
      [tenantId])) ?? [];
    const prevent = parseJson<any>(pol?.prevent) ?? {};
    return {
      windowDays: days,
      monitoring: {
        canaries: { enabledByPolicy: prevent?.canaries?.enabled !== false, devicesMonitoring: canaryHealthy, devicesEnrolled: active.length,
          note: 'Canary files in agent-owned folders; any touch raises prevent.ransomware.canary.' },
        massModification: { windowSeconds: prevent?.mass_modification?.window ?? '30s', threshold: prevent?.mass_modification?.threshold ?? 200,
          note: 'One process modifying many distinct files in a short window raises prevent.ransomware.mass_modification (needs file telemetry).' },
        autoQuarantine: { enabled: prevent?.auto_quarantine?.enabled === true, minSeverity: prevent?.auto_quarantine?.min_severity ?? 'high' },
      },
      detections: { total: hits.length, devices: new Set(hits.map((r) => r.device_id)).size, recent: hits.slice(0, 50).map(shapeDetection) },
      posture: await this.postureFor(m, tenantId, RANSOMWARE_POSTURE_RULES),
      gaps: [
        'No posture check reads backup state, Volume Shadow Copy protection or Windows controlled folder access yet.',
        'Mass-modification detection depends on file telemetry being collected on the device.',
      ],
      dataState: active.length ? 'LIVE' : 'NO DATA',
    };
  }

  async exploitProtection(m: EntityManager, tenantId: string, q: { days?: string } = {}) {
    const days = intParam(q.days, 30, 1, 90);
    const rows = await this.detections(m, tenantId, days);
    const hits = rows.filter((r) => SCRIPT_LOLBIN_RULES.includes(r.rule) || String(r.rule).startsWith(SCRIPT_YARA_PREFIX));
    const byRule = new Map<string, { rule: string; name: string | null; technique: string | null; count: number; devices: Set<string> }>();
    for (const r of hits) {
      const e = byRule.get(r.rule) ?? { rule: r.rule, name: r.name, technique: r.mitre_technique, count: 0, devices: new Set<string>() };
      e.count++; e.devices.add(r.device_id);
      byRule.set(r.rule, e);
    }
    return {
      windowDays: days,
      scriptAndLolbin: {
        total: hits.length,
        byRule: [...byRule.values()].map((e) => ({ rule: e.rule, name: e.name, mitreTechnique: e.technique, detections: e.count, devices: e.devices.size })),
        recent: hits.slice(0, 50).map(shapeDetection),
        rules: 'R-EDR-001 Office/browser spawned an interpreter, R-EDR-002 encoded command, R-EDR-003 LOLBin fetch/execute, '
          + 'R-EDR-005 security tooling stopped, R-EDR-006 interpreter with outbound connection, R-EDR-010 interpreter in a remote session, '
          + 'and prevent YARA script-cradle rules',
      },
      attackSurfaceReduction: await this.postureFor(m, tenantId, ASR_POSTURE_RULES),
      gaps: [
        'Detection only: SecurityIQ does not block a script or LOLBin before it runs (user-mode agent, rule 5).',
        'Windows Defender attack-surface-reduction rule states are not read by a posture check yet.',
      ],
      dataState: rows.length || hits.length ? 'LIVE' : 'NO DATA',
    };
  }

  /**
   * Silence detection: an agent is the loudest tamper signal when it goes
   * quiet. Each enrolled device is checked for heartbeat age, events since
   * its last heartbeat, telemetry health, dropped events, clock skew and
   * agent_tamper events.
   */
  async sensorIntegrity(m: EntityManager, tenantId: string) {
    const offlineMin = offlineAfterMinutes();
    const rows = await m.query(
      `SELECT a.device_id, coalesce(e.hostname, a.hostname) AS hostname, a.platform, a.status, a.last_heartbeat_at,
              h.module_health, h.events_dropped, h.clock_skew_ms, h.spool_depth,
              (SELECT max(s.received_at) FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id
                  AND s.source = 'AGENT' AND s.received_at >= now() - interval '7 days') AS last_event_at,
              (SELECT COUNT(*) FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id
                  AND s.source = 'AGENT' AND s.event_type = 'agent_tamper' AND s.occurred_at >= now() - interval '7 days')::int AS tamper_7d,
              -- Lane agentctl: tamper kinds, the latest planned stop and guard state.
              (SELECT array_agg(DISTINCT s.raw_event->>'kind') FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id
                  AND s.source = 'AGENT' AND s.event_type = 'agent_tamper' AND s.occurred_at >= now() - interval '7 days') AS tamper_kinds,
              (SELECT s.raw_event FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT'
                  AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'planned_stop' AND s.occurred_at >= now() - interval '7 days'
                ORDER BY s.occurred_at DESC LIMIT 1) AS planned_stop,
              (SELECT s.raw_event FROM security_event s WHERE s.tenant_id = a.tenant_id AND s.device_id = a.device_id AND s.source = 'AGENT'
                  AND s.event_type = 'agent_health' AND s.raw_event->>'kind' = 'guard_state' AND s.occurred_at >= now() - interval '30 days'
                ORDER BY s.occurred_at DESC LIMIT 1) AS guard_state
         FROM device_agent a
         LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
         LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.status <> 'revoked'
        ORDER BY a.last_heartbeat_at ASC NULLS FIRST`, [tenantId]);
    if (this.store.backend === 'clickhouse' && (rows ?? []).length) {
      // Pipeline mode: raw telemetry is only in the event store (docs/agent/EVENT-PIPELINE.md).
      const latest = await this.store.latestByDevice({ tenantId, since: new Date(Date.now() - 7 * 86_400_000) }, m);
      for (const r of rows) {
        const t = latest.get(r.device_id);
        if (t && (!r.last_event_at || t > new Date(r.last_event_at))) r.last_event_at = t;
      }
    }
    const now = Date.now();
    const items = (rows ?? []).map((r: any) => {
      const hb = r.last_heartbeat_at ? new Date(r.last_heartbeat_at).getTime() : null;
      const ev = r.last_event_at ? new Date(r.last_event_at).getTime() : null;
      const tel = moduleState(r.module_health, 'telemetry');
      const findings: { code: string; severity: string; detail: string }[] = [];
      const planned = r.planned_stop && typeof r.planned_stop.until === 'string' && Date.parse(r.planned_stop.until) > now ? r.planned_stop : null;
      if (hb === null) findings.push({ code: 'never_reported', severity: 'high', detail: 'Enrolled but no heartbeat ever received.' });
      else if (now - hb > offlineMin * 60_000 && planned) {
        findings.push({ code: 'planned_stop', severity: 'info',
          detail: `Stopped with a ${planned.via === 'offline_code' ? 'offline code' : 'token'} (${planned.purpose ?? 'stop'}, ${planned.token_id ?? ''}) until ${planned.until}.` });
      } else if (now - hb > offlineMin * 60_000) {
        findings.push({ code: 'silent', severity: now - hb > 24 * 3600_000 ? 'high' : 'medium',
          detail: `No heartbeat for ${Math.round((now - hb) / 60_000)} minutes (threshold ${offlineMin}).` });
      }
      if (hb !== null && now - hb <= offlineMin * 60_000 && (ev === null || now - ev > 24 * 3600_000)) {
        findings.push({ code: 'heartbeat_without_events', severity: 'medium',
          detail: 'The agent sends heartbeats but no events for over 24 hours: its sensors may be stopped or filtered.' });
      }
      if (tel && tel.state !== 'healthy') findings.push({ code: 'telemetry_' + tel.state, severity: 'medium', detail: tel.detail ?? 'telemetry not healthy' });
      if (!tel && hb !== null) findings.push({ code: 'telemetry_not_reported', severity: 'low', detail: 'The heartbeat lists no telemetry module.' });
      if (num(r.events_dropped) > 0) findings.push({ code: 'events_dropped', severity: 'low', detail: `${num(r.events_dropped)} events dropped by the agent's governor.` });
      if (Math.abs(num(r.clock_skew_ms)) > 5 * 60_000) findings.push({ code: 'clock_skew', severity: 'low', detail: `Clock off by ${Math.round(num(r.clock_skew_ms) / 1000)} s.` });
      if (num(r.tamper_7d) > 0) findings.push({ code: 'tamper', severity: 'high', detail: `${num(r.tamper_7d)} agent_tamper event(s) in 7 days.` });
      for (const k of (Array.isArray(r.tamper_kinds) ? r.tamper_kinds : []).filter(Boolean).slice(0, 12)) {
        findings.push({ code: `tamper:${k}`, severity: 'high', detail: `agent_tamper ${k} in the last 7 days.` });
      }
      const off = r.guard_state?.features_off && typeof r.guard_state.features_off === 'object' ? Object.keys(r.guard_state.features_off) : [];
      if (off.length) {
        findings.push({ code: 'audit_only', severity: 'medium',
          detail: `Enforcement off (safe mode, kill switch or circuit breaker): ${off.sort().join(', ')}.` });
      }
      return {
        deviceId: r.device_id, hostname: r.hostname, platform: r.platform, lastHeartbeatAt: r.last_heartbeat_at, lastEventAt: r.last_event_at,
        telemetry: tel?.state ?? null, spoolDepth: num(r.spool_depth),
        integrity: findings.some((f) => f.severity === 'high') ? 'compromised_or_silent' : findings.length ? 'attention' : 'ok',
        findings,
      };
    });
    const count = (s: string) => items.filter((i: any) => i.integrity === s).length;
    return {
      items, total: items.length,
      summary: { ok: count('ok'), attention: count('attention'), silentOrTampered: count('compromised_or_silent'), offlineAfterMinutes: offlineMin },
      note: 'A local administrator can stop any user-mode agent; SecurityIQ makes the silence visible instead of claiming tamper-proofing.',
      dataState: items.length ? 'LIVE' : 'NO DATA',
    };
  }
}
