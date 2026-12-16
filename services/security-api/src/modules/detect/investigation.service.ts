import { BadRequestException, Injectable } from '@nestjs/common';
import { createHash } from 'crypto';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AGENT_COMMAND_CATALOGUE, AgentCommandType } from '../agent-control/wire/catalogue';
import { ASR_POSTURE_RULES } from './protection.service';
import {
  DeviceRow, intParam, moduleState, mustDevice, num, offlineAfterMinutes, parseJson, sinceParam,
} from './detect-common';
import { buildZip } from './zip';

/** Which agent module performs each command (cmd/agent/contracts_test.go). */
export const COMMAND_MODULE: Record<string, string> = {
  TERMINATE_PROCESS: 'respond', BLOCK_PROCESS: 'respond', QUARANTINE_FILE: 'respond', BLOCK_HASH: 'respond',
  ISOLATE_ENDPOINT: 'respond', UNBLOCK_PROCESS: 'respond', RESTORE_FILE: 'respond', UNBLOCK_HASH: 'respond',
  RELEASE_ISOLATION: 'respond', SCAN_PATH: 'prevent', SCAN_DEVICE: 'prevent', INSTALL_PATCHES: 'patch',
  INSTALL_SOFTWARE: 'software', UNINSTALL_SOFTWARE: 'software', RUN_APPROVED_QUERY: 'collect', COLLECT_ARTEFACT: 'collect',
  REFRESH_POLICY: 'agent', APPLY_DNS_FILTER: 'webfilter', REMOVE_DNS_FILTER: 'webfilter',
  APPLY_DEVICE_CONTROL: 'devicecontrol', REMOVE_DEVICE_CONTROL: 'devicecontrol', ALLOW_DEVICE_TEMPORARILY: 'devicecontrol',
  REVOKE_DEVICE_EXCEPTION: 'devicecontrol', APPLY_CONFIG_BASELINE: 'config', REVERT_CONFIG: 'config',
  APPLY_FIREWALL_POLICY: 'firewall', REMOVE_FIREWALL_POLICY: 'firewall', START_ASSIST_SESSION: 'assist', END_ASSIST_SESSION: 'assist',
};
/** Modules a fully protected device runs. */
export const EXPECTED_MODULES = ['telemetry', 'prevent', 'respond', 'collect', 'inventory', 'posture', 'patch'];
const OPTIONAL_MODULES = ['software', 'webfilter', 'access', 'devicecontrol', 'config', 'firewall', 'experience'];
const NETWORK_TYPES = ['network_connect', 'network_listen', 'dns_query', 'firewall_block', 'web_block', 'access_connection'];
const PERSISTENCE_RUN_KEY = /\\(Run|RunOnce|RunServices|Winlogon|Image File Execution Options|Services)\\/i;
const PERSISTENCE_PATH = /(\\Start Menu\\Programs\\Startup\\|\/etc\/cron|\/var\/spool\/cron|\/etc\/systemd\/system\/|LaunchAgents\/|LaunchDaemons\/|\/\.config\/autostart\/|\/etc\/init\.d\/|\/etc\/rc\.local)/i;
const PERSISTENCE_TABLES = ['startup_items', 'scheduled_tasks', 'services', 'kernel_modules', 'browser_extensions'];
export const EXPORT_MAX_EVENTS = 20000;
export const EXPORT_MAX_BYTES = 25 * 1024 * 1024;

const EVENT_COLUMNS = `event_key, event_type, severity, occurred_at, received_at, user_name, host(source_ip) AS source_ip,
  host(destination_ip) AS destination_ip, source_port, destination_port, process_name, process_path, command_line, file_path, file_hash,
  rule_id, rule_description, mitre_technique, mitre_tactic, registry_key, registry_value, response_status,
  metadata -> 'agent' ->> 'module' AS module, metadata -> 'agent' -> 'process' AS process, metadata -> 'agent' -> 'network' AS network, raw_event`;

function shapeEvent(r: any) {
  return {
    eventKey: r.event_key, type: r.event_type, severity: r.severity, at: r.occurred_at, module: r.module ?? null,
    user: r.user_name, process: r.process_name ? { name: r.process_name, path: r.process_path, commandLine: r.command_line,
      pid: parseJson<any>(r.process)?.pid ?? null, ppid: parseJson<any>(r.process)?.ppid ?? null } : null,
    file: r.file_path ? { path: r.file_path, sha256: r.file_hash } : null,
    network: r.destination_ip || r.source_ip || parseJson<any>(r.network)?.domain ? {
      sourceIp: r.source_ip, sourcePort: r.source_port, destinationIp: r.destination_ip, destinationPort: r.destination_port,
      domain: parseJson<any>(r.network)?.domain ?? null, protocol: parseJson<any>(r.network)?.protocol ?? null,
      direction: parseJson<any>(r.network)?.direction ?? null } : null,
    registry: r.registry_key ? { key: r.registry_key, value: r.registry_value } : null,
    rule: r.rule_id ? { id: r.rule_id, description: r.rule_description, mitreTechnique: r.mitre_technique, mitreTactic: r.mitre_tactic } : null,
    responseStatus: r.response_status, raw: parseJson(r.raw_event),
  };
}

/**
 * Device investigation views (decision 15): every answer is about one
 * enrolled device and reads its SecurityIQ agent's events, commands, posture
 * and the server's detections over them. Bounded by `limit` and `since`.
 */
@Injectable()
export class InvestigationService {
  constructor(private readonly audit: AuditService) {}

  private async events(m: EntityManager, tenantId: string, deviceId: string, q: any, types?: string[], defHours = 24 * 7) {
    const limit = intParam(q?.limit, 200, 1, 500);
    const params: unknown[] = [tenantId, deviceId, sinceParam(q?.since, defHours), limit];
    let filter = '';
    const typeList = types ?? (typeof q?.type === 'string' && q.type ? q.type.split(',').slice(0, 20) : null);
    if (typeList) {
      if (typeList.some((t: string) => !/^[a-z_]{1,40}$/.test(t))) throw new BadRequestException('type: comma-separated event types.');
      params.push(typeList); filter = `AND event_type = ANY ($${params.length})`;
    }
    const rows = await m.query(
      `SELECT ${EVENT_COLUMNS} FROM security_event
        WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND occurred_at >= $3 ${filter}
        ORDER BY occurred_at DESC LIMIT $4`, params);
    return rows ?? [];
  }

  async eventsView(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const rows = await this.events(m, tenantId, d.device_id, q);
    return { deviceId: d.device_id, items: rows.map(shapeEvent), total: rows.length, dataState: rows.length ? 'LIVE' : 'NO DATA' };
  }

  async detections(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 30);
    const agent = await this.events(m, tenantId, d.device_id, { ...q, since: since.toISOString() }, ['detection'], 24 * 30);
    const engine = await m.query(
      `SELECT detection_key, rule_id, name, severity, mitre_technique, mitre_tactic, confidence, explanation, status, detected_at, evidence
         FROM detection WHERE tenant_id = $1 AND device_id = $2 AND detected_at >= $3 ORDER BY detected_at DESC LIMIT 200`,
      [tenantId, d.device_id, since]);
    const alerts = await m.query(
      `SELECT alert_key, title, severity, status, mitre_technique, first_seen_at, last_seen_at, detection_id, risk_case_id
         FROM alert WHERE tenant_id = $1 AND device_id = $2 AND last_seen_at >= $3 ORDER BY last_seen_at DESC LIMIT 200`,
      [tenantId, d.device_id, since]);
    const items = [
      ...agent.map((r: any) => ({ origin: 'agent', detectionKey: r.event_key, at: r.occurred_at, severity: r.severity,
        rule: r.rule_id, name: r.rule_description, mitreTechnique: r.mitre_technique, module: r.module,
        file: r.file_path ? { path: r.file_path, sha256: r.file_hash } : null, process: r.process_name ?? null,
        responseStatus: r.response_status })),
      ...(engine ?? []).map((r: any) => ({ origin: 'engine', detectionKey: r.detection_key, at: r.detected_at, severity: r.severity,
        rule: r.rule_id, name: r.name, mitreTechnique: r.mitre_technique, confidence: Number(r.confidence), status: r.status,
        explanation: r.explanation })),
    ].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
    return { deviceId: d.device_id, items, total: items.length,
      correlatedAlerts: (alerts ?? []).map((a: any) => ({ alertKey: a.alert_key, title: a.title, severity: a.severity, status: a.status,
        mitreTechnique: a.mitre_technique, firstSeenAt: a.first_seen_at, lastSeenAt: a.last_seen_at })),
      dataState: items.length ? 'LIVE' : 'NO DATA' };
  }

  async iocs(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 30);
    const [obs] = (await m.query(
      `SELECT array(SELECT DISTINCT file_hash FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT'
                      AND occurred_at >= $3 AND file_hash IS NOT NULL LIMIT 2000) AS hashes,
              array(SELECT DISTINCT host(destination_ip) FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT'
                      AND occurred_at >= $3 AND destination_ip IS NOT NULL LIMIT 2000) AS ips,
              array(SELECT DISTINCT lower(metadata -> 'agent' -> 'network' ->> 'domain') FROM security_event
                     WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND occurred_at >= $3
                       AND metadata -> 'agent' -> 'network' ->> 'domain' IS NOT NULL LIMIT 2000) AS domains`,
      [tenantId, d.device_id, since])) ?? [{}];
    const values = [...(obs?.hashes ?? []), ...(obs?.ips ?? []), ...(obs?.domains ?? [])].filter(Boolean);
    const matches = values.length ? await m.query(
      `SELECT ioc_type, value, source, severity, confidence, malware, threat_actor, description, last_seen
         FROM ioc WHERE tenant_id = $1 AND active = true AND (expires_at IS NULL OR expires_at > now()) AND lower(value) = ANY ($2)`,
      [tenantId, values.map((v: string) => String(v).toLowerCase())]) : [];
    const hashHits = await m.query(
      `SELECT event_key, occurred_at, file_path, file_hash, rule_id, severity FROM security_event
        WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type = 'detection' AND occurred_at >= $3
          AND raw_event -> 'findings' @> '[{"source": "hash"}]' ORDER BY occurred_at DESC LIMIT 200`, [tenantId, d.device_id, since]);
    return {
      deviceId: d.device_id,
      observed: { hashes: (obs?.hashes ?? []).length, ips: (obs?.ips ?? []).length, domains: (obs?.domains ?? []).length },
      threatIntelMatches: (matches ?? []).map((r: any) => ({ type: r.ioc_type, value: r.value, source: r.source, severity: r.severity,
        confidence: r.confidence === null ? null : Number(r.confidence), malware: r.malware, threatActor: r.threat_actor, description: r.description })),
      hashSetMatches: (hashHits ?? []).map((r: any) => ({ detectionKey: r.event_key, at: r.occurred_at, path: r.file_path, sha256: r.file_hash,
        rule: r.rule_id, severity: r.severity })),
      note: 'Observed indicators are the hashes, addresses and domains in this device\'s SecurityIQ events, matched against the tenant\'s '
        + 'threat-intelligence indicators and the signed hash sets the agent enforces.',
      dataState: values.length ? 'LIVE' : 'NO DATA',
    };
  }

  async malware(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 30);
    const rows = await m.query(
      `SELECT event_key, event_type, occurred_at, severity, file_path, file_hash, rule_id, raw_event ->> 'verdict' AS verdict,
              raw_event ->> 'trigger' AS trigger, raw_event -> 'auto_quarantine' ->> 'status' AS auto_quarantine,
              metadata -> 'agent' ->> 'command_id' AS command_id
         FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type IN ('scan_result', 'detection')
          AND metadata -> 'agent' ->> 'module' = 'prevent' AND coalesce(raw_event ->> 'summary', 'false') <> 'true' AND occurred_at >= $3
        ORDER BY occurred_at DESC LIMIT $4`, [tenantId, d.device_id, since, intParam(q?.limit, 200, 1, 500)]);
    const quarantines = await m.query(
      `SELECT outcome, quarantine_id, file_path, file_hash, detection, detection_severity, error, occurred_at
         FROM agent_auto_quarantine WHERE tenant_id = $1 AND device_id = $2 AND occurred_at >= $3 ORDER BY occurred_at DESC LIMIT 200`,
      [tenantId, d.device_id, since]);
    return {
      deviceId: d.device_id,
      verdicts: (rows ?? []).map((r: any) => ({ eventKey: r.event_key, type: r.event_type, at: r.occurred_at, severity: r.severity,
        path: r.file_path, sha256: r.file_hash, rule: r.rule_id, verdict: r.verdict ?? (r.event_type === 'detection' ? 'malicious' : null),
        trigger: r.trigger, commandId: r.command_id, autoQuarantine: r.auto_quarantine })),
      quarantines: (quarantines ?? []).map((r: any) => ({ outcome: r.outcome, quarantineId: r.quarantine_id, path: r.file_path,
        sha256: r.file_hash, detection: r.detection, severity: r.detection_severity, error: r.error, at: r.occurred_at })),
      dataState: (rows ?? []).length || (quarantines ?? []).length ? 'LIVE' : 'NO DATA',
    };
  }

  async mitre(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 90);
    const rows = await m.query(
      `WITH t AS (
         SELECT mitre_technique AS technique, mitre_tactic AS tactic, occurred_at AS at, 'agent' AS origin FROM security_event
          WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND mitre_technique IS NOT NULL AND occurred_at >= $3
         UNION ALL
         SELECT mitre_technique, mitre_tactic, detected_at, 'engine' FROM detection
          WHERE tenant_id = $1 AND device_id = $2 AND mitre_technique IS NOT NULL AND detected_at >= $3)
       SELECT t.technique, max(t.tactic) AS tactic, COUNT(*)::int AS hits, min(t.at) AS first_seen, max(t.at) AS last_seen,
              array_agg(DISTINCT t.origin) AS origins, mt.name, mt.tactic_name
         FROM t LEFT JOIN mitre_technique mt ON mt.technique_id = t.technique
        GROUP BY t.technique, mt.name, mt.tactic_name ORDER BY hits DESC`, [tenantId, d.device_id, since]);
    return {
      deviceId: d.device_id,
      techniques: (rows ?? []).map((r: any) => ({ techniqueId: r.technique, name: r.name ?? null, tactic: r.tactic_name ?? r.tactic ?? null,
        hits: r.hits, firstSeen: r.first_seen, lastSeen: r.last_seen, origins: r.origins })),
      note: 'Only detections whose rule carries an ATT&CK technique are mapped; none are inferred.',
      dataState: (rows ?? []).length ? 'LIVE' : 'NO DATA',
    };
  }

  async network(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const rows = await this.events(m, tenantId, d.device_id, q, NETWORK_TYPES, 24);
    const remotes = new Map<string, any>();
    const domains = new Map<string, any>();
    for (const r of rows) {
      const net = parseJson<any>(r.network) ?? {};
      if (r.destination_ip) {
        const k = `${r.destination_ip}:${r.destination_port ?? ''}`;
        const e = remotes.get(k) ?? { address: r.destination_ip, port: r.destination_port, protocol: net.protocol ?? null, count: 0,
          processes: new Set<string>(), lastSeen: r.occurred_at, blocked: 0 };
        e.count++; if (r.process_name) e.processes.add(r.process_name);
        if (['blocked'].includes(r.response_status)) e.blocked++;
        remotes.set(k, e);
      }
      if (net.domain) {
        const e = domains.get(net.domain) ?? { domain: net.domain, count: 0, blocked: 0, lastSeen: r.occurred_at };
        e.count++; if (r.response_status === 'blocked') e.blocked++;
        domains.set(net.domain, e);
      }
    }
    return {
      deviceId: d.device_id,
      remotes: [...remotes.values()].sort((a, b) => b.count - a.count).slice(0, 200).map((e) => ({ ...e, processes: [...e.processes] })),
      domains: [...domains.values()].sort((a, b) => b.count - a.count).slice(0, 200),
      listening: rows.filter((r: any) => r.event_type === 'network_listen').slice(0, 100).map(shapeEvent),
      events: rows.slice(0, 200).map(shapeEvent),
      dataState: rows.length ? 'LIVE' : 'NO DATA',
    };
  }

  async persistence(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 30);
    const ev = await m.query(
      `SELECT ${EVENT_COLUMNS} FROM security_event
        WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND occurred_at >= $3
          AND event_type IN ('registry_set', 'file_create', 'file_rename', 'fim_change', 'file_modify')
        ORDER BY occurred_at DESC LIMIT 5000`, [tenantId, d.device_id, since]);
    const mechanisms = (ev ?? []).filter((r: any) => (r.registry_key && PERSISTENCE_RUN_KEY.test(r.registry_key))
      || (r.file_path && PERSISTENCE_PATH.test(r.file_path))).slice(0, 200).map(shapeEvent);
    const engine = await m.query(
      `SELECT detection_key, name, severity, detected_at, evidence FROM detection
        WHERE tenant_id = $1 AND device_id = $2 AND rule_id = 'R-EDR-008' AND detected_at >= $3 ORDER BY detected_at DESC LIMIT 100`,
      [tenantId, d.device_id, since]);
    const changes = await m.query(
      `SELECT change_type, field_name, prior_state, current_state, first_observed_at FROM change_event
        WHERE tenant_id = $1 AND subject_type = 'endpoint' AND subject_id = $2 AND first_observed_at >= $3
          AND split_part(field_name, ':', 1) = ANY ($4) ORDER BY first_observed_at DESC LIMIT 200`,
      [tenantId, d.device_id, since, PERSISTENCE_TABLES]);
    return {
      deviceId: d.device_id,
      telemetry: mechanisms,
      detections: (engine ?? []).map((r: any) => ({ detectionKey: r.detection_key, name: r.name, severity: r.severity, at: r.detected_at, evidence: r.evidence })),
      inventoryChanges: (changes ?? []).map((r: any) => ({ change: r.change_type, item: r.field_name, before: r.prior_state, after: r.current_state,
        at: r.first_observed_at })),
      note: 'Autostart registry keys and startup, cron, systemd and launchd paths from telemetry; R-EDR-008 detections; '
        + 'and changes the agent reported in startup items, scheduled tasks, services, kernel modules and browser extensions.',
      dataState: mechanisms.length || (engine ?? []).length || (changes ?? []).length ? 'LIVE' : 'NO DATA',
    };
  }

  async processes(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const rows = await this.events(m, tenantId, d.device_id, { ...q, limit: '500' }, ['process_start', 'process_exit'], 24);
    const byKey = new Map<string, any>();
    for (const r of [...rows].reverse()) {
      const p = parseJson<any>(r.process) ?? {};
      const key = `${p.pid ?? ''}|${r.process_path ?? r.process_name}`;
      const e = byKey.get(key) ?? { pid: p.pid ?? null, ppid: p.ppid ?? null, name: r.process_name, path: r.process_path,
        commandLine: r.command_line, user: r.user_name, sha256: r.file_hash, parent: p.parent_name ?? null, signer: p.signer ?? null,
        startedAt: null, exitedAt: null };
      if (r.event_type === 'process_start') e.startedAt = r.occurred_at;
      else e.exitedAt = r.occurred_at;
      byKey.set(key, e);
    }
    const list = [...byKey.values()];
    const snapshot = await m.query(
      `SELECT pid, ppid, name, path, cmdline, user_name, parent_name, last_observed_at FROM process_event
        WHERE tenant_id = $1 AND device_id = $2 ORDER BY last_observed_at DESC LIMIT 500`, [tenantId, d.device_id]);
    return {
      deviceId: d.device_id,
      running: list.filter((p) => !p.exitedAt).slice(0, 300),
      exited: list.filter((p) => p.exitedAt).slice(0, 200),
      postureSnapshot: (snapshot ?? []).map((r: any) => ({ pid: r.pid, ppid: r.ppid, name: r.name, path: r.path, commandLine: r.cmdline,
        user: r.user_name, parent: r.parent_name, observedAt: r.last_observed_at })),
      note: '"running" is processes the agent reported starting in the window and not exiting; a process started before the window '
        + 'appears only in the posture snapshot. For a live list run the approved query "processes".',
      dataState: list.length || (snapshot ?? []).length ? 'LIVE' : 'NO DATA',
    };
  }

  async users(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const rows = await this.events(m, tenantId, d.device_id, q, ['logon', 'logoff'], 24 * 30);
    const users = new Map<string, any>();
    for (const r of rows) {
      const raw = parseJson<any>(r.raw_event) ?? {};
      const u = r.user_name ?? '(unknown)';
      const e = users.get(u) ?? { user: u, logons: 0, failures: 0, logoffs: 0, lastLogon: null, lastFailure: null, sources: new Set<string>() };
      if (r.event_type === 'logoff') e.logoffs++;
      else if (raw.outcome === 'failure') { e.failures++; e.lastFailure ??= r.occurred_at; }
      else { e.logons++; e.lastLogon ??= r.occurred_at; }
      if (r.source_ip) e.sources.add(r.source_ip);
      users.set(u, e);
    }
    const sessions = await m.query(
      `SELECT user_name, tty, session_type, remote_host, last_observed_at FROM session_event
        WHERE tenant_id = $1 AND device_id = $2 ORDER BY last_observed_at DESC LIMIT 100`, [tenantId, d.device_id]);
    return {
      deviceId: d.device_id,
      users: [...users.values()].map((e) => ({ ...e, sources: [...e.sources] })),
      authentication: rows.slice(0, 200).map((r: any) => ({ at: r.occurred_at, type: r.event_type, user: r.user_name,
        outcome: parseJson<any>(r.raw_event)?.outcome ?? null, sourceIp: r.source_ip, logonType: parseJson<any>(r.raw_event)?.logon_type ?? null })),
      sessions: (sessions ?? []).map((s: any) => ({ user: s.user_name, tty: s.tty, type: s.session_type, remoteHost: s.remote_host, lastSeen: s.last_observed_at })),
      dataState: rows.length || (sessions ?? []).length ? 'LIVE' : 'NO DATA',
    };
  }

  async timeline(m: EntityManager, tenantId: string, deviceId: string, q: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24);
    const limit = intParam(q?.limit, 300, 1, 500);
    const events = await this.events(m, tenantId, d.device_id, { since: since.toISOString(), limit: String(limit) });
    const [engine, alerts, commands, actions] = await Promise.all([
      m.query(`SELECT detection_key, name, severity, detected_at FROM detection WHERE tenant_id = $1 AND device_id = $2 AND detected_at >= $3
                ORDER BY detected_at DESC LIMIT 100`, [tenantId, d.device_id, since]),
      m.query(`SELECT alert_key, title, severity, status, first_seen_at FROM alert WHERE tenant_id = $1 AND device_id = $2 AND first_seen_at >= $3
                ORDER BY first_seen_at DESC LIMIT 100`, [tenantId, d.device_id, since]),
      m.query(`SELECT id, type, status, issued_by, issued_at, result ->> 'detail' AS detail FROM agent_command
                WHERE tenant_id = $1 AND device_id = $2 AND issued_at >= $3 ORDER BY issued_at DESC LIMIT 100`, [tenantId, d.device_id, since]),
      m.query(`SELECT action_key, action_type, status, requested_by, requested_at FROM response_action
                WHERE tenant_id = $1 AND target_id = $2 AND requested_at >= $3 ORDER BY requested_at DESC LIMIT 100`, [tenantId, d.device_id, since]),
    ]);
    const items = [
      ...events.map((r: any) => ({ at: r.occurred_at, kind: 'event', type: r.event_type, severity: r.severity, ref: r.event_key,
        summary: summarise(r) })),
      ...(engine ?? []).map((r: any) => ({ at: r.detected_at, kind: 'detection', type: 'engine_detection', severity: r.severity, ref: r.detection_key, summary: r.name })),
      ...(alerts ?? []).map((r: any) => ({ at: r.first_seen_at, kind: 'alert', type: 'alert', severity: r.severity, ref: r.alert_key, summary: `${r.title} (${r.status})` })),
      ...(commands ?? []).map((r: any) => ({ at: r.issued_at, kind: 'command', type: r.type, severity: 'info', ref: r.id,
        summary: `${r.type} by ${r.issued_by}: ${r.status}${r.detail ? ` — ${String(r.detail).slice(0, 160)}` : ''}` })),
      ...(actions ?? []).map((r: any) => ({ at: r.requested_at, kind: 'response', type: r.action_type, severity: 'info', ref: r.action_key,
        summary: `${r.action_type} requested by ${r.requested_by}: ${r.status}` })),
    ].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime()).slice(0, limit);
    return { deviceId: d.device_id, since, items, total: items.length, dataState: items.length ? 'LIVE' : 'NO DATA' };
  }

  async responseCapabilities(m: EntityManager, tenantId: string, deviceId: string) {
    const d = await mustDevice(m, tenantId, deviceId);
    const [hb] = (await m.query(`SELECT module_health, supported_commands, received_at FROM agent_heartbeat WHERE tenant_id = $1 AND device_id = $2`,
      [tenantId, d.device_id])) ?? [];
    const supported: string[] | null = hb?.supported_commands ?? null;
    const online = isOnline(d);
    const items = (Object.keys(AGENT_COMMAND_CATALOGUE) as AgentCommandType[]).map((type) => {
      const spec = AGENT_COMMAND_CATALOGUE[type];
      const module = COMMAND_MODULE[type] ?? null;
      const health = module === 'agent' ? { state: 'healthy' } : module ? moduleState(hb?.module_health, module) : null;
      const advertised = supported ? supported.includes(type) : null;
      const reasons: string[] = [];
      if (d.status !== 'active') reasons.push(`agent is ${d.status}`);
      if (!online) reasons.push('agent is offline');
      if (advertised === false) reasons.push('the agent does not advertise this command (version or platform)');
      if (module && module !== 'agent' && !health) reasons.push(`module ${module} not reported`);
      else if (health && health.state !== 'healthy') reasons.push(`module ${module} is ${health.state}`);
      return { type, module, needsApproval: spec.needsApproval, reversible: spec.reversible, advertised,
        moduleState: health?.state ?? null, enforceable: reasons.length === 0, reasons };
    });
    return { deviceId: d.device_id, platform: d.platform, online, heartbeatAt: hb?.received_at ?? null, items,
      note: 'Enforceable means a signed command would reach a healthy module that advertises it. Approval-needing actions still go through '
        + 'POST /api/v1/response/actions and the eight decision gates.' };
  }

  async coverage(m: EntityManager, tenantId: string, deviceId: string) {
    const d = await mustDevice(m, tenantId, deviceId);
    const [hb] = (await m.query(`SELECT module_health, modules, agent_version, received_at FROM agent_heartbeat WHERE tenant_id = $1 AND device_id = $2`,
      [tenantId, d.device_id])) ?? [];
    const health = parseJson<any[]>(hb?.module_health) ?? [];
    const row = (name: string, expected: boolean) => {
      const h = health.find((x: any) => x?.module === name);
      return { module: name, expected, reported: !!h, state: h?.state ?? 'not_reported', detail: h?.detail ?? null, since: h?.since ?? null };
    };
    const items = [...EXPECTED_MODULES.map((n) => row(n, true)), ...OPTIONAL_MODULES.map((n) => row(n, false))];
    const expected = items.filter((i) => i.expected);
    const healthy = expected.filter((i) => i.state === 'healthy').length;
    return { deviceId: d.device_id, agentVersion: hb?.agent_version ?? d.agent_version, heartbeatAt: hb?.received_at ?? null, online: isOnline(d),
      coverage: { healthy, expected: expected.length, percent: Math.round((healthy / expected.length) * 100) }, modules: items,
      dataState: hb ? 'LIVE' : 'NO DATA' };
  }

  async posture(m: EntityManager, tenantId: string, deviceId: string) {
    const d = await mustDevice(m, tenantId, deviceId);
    const rules = await m.query(
      `SELECT DISTINCT ON (rule_id) rule_id, name, severity, domain, state, reason, actionable, evaluated_at FROM rule_result
        WHERE tenant_id = $1 AND device_id = $2 ORDER BY rule_id, evaluated_at DESC`, [tenantId, d.device_id]);
    const [patch] = (await m.query(
      `SELECT occurred_at, raw_event FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT'
          AND event_type = 'patch_status' AND raw_event ->> 'kind' = 'assessment' ORDER BY occurred_at DESC LIMIT 1`,
      [tenantId, d.device_id])) ?? [];
    const list = rules ?? [];
    const count = (s: string) => list.filter((r: any) => r.state === s).length;
    const p = parseJson<any>(patch?.raw_event);
    return {
      deviceId: d.device_id,
      security: { total: list.length, pass: count('pass'), fail: count('fail'), error: count('error'), notApplicable: count('not_applicable'),
        failing: list.filter((r: any) => r.state === 'fail').map((r: any) => ({ ruleId: r.rule_id, name: r.name, severity: r.severity,
          reason: r.reason, actionable: r.actionable, evaluatedAt: r.evaluated_at, attackSurface: !!ASR_POSTURE_RULES[r.rule_id] })) },
      patch: p ? { assessedAt: patch.occurred_at, missingTotal: num(p.missing_total), missingSecurity: num(p.missing_security ?? p.security),
        rebootRequired: p.reboot_required === true, raw: p } : null,
      dataState: list.length || p ? 'LIVE' : 'NO DATA',
    };
  }

  async risk(m: EntityManager, tenantId: string, deviceId: string) {
    const d = await mustDevice(m, tenantId, deviceId);
    const [c] = (await m.query(
      `SELECT case_key, title, inherent_score, residual_score, identity_confidence, band, priority, status, score_breakdown, updated_at
         FROM risk_case WHERE tenant_id = $1 AND subject_id = $2 ORDER BY updated_at DESC LIMIT 1`, [tenantId, d.device_id])) ?? [];
    const [counts] = (await m.query(
      `SELECT (SELECT COUNT(*) FROM detection WHERE tenant_id = $1 AND device_id = $2 AND status NOT IN ('resolved', 'false_positive', 'suppressed'))::int AS open_detections,
              (SELECT COUNT(*) FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND event_type = 'detection'
                  AND occurred_at >= now() - interval '7 days')::int AS agent_detections_7d,
              (SELECT COUNT(*) FROM (SELECT DISTINCT ON (rule_id) state FROM rule_result WHERE tenant_id = $1 AND device_id = $2
                  ORDER BY rule_id, evaluated_at DESC) x WHERE state = 'fail')::int AS failing_rules`, [tenantId, d.device_id])) ?? [{}];
    return {
      deviceId: d.device_id,
      assessed: !!c,
      score: c ? { caseKey: c.case_key, inherent: Number(c.inherent_score), residual: Number(c.residual_score), band: c.band,
        priority: c.priority, status: c.status, identityConfidence: c.identity_confidence === null ? null : Number(c.identity_confidence),
        breakdown: parseJson(c.score_breakdown), updatedAt: c.updated_at } : null,
      drivers: { openEngineDetections: num(counts?.open_detections), agentDetections7d: num(counts?.agent_detections_7d),
        failingPostureRules: num(counts?.failing_rules) },
      note: c ? null : 'Not assessed yet: POST /api/v1/risk/assess/:deviceId computes the score from this device\'s agent data.',
    };
  }

  /** ZIP of the device's SecurityIQ events and evidence; size-limited and audited. */
  async export(m: EntityManager, tenantId: string, actor: string, deviceId: string, q: any): Promise<{ name: string; zip: Buffer; manifest: any }> {
    const d = await mustDevice(m, tenantId, deviceId);
    const since = sinceParam(q?.since, 24 * 7);
    const events = await m.query(
      `SELECT ${EVENT_COLUMNS} FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND source = 'AGENT' AND occurred_at >= $3
        ORDER BY occurred_at DESC LIMIT $4`, [tenantId, d.device_id, since, EXPORT_MAX_EVENTS + 1]);
    const truncated = (events ?? []).length > EXPORT_MAX_EVENTS;
    const evList = (events ?? []).slice(0, EXPORT_MAX_EVENTS);
    const [detections, commands, artefacts, quarantines, rules] = await Promise.all([
      m.query(`SELECT detection_key, rule_id, name, severity, mitre_technique, detected_at, explanation, evidence FROM detection
                WHERE tenant_id = $1 AND device_id = $2 AND detected_at >= $3 ORDER BY detected_at DESC LIMIT 2000`, [tenantId, d.device_id, since]),
      m.query(`SELECT id, type, params, status, issued_by, issued_at, finished_at, result FROM agent_command
                WHERE tenant_id = $1 AND device_id = $2 AND issued_at >= $3 ORDER BY issued_at DESC LIMIT 2000`, [tenantId, d.device_id, since]),
      m.query(`SELECT * FROM agent_artefact_upload WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC LIMIT 200`,
        [tenantId, d.device_id]).catch(() => []),
      m.query(`SELECT * FROM agent_auto_quarantine WHERE tenant_id = $1 AND device_id = $2 AND occurred_at >= $3 ORDER BY occurred_at DESC LIMIT 2000`,
        [tenantId, d.device_id, since]),
      m.query(`SELECT DISTINCT ON (rule_id) rule_id, name, state, reason, evaluated_at FROM rule_result WHERE tenant_id = $1 AND device_id = $2
                ORDER BY rule_id, evaluated_at DESC`, [tenantId, d.device_id]),
    ]);
    const files: { name: string; data: Buffer }[] = [];
    const add = (name: string, value: unknown, ndjson = false) => {
      const text = ndjson ? (value as any[]).map((v) => JSON.stringify(v)).join('\n') + '\n' : JSON.stringify(value, null, 2);
      files.push({ name, data: Buffer.from(text, 'utf8') });
    };
    add('device.json', { deviceId: d.device_id, hostname: d.hostname, platform: d.platform, status: d.status, agentVersion: d.agent_version,
      deviceGroup: d.device_group, lastHeartbeatAt: d.last_heartbeat_at, enrolledAt: d.enrolled_at });
    add('events.ndjson', evList.map(shapeEvent), true);
    add('detections.json', detections ?? []);
    add('commands.json', commands ?? []);
    add('artefacts.json', (artefacts ?? []).map((a: any) => ({ ...a, storage_key: undefined })));
    add('quarantines.json', quarantines ?? []);
    add('posture.json', rules ?? []);
    const total = files.reduce((n, f) => n + f.data.length, 0);
    if (total > EXPORT_MAX_BYTES) {
      throw new BadRequestException(`The export would be ${total} bytes, over the ${EXPORT_MAX_BYTES}-byte limit; use a later "since".`);
    }
    const manifest = {
      format: 'securityiq.device-export/v1', deviceId: d.device_id, exportedBy: actor, exportedAt: new Date().toISOString(),
      since: since.toISOString(), events: evList.length, eventsTruncated: truncated, maxEvents: EXPORT_MAX_EVENTS,
      files: files.map((f) => ({ name: f.name, bytes: f.data.length, sha256: createHash('sha256').update(f.data).digest('hex') })),
      note: 'Artefact bundles are listed, not included: download each with GET /api/v1/agent-control/admin/artefacts/:ref.',
    };
    files.push({ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') });
    const zip = buildZip(files);
    await this.audit.append(m, { tenantId, actor, action: 'detect.device_export', targetType: 'endpoint', targetId: d.device_id,
      payload: { since: manifest.since, events: manifest.events, truncated, bytes: zip.length,
        sha256: createHash('sha256').update(zip).digest('hex') } });
    const safe = d.device_id.replace(/[^A-Za-z0-9._-]/g, '_');
    return { name: `securityiq-${safe}-${new Date().toISOString().slice(0, 10)}.zip`, zip, manifest };
  }
}

function isOnline(d: DeviceRow): boolean {
  const hb = d.last_heartbeat_at ? new Date(d.last_heartbeat_at).getTime() : null;
  return d.status === 'active' && hb !== null && Date.now() - hb <= offlineAfterMinutes() * 60_000;
}

function summarise(r: any): string {
  switch (r.event_type) {
    case 'process_start': case 'process_exit': return `${r.process_name ?? '?'}${r.command_line ? `: ${String(r.command_line).slice(0, 160)}` : ''}`;
    case 'network_connect': case 'network_listen': return `${r.process_name ?? '?'} ${r.destination_ip ?? ''}:${r.destination_port ?? ''}`;
    case 'dns_query': return `${parseJson<any>(r.network)?.domain ?? ''}`;
    case 'logon': case 'logoff': return `${r.user_name ?? '?'} ${parseJson<any>(r.raw_event)?.outcome ?? ''}`;
    case 'detection': case 'scan_result': return `${r.rule_id ?? ''} ${r.file_path ?? r.process_name ?? ''}`.trim();
    default: return r.file_path ?? r.registry_key ?? r.rule_id ?? r.process_name ?? r.event_type;
  }
}
