import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AttackGraphService } from './attack-graph.service';
import { deviceId as checkDevice, intIn, num } from './util';

/**
 * Security overview: one view across the domains SecurityIQ runs, the
 * Falcon feature map with live status, unified endpoint risk and pipeline
 * traces. Every number comes from SecurityIQ tables; a domain with no data
 * says so. docs/agent/scope/soc.md.
 */

/** Falcon features and the SecurityIQ capability that replaces each. `modules` are agent modules whose health proves it is running. */
export const FEATURE_MAP: Array<{ falcon: string; securityiq: string; modules: string[]; evidence: string; limits?: string }> = [
  { falcon: 'Falcon Insight (EDR)', securityiq: 'Agent telemetry, detections, alerts, incidents, hunt', modules: ['telemetry'], evidence: 'process, file, network and logon events' },
  { falcon: 'Falcon Prevent (NGAV)', securityiq: 'prevent: signed hash sets, YARA subset, archive scanning, automatic quarantine', modules: ['prevent'], evidence: 'scan_result and detection events',
    limits: 'No machine-learning model; no pre-execution block on macOS without an Endpoint Security extension.' },
  { falcon: 'Real Time Response', securityiq: 'respond: signed, approved commands (isolate, kill, quarantine, collect)', modules: ['respond'], evidence: 'response_action events' },
  { falcon: 'Falcon Discover', securityiq: 'inventory and collect: software, hardware and scheduled typed queries', modules: ['inventory', 'collect'], evidence: 'inventory_snapshot and inventory_change events' },
  { falcon: 'Falcon Spotlight', securityiq: 'Agent CVE matching and the network scanner', modules: ['inventory'], evidence: 'vuln_finding rows' },
  { falcon: 'Falcon Intelligence', securityiq: 'In-house indicator store: feeds, signed bundles, manual indicators, campaigns, actors, TLP', modules: [], evidence: 'ti_indicator rows and ti_match matches',
    limits: 'No analyst-written intelligence reports; matching is on the server.' },
  { falcon: 'IOC management and retro-hunt', securityiq: 'Live IOC matching on every agent event and file-hash retro-hunts', modules: ['telemetry'], evidence: 'ti_match rows' },
  { falcon: 'Falcon Firewall Management', securityiq: 'firewall module and Host Firewall console', modules: ['firewall'], evidence: 'firewall_status events' },
  { falcon: 'Falcon Device Control', securityiq: 'devicecontrol module', modules: ['devicecontrol'], evidence: 'device_connect and device_blocked events',
    limits: 'macOS: monitoring and eject after mount only.' },
  { falcon: 'Falcon Identity (lateral movement view)', securityiq: 'Attack paths from observed logons and connections', modules: ['telemetry'], evidence: 'logon and network_connect events',
    limits: 'No domain-controller sensor; relationships come only from enrolled devices.' },
  { falcon: 'Falcon OverWatch', securityiq: 'Not software: SOC staffing using the triage queue, incidents and hunt', modules: [], evidence: 'n/a' },
];

@Injectable()
export class SecurityOverviewService {
  constructor(private readonly ctx: TenantContext, private readonly graph: AttackGraphService,
    private readonly store: AgentEventStore = new PostgresEventStore()) {}
  private get m(): EntityManager { return this.ctx.manager; }

  async overview(p: Principal) {
    const t = p.tenantId;
    const [ag] = await this.m.query(
      `SELECT count(*) FILTER (WHERE d.status <> 'revoked')::int AS enrolled,
              count(*) FILTER (WHERE d.status <> 'revoked' AND d.last_heartbeat_at > now() - interval '15 minutes')::int AS online,
              count(*) FILTER (WHERE h.isolated)::int AS isolated
         FROM device_agent d LEFT JOIN agent_heartbeat h ON h.tenant_id = d.tenant_id AND h.device_id = d.device_id WHERE d.tenant_id = $1`, [t]);
    // Telemetry counts from the event store (ClickHouse in pipeline mode; docs/agent/EVENT-PIPELINE.md).
    const day = new Date(Date.now() - 86_400_000);
    const [all, det] = await Promise.all([
      this.store.count({ tenantId: t, ingestedAfter: day, limit: 1 }, this.m),
      this.store.count({ tenantId: t, ingestedAfter: day, types: ['detection'], limit: 1 }, this.m),
    ]);
    const ev = { events_24h: all.events, detection_events_24h: det.events, last_event: all.lastReceivedAt };
    const [al] = await this.m.query(
      `SELECT count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating'))::int AS open,
              count(*) FILTER (WHERE status = 'new')::int AS new,
              count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating') AND severity = 'critical')::int AS critical,
              count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating') AND severity = 'high')::int AS high,
              count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating') AND assigned_to IS NULL)::int AS unassigned
         FROM alert WHERE tenant_id = $1`, [t]);
    const [inc] = await this.m.query(
      `SELECT count(*) FILTER (WHERE status IN ('new', 'investigating', 'contained'))::int AS open, count(*) FILTER (WHERE status = 'contained')::int AS contained,
              count(*)::int AS total FROM incident WHERE tenant_id = $1`, [t]);
    const [vu] = await this.m.query(
      `SELECT count(*) FILTER (WHERE state = 'open')::int AS open, count(*) FILTER (WHERE state = 'open' AND severity = 'critical')::int AS critical,
              count(*) FILTER (WHERE state = 'open' AND kev)::int AS kev, count(DISTINCT device_id) FILTER (WHERE state = 'open')::int AS devices
         FROM vuln_finding WHERE tenant_id = $1`, [t]);
    const [ti] = await this.m.query(
      `SELECT (SELECT count(*) FROM ti_indicator WHERE tenant_id = $1 AND active AND (valid_until IS NULL OR valid_until > now()))::int AS indicators,
              (SELECT count(*) FROM ti_match WHERE tenant_id = $1 AND matched_at > now() - interval '24 hours')::int AS matches_24h,
              (SELECT max(last_success_at) FROM ti_feed WHERE tenant_id = $1) AS last_feed_sync`, [t]);
    const [po] = await this.m.query(
      `SELECT count(DISTINCT device_id)::int AS devices_failing, count(*)::int AS failing FROM (
         SELECT DISTINCT ON (device_id, rule_id) device_id, rule_id, state, actionable FROM rule_result WHERE tenant_id = $1 ORDER BY device_id, rule_id, evaluated_at DESC) r
        WHERE r.state = 'fail' AND r.actionable`, [t]);
    const [rs] = await this.m.query(
      `SELECT count(*) FILTER (WHERE created_at > now() - interval '7 days')::int AS last_7d,
              count(*) FILTER (WHERE status IN ('proposed', 'approved'))::int AS pending FROM response_action WHERE tenant_id = $1`, [t]);
    const [rc] = await this.m.query(`SELECT count(*) FILTER (WHERE status = 'open')::int AS open, count(*) FILTER (WHERE status = 'open' AND priority IN ('P1', 'P2'))::int AS p1_p2 FROM risk_case WHERE tenant_id = $1`, [t]);
    const state = (n: number) => (n > 0 ? 'LIVE' : 'NO DATA');
    return {
      generated_at: new Date().toISOString(),
      domains: {
        endpoints: { ...ag, data_state: state(ag.enrolled) },
        telemetry: { ...ev, data_state: state(ev.events_24h) },
        alerts: { ...al, data_state: state(al.open + al.new) },
        incidents: { ...inc, data_state: state(inc.total) },
        vulnerabilities: { ...vu, data_state: state(vu.open) },
        threat_intel: { ...ti, data_state: state(ti.indicators) },
        posture: { ...po, data_state: state(po.failing) },
        response: { ...rs, data_state: state(rs.last_7d + rs.pending) },
        risk: { ...rc, data_state: state(rc.open) },
      },
      source: 'SecurityIQ agent and control plane only',
    };
  }

  async featureMap(p: Principal) {
    const health: any[] = await this.m.query(
      `SELECT m->>'module' AS module, count(*)::int AS devices, count(*) FILTER (WHERE m->>'state' = 'healthy')::int AS healthy
         FROM agent_heartbeat h CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END) m
        WHERE h.tenant_id = $1 AND h.received_at > now() - interval '1 day' GROUP BY 1`, [p.tenantId]);
    const [ti] = await this.m.query(`SELECT count(*)::int AS n FROM ti_indicator WHERE tenant_id = $1 AND active`, [p.tenantId]);
    const [vf] = await this.m.query(`SELECT count(*)::int AS n FROM vuln_finding WHERE tenant_id = $1`, [p.tenantId]);
    const items = FEATURE_MAP.map((f) => {
      const mods = f.modules.map((m) => ({ module: m, devices: health.find((h) => h.module === m)?.devices ?? 0, healthy: health.find((h) => h.module === m)?.healthy ?? 0 }));
      let status: 'running' | 'built_no_data' | 'not_software';
      if (f.falcon.startsWith('Falcon OverWatch')) status = 'not_software';
      else if (f.falcon === 'Falcon Intelligence') status = ti.n ? 'running' : 'built_no_data';
      else if (f.falcon === 'Falcon Spotlight') status = vf.n ? 'running' : 'built_no_data';
      else status = mods.some((m) => m.healthy > 0) ? 'running' : 'built_no_data';
      return { ...f, status, module_health: mods };
    });
    return { items, note: 'running: an agent module reported healthy in the last day (or the store has data). built_no_data: shipped, but no device or data proves it here yet.' };
  }

  async endpoint(p: Principal, device: string) {
    const dev = checkDevice(device);
    const [a] = await this.m.query(
      `SELECT d.device_id, d.hostname, d.platform, d.agent_version, d.status, d.enrolled_at, d.last_heartbeat_at,
              h.isolated, h.module_health, h.received_at AS heartbeat_at, h.cpu_percent, h.rss_bytes
         FROM device_agent d LEFT JOIN agent_heartbeat h ON h.tenant_id = d.tenant_id AND h.device_id = d.device_id
        WHERE d.tenant_id = $1 AND d.device_id = $2`, [p.tenantId, dev]);
    if (!a) throw new NotFoundException(`No enrolled device ${dev}`);
    const t = p.tenantId;
    const [al] = await this.m.query(
      `SELECT count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating'))::int AS open,
              ${['critical', 'high', 'medium', 'low', 'info'].map((s) => `count(*) FILTER (WHERE status IN ('new', 'acknowledged', 'investigating') AND severity = '${s}')::int AS "${s}"`).join(', ')}
         FROM alert WHERE tenant_id = $1 AND device_id = $2`, [t, dev]);
    const alerts = await this.m.query(`SELECT id, title, severity, status, assigned_to, last_seen_at FROM alert WHERE tenant_id = $1 AND device_id = $2 AND status IN ('new', 'acknowledged', 'investigating') ORDER BY last_seen_at DESC LIMIT 20`, [t, dev]);
    const incidents = await this.m.query(
      `SELECT DISTINCT i.incident_key, i.title, i.severity, i.status FROM incident i JOIN incident_alert ia ON ia.incident_id = i.id AND ia.removed_at IS NULL
         JOIN alert a ON a.id = ia.alert_id WHERE i.tenant_id = $1 AND a.device_id = $2 AND i.status <> 'closed'`, [t, dev]);
    const [vu] = await this.m.query(
      `SELECT count(*)::int AS open, count(*) FILTER (WHERE severity = 'critical')::int AS critical, count(*) FILTER (WHERE kev)::int AS kev, max(cvss_score) AS max_cvss
         FROM vuln_finding WHERE tenant_id = $1 AND device_id = $2 AND state = 'open'`, [t, dev]);
    const [ti] = await this.m.query(`SELECT count(*)::int AS matches_30d, max(occurred_at) AS last_match FROM ti_match WHERE tenant_id = $1 AND device_id = $2 AND occurred_at > now() - interval '30 days'`, [t, dev]);
    const posture = await this.m.query(
      `SELECT rule_id, severity, reason FROM (SELECT DISTINCT ON (rule_id) rule_id, severity, state, actionable, reason FROM rule_result
         WHERE tenant_id = $1 AND device_id = $2 ORDER BY rule_id, evaluated_at DESC) r WHERE r.state = 'fail' AND r.actionable LIMIT 50`, [t, dev]);
    const [risk] = await this.m.query(
      `SELECT case_key, residual_score, band, priority, status, updated_at FROM risk_case WHERE tenant_id = $1 AND subject_id = $2 ORDER BY updated_at DESC LIMIT 1`, [t, dev]);
    const blast = await this.graph.blastRadius(p, dev, { hops: 3 }).catch(() => null);
    // One unified score: the risk case when assessed, else the worst live signal.
    const sevScore: Record<string, number> = { critical: 95, high: 75, medium: 50, low: 25, info: 10 };
    const signals = [
      al.critical ? sevScore.critical : al.high ? sevScore.high : al.medium ? sevScore.medium : al.low ? sevScore.low : 0,
      vu.kev ? 90 : vu.critical ? 80 : num(vu.max_cvss) * 10,
      ti.matches_30d ? 85 : 0,
      posture.length ? Math.min(60, 20 + posture.length * 5) : 0,
    ];
    const signalScore = Math.round(Math.max(...signals));
    const score = risk ? Math.round(Number(risk.residual_score)) : signalScore;
    return {
      device: { ...a, module_health: a.module_health ?? [] },
      risk: { score, band: score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 35 ? 'MEDIUM' : 'LOW', basis: risk ? 'risk_case' : 'live_signals', risk_case: risk ?? null,
        signals: { alerts: signals[0], vulnerabilities: signals[1], threat_intel: signals[2], posture: signals[3] } },
      alerts: { counts: al, open: alerts },
      incidents,
      vulnerabilities: { ...vu, max_cvss: vu.max_cvss === null ? null : Number(vu.max_cvss) },
      threat_intel: ti,
      posture_failures: posture,
      blast_radius: blast ? blast.summary : null,
    };
  }

  /** Pipeline traces: for recent detections, each stage with its time. */
  async workflows(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 200, 25);
    const rows: any[] = await this.m.query(
      `SELECT d.detection_key, d.name, d.rule_id, d.device_id, d.severity, d.detected_at, d.evidence,
              a.id AS alert_id, a.status AS alert_status, a.first_seen_at AS alert_at, a.acknowledged_at, a.assigned_to,
              (SELECT min(ia.added_at) FROM incident_alert ia WHERE ia.alert_id = a.id) AS incident_at,
              (SELECT i.incident_key FROM incident_alert ia JOIN incident i ON i.id = ia.incident_id WHERE ia.alert_id = a.id ORDER BY ia.added_at LIMIT 1) AS incident_key,
              (SELECT min(r.created_at) FROM response_action r WHERE r.tenant_id = d.tenant_id AND r.target_id = d.device_id AND r.created_at >= d.detected_at) AS response_at
         FROM detection d LEFT JOIN alert a ON a.tenant_id = d.tenant_id AND a.alert_key = 'AGENT:' || d.detection_key
        WHERE d.tenant_id = $1 ORDER BY d.detected_at DESC LIMIT ${limit}`, [p.tenantId]);
    const evIds = rows.flatMap((r) => (Array.isArray(r.evidence) ? r.evidence : []).map((e: any) => e?.id)).filter((x: unknown) => typeof x === 'string' && /^[0-9a-f-]{36}$/i.test(x as string));
    const evs: any[] = evIds.length ? await this.store.byIds(p.tenantId, evIds, this.m) : [];
    const byId = new Map(evs.map((e) => [e.id, e]));
    const secs = (a: unknown, b: unknown) => (a && b ? Math.round((new Date(b as string).getTime() - new Date(a as string).getTime()) / 1000) : null);
    const items = rows.map((r) => {
      const first = (Array.isArray(r.evidence) ? r.evidence : []).map((e: any) => byId.get(e?.id)).filter(Boolean)
        .sort((x: any, y: any) => new Date(x.occurred_at).getTime() - new Date(y.occurred_at).getTime())[0];
      const stages = [
        { stage: 'observed_on_device', at: first?.occurred_at ?? null },
        { stage: 'received_by_server', at: first?.received_at ?? null },
        { stage: 'detection', at: r.detected_at },
        { stage: 'alert', at: r.alert_at ?? null },
        { stage: 'acknowledged', at: r.acknowledged_at ?? null },
        { stage: 'incident', at: r.incident_at ?? null },
        { stage: 'response', at: r.response_at ?? null },
      ];
      return {
        detection_key: r.detection_key, name: r.name, rule_id: r.rule_id, device_id: r.device_id, severity: r.severity,
        alert_id: r.alert_id, alert_status: r.alert_status, incident_key: r.incident_key, assigned_to: r.assigned_to,
        stages, reached: stages.filter((s) => s.at).map((s) => s.stage),
        latency_seconds: { device_to_server: secs(first?.occurred_at, first?.received_at), server_to_alert: secs(first?.received_at, r.alert_at),
          alert_to_acknowledge: secs(r.alert_at, r.acknowledged_at) },
      };
    });
    const [cur] = await this.m.query(`SELECT cursor_at, last_run_at, last_error, processed FROM soc_pipeline_cursor WHERE tenant_id = $1 AND pipeline = 'events'`, [p.tenantId]);
    return { pipeline: { cursor_at: cur?.cursor_at ?? null, last_run_at: cur?.last_run_at ?? null, last_error: cur?.last_error ?? null, events_processed: num(cur?.processed) },
      items, data_state: items.length ? 'LIVE' : 'NO DATA' };
  }
}
