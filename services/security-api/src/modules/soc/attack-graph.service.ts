import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { compareBlastRadius } from '../scoring/relationship-risk';
import { bad, deviceId as checkDevice, intIn, oneOf, optStr } from './util';

/**
 * Attack paths built in Postgres from SecurityIQ relationships (no graph
 * database): who logged on where, which device connected to which, and
 * detections and indicator matches on devices. docs/agent/scope/soc.md.
 */
export const EDGE_WINDOW_DAYS = 30;
export const MAX_EDGES = 20_000;

export type EdgeKind = 'logged_on' | 'remote_logon' | 'connected_to';
export interface Edge { kind: EdgeKind; src: string; dst: string; count: number; last_seen: string; event_id: string }
export interface Hop { from: string; to: string; kind: EdgeKind | 'credential_exposure'; last_seen: string; event_id: string }

/**
 * Traversal edges. A user who logged on to a device left credentials there
 * (device → user, "credential_exposure") and can log on to it (user → device).
 */
export function adjacency(edges: Edge[]): Map<string, Hop[]> {
  const adj = new Map<string, Hop[]>();
  const push = (h: Hop) => { const l = adj.get(h.from) ?? []; l.push(h); adj.set(h.from, l); };
  for (const e of edges) {
    push({ from: e.src, to: e.dst, kind: e.kind, last_seen: e.last_seen, event_id: e.event_id });
    if (e.kind === 'logged_on') push({ from: e.dst, to: e.src, kind: 'credential_exposure', last_seen: e.last_seen, event_id: e.event_id });
  }
  return adj;
}

/** Breadth-first search: shortest hop path from `start` to every node within maxHops. Pure. */
export function bfs(adj: Map<string, Hop[]>, start: string, maxHops: number): Map<string, Hop[]> {
  const paths = new Map<string, Hop[]>([[start, []]]);
  let frontier = [start];
  for (let d = 0; d < maxHops && frontier.length; d++) {
    const next: string[] = [];
    for (const n of frontier) {
      for (const h of adj.get(n) ?? []) {
        if (paths.has(h.to)) continue;
        paths.set(h.to, [...paths.get(n)!, h]);
        next.push(h.to);
      }
    }
    frontier = next;
  }
  return paths;
}

const nodeType = (id: string) => id.slice(0, id.indexOf(':'));
const nodeKey = (id: string) => id.slice(id.indexOf(':') + 1);

@Injectable()
export class AttackGraphService {
  constructor(private readonly ctx: TenantContext, private readonly store: AgentEventStore = new PostgresEventStore()) {}
  private get m(): EntityManager { return this.ctx.manager; }

  /**
   * Observed relationships in the window, from the event store (ClickHouse
   * in pipeline mode; docs/agent/EVENT-PIPELINE.md): bounded pair
   * aggregations, joined here on the address each device alone used.
   */
  async edges(tenantId: string): Promise<{ edges: Edge[]; truncated: boolean }> {
    const m = this.m;
    const since = new Date(Date.now() - EDGE_WINDOW_DAYS * 86_400_000);
    const ipSince = new Date(Date.now() - 7 * 86_400_000);
    const [ipPairs, logons, remote, conns] = await Promise.all([
      this.store.pairs({ tenantId, types: ['network_connect', 'network_listen'], since: ipSince, limit: 20000 }, 'device_id', 'source_ip', m),
      this.store.pairs({ tenantId, types: ['logon'], successOnly: true, since, limit: MAX_EDGES + 1 }, 'user_name', 'device_id', m),
      this.store.pairs({ tenantId, types: ['logon'], successOnly: true, since, limit: 20000 }, 'source_ip', 'device_id', m),
      this.store.pairs({ tenantId, types: ['network_connect'], since, limit: 20000 }, 'device_id', 'destination_ip', m),
    ]);
    // An address belongs to a device when exactly one device used it as its source.
    const users = new Map<string, Set<string>>();
    for (const p of ipPairs) {
      if (isUnspecifiedOrLoopback(p.b)) continue;
      const set = users.get(p.b) ?? new Set<string>();
      set.add(p.a);
      users.set(p.b, set);
    }
    const owner = new Map<string, string>();
    for (const [ip, devs] of users) if (devs.size === 1) owner.set(ip, [...devs][0]);
    const out: Edge[] = [];
    const edge = (kind: Edge['kind'], src: string, dst: string, p: { events: number; lastSeen: Date; lastId: string }) =>
      out.push({ kind, src, dst, count: p.events, last_seen: p.lastSeen.toISOString(), event_id: p.lastId } as Edge);
    for (const p of logons) edge('logged_on', `user:${p.a.toLowerCase()}`, `device:${p.b}`, p);
    const merge = (kind: Edge['kind'], items: { src: string; dst: string; events: number; lastSeen: Date; lastId: string }[]) => {
      const acc = new Map<string, { src: string; dst: string; events: number; lastSeen: Date; lastId: string }>();
      for (const it of items) {
        const k = `${it.src}|${it.dst}`;
        const cur = acc.get(k);
        if (!cur) acc.set(k, { ...it });
        else {
          cur.events += it.events;
          if (it.lastSeen > cur.lastSeen) { cur.lastSeen = it.lastSeen; cur.lastId = it.lastId; }
        }
      }
      for (const v of acc.values()) edge(kind, v.src, v.dst, v);
    };
    merge('remote_logon', remote.filter((p) => owner.has(p.a) && owner.get(p.a) !== p.b)
      .map((p) => ({ src: `device:${owner.get(p.a)}`, dst: `device:${p.b}`, events: p.events, lastSeen: p.lastSeen, lastId: p.lastId })));
    merge('connected_to', conns.filter((p) => owner.has(p.b) && owner.get(p.b) !== p.a)
      .map((p) => ({ src: `device:${p.a}`, dst: `device:${owner.get(p.b)}`, events: p.events, lastSeen: p.lastSeen, lastId: p.lastId })));
    return { edges: out.slice(0, MAX_EDGES), truncated: out.length > MAX_EDGES };
  }

  /** Device facts for the nodes of a result: hostname, platform, open alerts, recent IOC matches. */
  private async deviceFacts(tenantId: string, ids: string[]) {
    if (!ids.length) return new Map<string, any>();
    const rows: any[] = await this.m.query(
      `SELECT d.device_id, d.hostname, d.platform, d.status,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = d.tenant_id AND a.device_id = d.device_id AND a.status IN ('new', 'acknowledged', 'investigating'))::int AS open_alerts,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = d.tenant_id AND a.device_id = d.device_id AND a.status IN ('new', 'acknowledged', 'investigating')
                  AND a.severity IN ('high', 'critical'))::int AS open_high_alerts,
              (SELECT count(*) FROM ti_match x WHERE x.tenant_id = d.tenant_id AND x.device_id = d.device_id AND x.occurred_at > now() - interval '7 days')::int AS ioc_matches_7d
         FROM device_agent d WHERE d.tenant_id = $1 AND d.device_id = ANY($2)`, [tenantId, ids]);
    return new Map(rows.map((r) => [r.device_id, { ...r, compromised: r.open_high_alerts > 0 || r.ioc_matches_7d > 0 }]));
  }

  private async describe(tenantId: string, nodeIds: string[]) {
    const facts = await this.deviceFacts(tenantId, nodeIds.filter((n) => nodeType(n) === 'device').map(nodeKey));
    return nodeIds.map((id) => {
      const t = nodeType(id);
      if (t === 'device') {
        const f = facts.get(nodeKey(id));
        return { id, type: 'device', device_id: nodeKey(id), label: f?.hostname ?? nodeKey(id), platform: f?.platform ?? null, enrolled: !!f,
          open_alerts: f?.open_alerts ?? 0, compromised: f?.compromised ?? false };
      }
      return { id, type: t, label: nodeKey(id) };
    });
  }

  async blastRadius(p: Principal, device: string, q: any) {
    const dev = checkDevice(device);
    const hops = intIn(q?.hops, 'hops', 1, 5, 3);
    const [known] = await this.m.query(`SELECT device_id, hostname FROM device_agent WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, dev]);
    const seen = known ?? ((await this.store.count({ tenantId: p.tenantId, deviceIds: [dev], limit: 1 }, this.m)).events > 0 ? { device_id: dev } : null);
    if (!seen) throw new NotFoundException(`No device ${dev}`);
    const { edges, truncated } = await this.edges(p.tenantId);
    const paths = bfs(adjacency(edges), `device:${dev}`, hops);
    paths.delete(`device:${dev}`);
    const nodes = await this.describe(p.tenantId, [...paths.keys()]);
    const reachable = nodes.map((n) => ({ ...n, hops: paths.get(n.id)!.length, path: paths.get(n.id) }))
      .sort((a, b) => a.hops - b.hops || a.id.localeCompare(b.id));
    const devices = reachable.filter((r) => r.type === 'device');
    const users = reachable.filter((r) => r.type === 'user');
    const before = { systemsReached: devices.length, criticalAssets: devices.filter((d: any) => d.compromised).length, dataStores: 0, zonesCrossed: 0,
      potentialImpact: (devices.length > 10 ? 'High' : devices.length > 3 ? 'Medium' : 'Low') as 'High' | 'Medium' | 'Low' };
    // Isolating the device cuts its network edges; credentials already exposed remain reachable through users.
    const firstHop = new Set(reachable.filter((r) => r.hops === 1 && r.type === 'device').map((r) => r.id));
    const after = { ...before, systemsReached: devices.filter((d) => !d.path.some((h: Hop) => firstHop.has(h.to))).length };
    return {
      deviceId: dev, hostname: known?.hostname ?? null, hops, observed: true, window_days: EDGE_WINDOW_DAYS,
      note: edges.length ? 'Observed reach: every hop is a logon or network connection the SecurityIQ agent reported, with its time and event id.'
        : 'No logon or connection relationships between agent devices were observed in the window.',
      summary: { devices: devices.length, users: users.length, compromised_devices_reachable: before.criticalAssets, edges_considered: edges.length, truncated },
      reachable,
      comparison: compareBlastRadius(before, after),
      comparison_note: 'after = the device isolated (its direct connections cut); devices reached only through exposed credentials stay reachable.',
    };
  }

  /**
   * Shortest paths. With `from` and `to`: one shortest path. With only `to`:
   * attack paths from every compromised device to the target. With only
   * `from`: impact paths from the source to everything it reaches.
   */
  async paths(p: Principal, q: any) {
    const parseNode = (v: unknown, f: string) => {
      const s = optStr(v, f, 200);
      if (!s) return undefined;
      const m = /^(device|user):(.+)$/.exec(s) ?? [null, 'device', s];
      if (m[1] === 'device') checkDevice(m[2], f);
      else if (!/^[^\s'";]{1,128}$/.test(m[2]!)) bad(`${f} user name is not valid`);
      return `${m[1]}:${m[1] === 'user' ? m[2]!.toLowerCase() : m[2]}`;
    };
    const from = parseNode(q?.from, 'from');
    const to = parseNode(q?.to, 'to');
    const maxHops = intIn(q?.max_hops, 'max_hops', 1, 8, 6);
    const limit = intIn(q?.limit, 'limit', 1, 200, 50);
    if (!from && !to) bad('give from, to, or both (device:<id> or user:<name>)');
    const mode = from && to ? 'shortest' : to ? 'attack' : 'impact';
    oneOf(mode, 'mode', ['shortest', 'attack', 'impact'] as const);
    const { edges, truncated } = await this.edges(p.tenantId);
    const adj = adjacency(edges);
    const results: Array<{ from: string; to: string; hops: number; path: Hop[] }> = [];
    if (mode === 'shortest' || mode === 'impact') {
      const paths = bfs(adj, from!, maxHops);
      for (const [n, path] of paths) {
        if (n === from) continue;
        if (mode === 'shortest' && n !== to) continue;
        results.push({ from: from!, to: n, hops: path.length, path });
      }
    } else {
      const sources: any[] = await this.m.query(
        `SELECT DISTINCT device_id FROM alert WHERE tenant_id = $1 AND device_id IS NOT NULL AND status IN ('new', 'acknowledged', 'investigating') AND severity IN ('high', 'critical')
         UNION SELECT DISTINCT device_id FROM ti_match WHERE tenant_id = $1 AND device_id IS NOT NULL AND occurred_at > now() - interval '7 days' LIMIT 500`, [p.tenantId]);
      for (const s of sources) {
        const start = `device:${s.device_id}`;
        if (start === to) { results.push({ from: start, to: to!, hops: 0, path: [] }); continue; }
        const path = bfs(adj, start, maxHops).get(to!);
        if (path) results.push({ from: start, to: to!, hops: path.length, path });
      }
    }
    results.sort((a, b) => a.hops - b.hops || a.to.localeCompare(b.to));
    const shown = results.slice(0, limit);
    const ids = [...new Set(shown.flatMap((r) => [r.from, r.to, ...r.path.map((h) => h.to)]))];
    return { mode, from: from ?? null, to: to ?? null, max_hops: maxHops, window_days: EDGE_WINDOW_DAYS, edges_considered: edges.length, truncated,
      total: results.length, paths: shown, nodes: await this.describe(p.tenantId, ids),
      note: results.length ? null : mode === 'attack' ? 'No device with an open high or critical alert or a recent IOC match reaches the target through observed relationships.'
        : 'No observed path.' };
  }

  /** The story of one detection: device, process chain, nearby events, matches, alerts, incidents, users, responses. */
  async story(p: Principal, detectionKey: string) {
    const key = optStr(detectionKey, 'detectionKey', 500);
    if (!key) bad('detectionKey is required');
    const [d] = await this.m.query(`SELECT * FROM detection WHERE tenant_id = $1 AND detection_key = $2`, [p.tenantId, key]);
    if (!d) throw new NotFoundException(`No detection ${key}`);
    const nodes: any[] = [];
    const edges: any[] = [];
    const add = (n: any) => { if (!nodes.some((x) => x.id === n.id)) nodes.push(n); };
    const link = (from: string, to: string, kind: string, at?: unknown) => edges.push({ from, to, kind, at: at ?? null });
    const det = `detection:${d.detection_key}`;
    add({ id: det, type: 'detection', label: d.name, rule_id: d.rule_id, severity: d.severity, mitre_technique: d.mitre_technique, at: d.detected_at,
      explanation: d.explanation, status: d.status });
    const dev = `device:${d.device_id}`;
    const [agent] = await this.m.query(`SELECT hostname, platform FROM device_agent WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, d.device_id]);
    add({ id: dev, type: 'device', label: agent?.hostname ?? d.device_id, device_id: d.device_id, platform: agent?.platform ?? null });
    link(det, dev, 'detected_on', d.detected_at);

    const evidenceIds = (Array.isArray(d.evidence) ? d.evidence : []).map((e: any) => e?.id).filter((x: unknown) => typeof x === 'string' && /^[0-9a-f-]{36}$/i.test(x as string));
    // Evidence and the events around it, from the event store (docs/agent/EVENT-PIPELINE.md).
    const evidence: any[] = evidenceIds.length ? await this.store.byIds(p.tenantId, evidenceIds, this.m) : [];
    const anchor = evidence.length ? new Date(Math.min(...evidence.map((e) => new Date(e.occurred_at).getTime()))) : new Date(d.detected_at);
    const near: any[] = await this.store.find({ tenantId: p.tenantId, deviceIds: [d.device_id], order: 'asc', limit: 300,
      since: new Date(anchor.getTime() - 30 * 60_000), until: new Date(anchor.getTime() + 30 * 60_000 + 1),
      types: ['process_start', 'network_connect', 'dns_query', 'file_create', 'file_modify', 'file_rename', 'registry_set', 'logon', 'response_action', 'scan_result', 'detection'] }, this.m);
    const all = [...evidence, ...near.filter((n) => !evidence.some((e) => e.id === n.id))];
    // Process chain: the engine's chain when present, else parent links from agent process facts.
    const chain: any[] = Array.isArray(d.process_chain) ? d.process_chain : [];
    for (const [i, pr] of chain.entries()) {
      const id = `process:${pr.pid ?? i}:${pr.name ?? pr.process_name ?? '?'}`;
      add({ id, type: 'process', label: pr.name ?? pr.process_name ?? `pid ${pr.pid}`, pid: pr.pid ?? null, path: pr.path ?? null, cmdline: pr.cmdline ?? pr.command_line ?? null });
      if (i === 0) link(dev, id, 'ran'); else link(nodes.find((n) => n.id.startsWith(`process:${chain[i - 1].pid ?? i - 1}:`))?.id ?? dev, id, 'spawned');
      if (i === chain.length - 1) link(id, det, 'triggered');
    }
    for (const e of all) {
      const proc = e.process ?? {};
      const pid = proc.pid ?? null;
      const procId = e.process_name ? `process:${pid ?? 'x'}:${e.process_name}` : null;
      if (procId) {
        add({ id: procId, type: 'process', label: e.process_name, pid, path: e.process_path ?? proc.process_path ?? null, sha256: proc.process_sha256 ?? null });
        if (proc.ppid && proc.parent_name) {
          const parent = `process:${proc.ppid}:${proc.parent_name}`;
          add({ id: parent, type: 'process', label: proc.parent_name, pid: proc.ppid });
          if (!edges.some((x) => x.from === parent && x.to === procId)) link(parent, procId, 'spawned', e.occurred_at);
        } else if (!edges.some((x) => x.to === procId)) link(dev, procId, 'ran', e.occurred_at);
        if (evidenceIds.includes(e.id) && !edges.some((x) => x.from === procId && x.to === det)) link(procId, det, 'triggered', e.occurred_at);
      }
      const owner = procId ?? dev;
      if (e.file_path && /^file_|^scan_result|^detection/.test(e.event_type)) {
        const id = `file:${e.file_hash ?? e.file_path}`;
        add({ id, type: 'file', label: e.file_path, sha256: e.file_hash ?? null });
        link(owner, id, e.event_type, e.occurred_at);
      }
      if (e.event_type === 'network_connect' && e.destination_ip) {
        const id = `ip:${e.destination_ip}`;
        add({ id, type: 'ip', label: e.destination_ip });
        link(owner, id, 'connected_to', e.occurred_at);
      }
      if (e.event_type === 'dns_query' && e.domain) {
        const id = `domain:${String(e.domain).toLowerCase()}`;
        add({ id, type: 'domain', label: e.domain });
        link(owner, id, 'resolved', e.occurred_at);
      }
      if (e.event_type === 'logon' && e.user_name) {
        const id = `user:${String(e.user_name).toLowerCase()}`;
        add({ id, type: 'user', label: e.user_name });
        link(id, dev, 'logged_on', e.occurred_at);
      }
    }
    const matches: any[] = await this.m.query(
      `SELECT x.id, x.indicator_id, x.matched_field, x.matched_value, x.occurred_at, i.type, i.source, i.tlp, i.confidence
         FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id
        WHERE x.tenant_id = $1 AND x.device_id = $2 AND (x.detection_key = $3 OR x.occurred_at BETWEEN $4::timestamptz - interval '30 minutes' AND $4::timestamptz + interval '30 minutes')
        LIMIT 50`, [p.tenantId, d.device_id, d.detection_key, anchor.toISOString()]);
    for (const x of matches) {
      const id = `indicator:${x.indicator_id}`;
      add({ id, type: 'indicator', label: `${x.type} (${x.source})`, indicator_type: x.type, source: x.source, confidence: x.confidence, tlp: x.tlp });
      link(id, dev, 'matched_on', x.occurred_at);
    }
    const alerts: any[] = await this.m.query(
      `SELECT id, title, severity, status, assigned_to, first_seen_at FROM alert WHERE tenant_id = $1 AND (detection_id = $2 OR alert_key = $3)`,
      [p.tenantId, d.id, `AGENT:${d.detection_key}`]);
    for (const a of alerts) {
      add({ id: `alert:${a.id}`, type: 'alert', label: a.title, severity: a.severity, status: a.status, assigned_to: a.assigned_to });
      link(det, `alert:${a.id}`, 'raised', a.first_seen_at);
    }
    const incidents: any[] = alerts.length ? await this.m.query(
      `SELECT DISTINCT i.incident_key, i.title, i.status, i.severity, ia.alert_id FROM incident_alert ia JOIN incident i ON i.id = ia.incident_id
        WHERE ia.tenant_id = $1 AND ia.alert_id = ANY($2::uuid[]) AND ia.removed_at IS NULL`, [p.tenantId, alerts.map((a) => a.id)]) : [];
    for (const i of incidents) {
      add({ id: `incident:${i.incident_key}`, type: 'incident', label: i.title, status: i.status, severity: i.severity });
      link(`alert:${i.alert_id}`, `incident:${i.incident_key}`, 'part_of');
    }
    const responses: any[] = await this.m.query(
      `SELECT action_key, action_type, status, executed_at, created_at FROM response_action
        WHERE tenant_id = $1 AND target_id = $2 AND created_at >= $3::timestamptz - interval '1 hour' ORDER BY created_at LIMIT 20`,
      [p.tenantId, d.device_id, anchor.toISOString()]);
    for (const r of responses) {
      add({ id: `response:${r.action_key}`, type: 'response', label: r.action_type, status: r.status });
      link(`response:${r.action_key}`, dev, 'acted_on', r.executed_at ?? r.created_at);
    }
    return {
      detection_key: d.detection_key, device_id: d.device_id, anchor_at: anchor.toISOString(), window_minutes: 30,
      nodes, edges,
      timeline: all.map((e) => ({ id: e.id, at: e.occurred_at, event_type: e.event_type, summary: [e.process_name, e.file_path, e.destination_ip, e.domain, e.user_name].filter(Boolean).join(' · ') })),
      counts: { events: all.length, processes: nodes.filter((n) => n.type === 'process').length, indicators: matches.length, alerts: alerts.length,
        incidents: incidents.length, responses: responses.length },
    };
  }
}

/** Loopback and unspecified addresses never identify a device. */
function isUnspecifiedOrLoopback(ip: string): boolean {
  return ip === '::1' || ip === '0.0.0.0' || ip === '::' || /^127\./.test(ip);
}
