import { auditAppend } from './audit-payload';
import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { DEVICE_STATES_SQL, ENABLED_APPS_SQL, ENABLED_RULES_SQL, LIST_APPS_SQL, LIST_GATEWAYS_SQL, LIST_RULES_SQL } from '../agent-control/access/access-sql';
import { deviceState } from '../agent-control/access/access-wire';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { AgentDeviceContext, returningRows, withTenant } from '../agent-control/agent-tenancy';
import { LIST_POLICIES_SQL as LIST_FIREWALL_POLICIES_SQL } from '../agent-control/firewall/firewall-sql';
import { EVENT_SCHEMA_VERSION } from '../agent-control/wire/events';
import {
  ACTIVE_DEVICES_SQL, COUNTS_24H_SQL, COUNT_HOST_RULES_SQL, DELETE_HOST_RULE_SQL, LAST_COMMAND_STATES_SQL, LIST_HOST_RULES_SQL,
  MODULE_HEALTH_SQL, RECENT_AGENT_EVENTS_SQL, SET_HOST_RULE_ENABLED_SQL, UPSERT_HOST_RULE_SQL,
} from './perimeter-sql';
import {
  AclDevice, HostRuleRow, KEY_RE, PerimeterInputError, Surface, compileWebfilterLists, decideAcl, decideRules, mergeWebfilterSection,
  parseAclRequest, parseHostRule, rpzZone,
} from './perimeter-wire';

export function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof PerimeterInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
export const clampLimit = (v: unknown, def = 100) => {
  const n = Number(v ?? def);
  return Math.min(Math.max(Number.isFinite(n) ? Math.trunc(n) : def, 1), 500);
};
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const deviceFilter = (v: unknown) => {
  if (v === undefined || v === '') return '';
  if (typeof v !== 'string' || !DEVICE_RE.test(v)) throw new BadRequestException('device is not a device id');
  return v;
};

export type CountRow = { event_type: string; module: string | null; status: string; method: string; decided_by: string;
  action: string; channel: string; n: number; devices: number };

export const sum = (rows: CountRow[], pred: (r: CountRow) => boolean) => rows.filter(pred).reduce((n, r) => n + Number(r.n), 0);

/** How a health table reads: devices per state for each module. */
export function healthByModule(rows: Array<{ module: string; state: string; devices: number; last_seen: string | null }>) {
  const out: Record<string, Record<string, number> & { last_seen?: string | null }> = {};
  for (const r of rows) {
    out[r.module] = out[r.module] ?? {};
    (out[r.module] as any)[r.state] = Number(r.devices);
    const prev = out[r.module].last_seen;
    if (!prev || (r.last_seen && r.last_seen > prev)) out[r.module].last_seen = r.last_seen;
  }
  return out;
}

/** Access-log record fields a gateway may send (the access_connection shape, ZTNA-SWG-DESIGN.md). */
const ACCESS_LOG_RAW_KEYS = ['decision', 'reason', 'decided_by', 'gateway_id', 'client_device_id', 'client_cert_sha256', 'app_id',
  'rule_id', 'target', 'policy_version', 'bytes_up', 'bytes_down', 'duration_ms', 'error', 'revoked_reason'];
const MAX_ACCESS_LOG_RECORDS = 1000;

/**
 * Web gateway, DNS security, the unified private-access view, the perimeter
 * summary and the ACL decision (decision 15, docs/agent/scope/netdata.md).
 * Every answer is built from SecurityIQ's own data: the rule tables here,
 * the access catalogue and gateways, heartbeats and agent events.
 */
@Injectable()
export class PerimeterService {
  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly agentEvents: AgentEventsService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── Web and DNS rules ───────────────────────────────────────────────────

  async listRules(m: EntityManager, tenantId: string, surface: Surface) {
    return { items: (await m.query(LIST_HOST_RULES_SQL, [tenantId, surface])) ?? [] };
  }

  async saveRule(m: EntityManager, tenantId: string, actor: string, surface: Surface, body: unknown) {
    const r = badRequest(() => parseHostRule(surface, body));
    const [row] = returningRows(await m.query(UPSERT_HOST_RULE_SQL, [tenantId, surface, r.rule_key, r.kind, r.value, r.action, r.enabled, r.note, actor]));
    await auditAppend(this.audit, m, { tenantId, actor, action: `perimeter.${surface}_rule_saved`, targetType: 'perimeter_rule', targetId: r.rule_key, payload: r });
    return { ...row, enforced_as: r.kind === 'category' ? `category ${r.value} (signed category list on the device)` : `${r.value} and its subdomains` };
  }

  async setRuleEnabled(m: EntityManager, tenantId: string, actor: string, surface: Surface, key: string, body: unknown) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad rule key');
    const enabled = isObj(body) ? body.enabled : undefined;
    if (typeof enabled !== 'boolean') throw new BadRequestException('enabled must be true or false');
    const rows = returningRows(await m.query(SET_HOST_RULE_ENABLED_SQL, [tenantId, surface, key, enabled, actor]));
    if (!rows.length) throw new NotFoundException(`No ${surface} rule ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: `perimeter.${surface}_rule_${enabled ? 'enabled' : 'disabled'}`, targetType: 'perimeter_rule', targetId: key });
    return rows[0];
  }

  async deleteRule(m: EntityManager, tenantId: string, actor: string, surface: Surface, key: string) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad rule key');
    const rows = returningRows(await m.query(DELETE_HOST_RULE_SQL, [tenantId, surface, key]));
    if (!rows.length) throw new NotFoundException(`No ${surface} rule ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: `perimeter.${surface}_rule_deleted`, targetType: 'perimeter_rule', targetId: key });
    return { deleted: key };
  }

  private async allHostRules(m: EntityManager, tenantId: string): Promise<HostRuleRow[]> {
    return (await m.query(LIST_HOST_RULES_SQL, [tenantId, ''])) ?? [];
  }

  /**
   * Publish the next policy version for a device group with the web and
   * DNS rules compiled into its `webfilter` section (other keys and
   * sections kept).
   */
  async publishWebfilter(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    if (group !== null && !KEY_RE.test(group)) throw new BadRequestException('device_group is not a group');
    const lists = compileWebfilterLists(await this.allHostRules(m, tenantId));
    const current = await this.policies.targetFor(m, tenantId, group);
    const section = badRequest(() => mergeWebfilterSection(current?.sections?.webfilter, lists, b.upstreams));
    const sections: Record<string, unknown> = { ...(current?.sections ?? {}), webfilter: section };
    const policy = await this.policies.publish(m, tenantId, actor, sections, group);
    await auditAppend(this.audit, m, { tenantId, actor, action: 'perimeter.webfilter_published', targetType: 'agent_policy', targetId: String(policy.version),
      payload: { deviceGroup: group, block: lists.block_domains.length, allow: lists.allow_domains.length, categories: lists.blocked_categories.length } });
    return { version: String(policy.version), device_group: group, webfilter: section,
      note: 'block_domains, allow_domains and blocked_categories are replaced by the enabled web and DNS rules; every other webfilter key is kept.' };
  }

  async rpz(m: EntityManager, tenantId: string) {
    const rows = (await this.allHostRules(m, tenantId)).filter((r) => r.surface === 'dns' || r.surface === 'web');
    return rpzZone(rows, Math.floor(Date.now() / 1000));
  }

  // ── Events, status, summary ─────────────────────────────────────────────

  async events(m: EntityManager, tenantId: string, types: string[], opts: { module?: string; limit?: unknown; device?: unknown; methods?: string; decidedBy?: string }) {
    return {
      items: (await m.query(RECENT_AGENT_EVENTS_SQL, [tenantId, types, opts.module ?? '', clampLimit(opts.limit), deviceFilter(opts.device),
        opts.methods ?? '', opts.decidedBy ?? ''])) ?? [],
    };
  }

  async counts24h(m: EntityManager, tenantId: string): Promise<CountRow[]> {
    return (await m.query(COUNTS_24H_SQL, [tenantId])) ?? [];
  }

  async moduleHealth(m: EntityManager, tenantId: string, modules: string[]) {
    const [{ n }] = (await m.query(ACTIVE_DEVICES_SQL, [tenantId])) ?? [{ n: 0 }];
    return { active_devices: Number(n), modules: healthByModule((await m.query(MODULE_HEALTH_SQL, [tenantId, modules])) ?? []) };
  }

  private async ruleCounts(m: EntityManager, tenantId: string, surface: Surface) {
    const rows: any[] = ((await m.query(COUNT_HOST_RULES_SQL, [tenantId])) ?? []).filter((r: any) => r.surface === surface);
    const c = (f: (r: any) => boolean) => rows.filter(f).reduce((n, r) => n + Number(r.n), 0);
    return {
      total: c(() => true), enabled: c((r) => r.enabled), disabled: c((r) => !r.enabled),
      block: c((r) => r.enabled && r.action === 'block'), allow: c((r) => r.enabled && r.action === 'allow'),
      by_kind: { domain: c((r) => r.kind === 'domain'), url: c((r) => r.kind === 'url'), category: c((r) => r.kind === 'category') },
    };
  }

  async webGatewayStatus(m: EntityManager, tenantId: string) {
    const gateways: any[] = (await m.query(LIST_GATEWAYS_SQL, [tenantId])) ?? [];
    const now = Date.now();
    const gw = gateways.map((g) => ({
      gateway_key: g.gateway_key, enabled: g.enabled, policy_version: g.policy_version, last_seen_at: g.last_seen_at,
      state: !g.device_id ? 'unregistered' : !g.enabled ? 'disabled'
        : g.last_seen_at && now - new Date(g.last_seen_at).getTime() < 60_000 ? 'online' : 'offline',
    }));
    const counts = await this.counts24h(m, tenantId);
    return {
      rules: await this.ruleCounts(m, tenantId, 'web'),
      gateways: { total: gw.length, online: gw.filter((g) => g.state === 'online').length, items: gw },
      health: await this.moduleHealth(m, tenantId, ['webfilter', 'access']),
      last_24h: {
        sni_blocks: sum(counts, (r) => r.event_type === 'web_block' && (r.method === 'sni' || r.method === 'connect')),
        gateway_allowed: sum(counts, (r) => r.event_type === 'access_connection' && r.decided_by === 'gateway' && r.status === 'allowed'),
        gateway_denied: sum(counts, (r) => r.event_type === 'access_connection' && r.decided_by === 'gateway' && r.status === 'blocked'),
      },
      enforcement: 'On the device: the webfilter SNI check behind the access proxy (no TLS interception). At the edge: SecurityIQ access gateways (private apps).',
      as_of: new Date().toISOString(),
    };
  }

  async dnsStatus(m: EntityManager, tenantId: string) {
    const counts = await this.counts24h(m, tenantId);
    const cmd: any[] = (await m.query(LAST_COMMAND_STATES_SQL, [tenantId, ['APPLY_DNS_FILTER', 'REMOVE_DNS_FILTER']])) ?? [];
    const applied = cmd.filter((r) => r.type === 'APPLY_DNS_FILTER' && r.status === 'succeeded').reduce((n, r) => n + Number(r.devices), 0);
    return {
      rules: await this.ruleCounts(m, tenantId, 'dns'),
      health: await this.moduleHealth(m, tenantId, ['webfilter']),
      dns_filter_commands: cmd,
      devices_with_filter_applied: applied,
      last_24h: {
        blocked: sum(counts, (r) => r.event_type === 'web_block' && r.method === 'dns'),
        queries_logged: sum(counts, (r) => r.event_type === 'dns_query' && r.module === 'webfilter'),
      },
      note: 'The resolver runs on each device (webfilter). queries_logged counts only what the policy logs (log_queries: blocked by default).',
      as_of: new Date().toISOString(),
    };
  }

  /** 24 h inspected and blocked across the perimeter sources. */
  async summary(m: EntityManager, tenantId: string) {
    const c = await this.counts24h(m, tenantId);
    const dnsLogged = sum(c, (r) => r.event_type === 'dns_query' && r.module === 'webfilter');
    const access = c.filter((r) => r.event_type === 'access_connection');
    const sources = {
      web_filter: {
        inspected: dnsLogged > 0 ? dnsLogged : null,
        inspected_note: dnsLogged > 0 ? 'dns_query events the devices logged' : 'not reported: the devices log blocked queries only (log_queries: blocked)',
        blocked: sum(c, (r) => r.event_type === 'web_block'),
        blocked_dns: sum(c, (r) => r.event_type === 'web_block' && r.method === 'dns'),
        blocked_sni: sum(c, (r) => r.event_type === 'web_block' && r.method !== 'dns'),
      },
      private_access: {
        inspected: sum(access, () => true), allowed: sum(access, (r) => r.status === 'allowed'), blocked: sum(access, (r) => r.status === 'blocked'),
      },
      host_firewall: {
        inspected: null, inspected_note: 'the host firewall reports blocks only',
        blocked: sum(c, (r) => r.event_type === 'firewall_block' && r.status === 'blocked'),
        would_block_audit: sum(c, (r) => r.event_type === 'firewall_block' && r.status === 'detected'),
      },
      network_detections: { detections: sum(c, (r) => r.event_type === 'detection' && r.module === 'netdetect') },
      data_loss_prevention: {
        matches: sum(c, (r) => r.event_type === 'dlp_match'), blocked: sum(c, (r) => r.event_type === 'dlp_match' && r.action === 'blocked'),
      },
    };
    const blocked = sources.web_filter.blocked + sources.private_access.blocked + sources.host_firewall.blocked + sources.data_loss_prevention.blocked;
    return {
      window_hours: 24, as_of: new Date().toISOString(), blocked_total: blocked,
      devices_reporting: Math.max(0, ...c.map((r) => Number(r.devices))),
      sources,
    };
  }

  // ── Unified private-access policy and posture ───────────────────────────

  async policiesView(m: EntityManager, tenantId: string) {
    const [apps, rules, gateways, devicesRaw, fw, hostRules] = await Promise.all([
      m.query(LIST_APPS_SQL, [tenantId]), m.query(LIST_RULES_SQL, [tenantId]), m.query(LIST_GATEWAYS_SQL, [tenantId]),
      m.query(DEVICE_STATES_SQL, [tenantId]), m.query(LIST_FIREWALL_POLICIES_SQL, [tenantId]), this.allHostRules(m, tenantId),
    ]) as any[];
    const now = Date.now();
    const nowS = Math.floor(now / 1000);
    const devices = ((devicesRaw ?? []) as any[]).map(deviceState);
    const fresh = (d: ReturnType<typeof deviceState>, s: number) => d.state_at > 0 && nowS - d.state_at <= s;
    const appRules = new Map<string, any[]>();
    for (const r of (rules ?? []) as any[]) appRules.set(r.app_key, [...(appRules.get(r.app_key) ?? []), r]);
    const lists = compileWebfilterLists(hostRules);
    return {
      as_of: new Date(now).toISOString(),
      apps: ((apps ?? []) as any[]).map((a) => {
        const rs = (appRules.get(a.app_key) ?? []).sort((x, y) => x.priority - y.priority);
        // Devices the rules would let in right now (the gateway's checks, enabled rules only).
        const admitted = devices.filter((d) => decideRules(a.app_key, rs.filter((r) => r.enabled), {
          device_id: d.device_id, group: d.group, users: d.users, isolated: d.isolated, state_at: d.state_at, agent_healthy: d.agent_healthy,
          posture_critical_failures: d.posture_critical_failures, posture_at: d.posture_at,
        }, new Date(now)).decision === 'allow').length;
        return {
          app_key: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports, gateways: a.gateways, enabled: a.enabled,
          rules: rs.map((r) => ({ rule_key: r.rule_key, priority: r.priority, action: r.action, device_groups: r.device_groups, users: r.users,
            require: r.require ?? {}, enabled: r.enabled })),
          devices_admitted_now: a.enabled ? admitted : 0,
        };
      }),
      gateways: ((gateways ?? []) as any[]).map((g) => ({
        gateway_key: g.gateway_key, name: g.name, address: g.address, enabled: g.enabled, policy_version: g.policy_version,
        state: !g.device_id ? 'unregistered' : !g.enabled ? 'disabled'
          : g.last_seen_at && now - new Date(g.last_seen_at).getTime() < 60_000 ? 'online' : 'offline',
      })),
      posture: {
        devices: devices.length,
        state_fresh_5m: devices.filter((d) => fresh(d, 300)).length,
        agent_healthy: devices.filter((d) => d.agent_healthy).length,
        posture_critical_failures: devices.filter((d) => d.posture_critical_failures > 0).length,
        isolated: devices.filter((d) => d.isolated).length,
        by_group: Object.entries(devices.reduce<Record<string, number>>((acc, d) => { acc[d.group || '(default)'] = (acc[d.group || '(default)'] ?? 0) + 1; return acc; }, {}))
          .map(([group, n]) => ({ group, devices: n })),
      },
      web: { block_domains: lists.block_domains.length, allow_domains: lists.allow_domains.length, blocked_categories: lists.blocked_categories },
      host_firewall: ((fw ?? []) as any[]).map((p) => ({ policy_key: p.policy_key, name: p.name, version: p.version, sha256: p.section_sha256 })),
      evaluation: 'Gateways decide every connection from their signed access policy: rules by priority, device group and user, then the rule\'s posture requirements; no matching rule is a deny.',
    };
  }

  // ── ACL decision ────────────────────────────────────────────────────────

  async aclCheck(m: EntityManager, tenantId: string, body: unknown) {
    const req = badRequest(() => parseAclRequest(body));
    const [webRows, apps, rules, devicesRaw] = await Promise.all([
      this.allHostRules(m, tenantId), m.query(ENABLED_APPS_SQL, [tenantId]), m.query(ENABLED_RULES_SQL, [tenantId]),
      req.device_id ? m.query(DEVICE_STATES_SQL, [tenantId]) : Promise.resolve([]),
    ]) as any[];
    let dev: AclDevice | null = null;
    if (req.device_id) {
      const row = ((devicesRaw ?? []) as any[]).find((d) => d.device_id === req.device_id);
      if (!row) return { ...req, decision: 'deny', reason: 'unknown_device', source: 'access_policy', evaluated_at: new Date().toISOString() };
      dev = deviceState(row);
    }
    return { ...req, ...decideAcl(req, (webRows as HostRuleRow[]).filter((r) => r.surface === 'web'), apps ?? [], rules ?? [], dev, new Date()) };
  }

  private db(): DataSource {
    if (!this.dataSource) throw new ForbiddenException('No database.');
    return this.dataSource;
  }

  /** The gateway-authenticated twin: only a registered, enabled gateway device may ask. */
  async gatewayAclCheck(device: AgentDeviceContext, body: unknown) {
    return withTenant(this.db(), device.tenantId, async (m) => {
      await this.requireGateway(m, device);
      return this.aclCheck(m, device.tenantId, body);
    });
  }

  private async requireGateway(m: EntityManager, device: AgentDeviceContext): Promise<string> {
    const [g] = (await m.query(`SELECT gateway_key FROM access_gateway WHERE tenant_id = $1 AND device_id = $2 AND enabled`,
      [device.tenantId, device.deviceId])) ?? [];
    if (!g) throw new ForbiddenException('This device is not a registered, enabled access gateway.');
    return g.gateway_key;
  }

  /**
   * POST web-gateway/ingest/access-log (gateway-authenticated): access-log
   * records in the access_connection shape, stored through the agent event
   * pipeline (same validation, deduplicated by event_key).
   */
  async ingestAccessLog(device: AgentDeviceContext, body: unknown, rawBytes: number) {
    const records = isObj(body) && Array.isArray(body.records) ? body.records : null;
    if (!records) throw new BadRequestException('records must be a list');
    if (records.length > MAX_ACCESS_LOG_RECORDS) throw new BadRequestException(`at most ${MAX_ACCESS_LOG_RECORDS} records`);
    const gatewayKey = await withTenant(this.db(), device.tenantId, (m) => this.requireGateway(m, device));
    const events = records.map((r: unknown) => {
      const x = isObj(r) ? r : {};
      const raw: Record<string, unknown> = {};
      for (const k of ACCESS_LOG_RAW_KEYS) if (x[k] !== undefined) raw[k] = x[k];
      raw.decided_by = 'gateway';
      raw.gateway_id = gatewayKey;
      raw.ingested_via = 'access-log';
      const decision = raw.decision === 'allow' ? 'allowed' : 'blocked';
      return {
        event_key: x.event_key, event_type: 'access_connection', severity: decision === 'allowed' ? 'info' : 'low',
        occurred_at: x.occurred_at, device_id: device.deviceId, module: 'accessgw', response_status: decision,
        network: isObj(x.network) ? x.network : { protocol: 'tcp' }, raw_event: raw,
      };
    });
    return this.agentEvents.upload(device, { device_id: device.deviceId, schema_version: EVENT_SCHEMA_VERSION, agent_version: 'accessgw', events }, rawBytes);
  }
}
