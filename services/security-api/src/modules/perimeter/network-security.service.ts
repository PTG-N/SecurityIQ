import { auditAppend } from './audit-payload';
import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { returningRows } from '../agent-control/agent-tenancy';
import { FirewallService } from '../agent-control/firewall/firewall.service';
import { GET_POLICY_SQL } from '../agent-control/firewall/firewall-sql';
import { COUNT_FW_RULES_SQL, DELETE_FW_RULE_SQL, LIST_FW_RULES_SQL, SET_FW_RULE_ENABLED_SQL, UPSERT_FW_RULE_SQL } from './perimeter-sql';
import { KEY_RE, composeFirewall, parseComposeOptions, parseFwRule, validateNetdetectSection } from './perimeter-wire';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { PerimeterService, badRequest, sum } from './perimeter.service';

/** The host-firewall policy key the network-security rules are saved as. */
export const NETWORK_SECURITY_POLICY_KEY = 'network-security';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Network security (decision 15): ordered host-firewall rules applied
 * through the existing host-firewall policy and two-person rollout, and
 * the endpoint's own network-threat detections (netdetect).
 */
@Injectable()
export class NetworkSecurityService {
  constructor(
    private readonly audit: AuditService,
    private readonly firewall: FirewallService,
    private readonly perimeter: PerimeterService,
    private readonly policies: AgentPolicyService,
  ) {}

  // ── Endpoint network detection (the agent `netdetect` section) ──────────

  /** The `netdetect` section the group's devices hold (null: off). */
  async detection(m: EntityManager, tenantId: string, group: unknown) {
    const g = typeof group === 'string' && group ? group : null;
    if (g !== null && !KEY_RE.test(g)) throw new BadRequestException('device_group is not a group');
    const current = await this.policies.targetFor(m, tenantId, g);
    const raw = current?.sections?.netdetect;
    let section: unknown = null;
    if (typeof raw === 'string' && raw) { try { section = JSON.parse(raw); } catch { section = null; } } else if (raw) section = raw;
    return { device_group: g, policy_version: current?.version ?? null, section,
      basis: 'Typed detectors over connection metadata on the endpoint: port scans, beaconing, indicator IPs and domains, unusual ports. Not a network IDS.' };
  }

  /** Publish a validated `netdetect` section for a group (other sections kept). */
  async publishDetection(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    if (group !== null && !KEY_RE.test(group)) throw new BadRequestException('device_group is not a group');
    const section = badRequest(() => validateNetdetectSection(b.section));
    const current = await this.policies.targetFor(m, tenantId, group);
    const policy = await this.policies.publish(m, tenantId, actor, { ...(current?.sections ?? {}), netdetect: section }, group);
    await auditAppend(this.audit, m, { tenantId, actor, action: 'perimeter.netdetect_published', targetType: 'agent_policy', targetId: String(policy.version),
      payload: { deviceGroup: group, enabled: section.enabled === true } });
    return { version: String(policy.version), device_group: group, section };
  }

  async listRules(m: EntityManager, tenantId: string) {
    return { items: (await m.query(LIST_FW_RULES_SQL, [tenantId])) ?? [] };
  }

  async saveRule(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const r = badRequest(() => parseFwRule(body));
    const existing: any[] = (await m.query(LIST_FW_RULES_SQL, [tenantId])) ?? [];
    if (!existing.some((x) => x.rule_key === r.rule_key) && existing.length >= 512) throw new BadRequestException('at most 512 rules');
    const [row] = returningRows(await m.query(UPSERT_FW_RULE_SQL, [tenantId, r.rule_key, r.name, r.position, r.direction, r.action,
      r.protocol, r.local_ports, r.remote_ports, r.remote_addresses, r.enabled, r.note, actor]));
    await auditAppend(this.audit, m, { tenantId, actor, action: 'perimeter.network_rule_saved', targetType: 'perimeter_fw_rule', targetId: r.rule_key, payload: r });
    return row;
  }

  async setEnabled(m: EntityManager, tenantId: string, actor: string, key: string, body: unknown) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad rule key');
    const enabled = isObj(body) ? body.enabled : undefined;
    if (typeof enabled !== 'boolean') throw new BadRequestException('enabled must be true or false');
    const rows = returningRows(await m.query(SET_FW_RULE_ENABLED_SQL, [tenantId, key, enabled, actor]));
    if (!rows.length) throw new NotFoundException(`No network rule ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: `perimeter.network_rule_${enabled ? 'enabled' : 'disabled'}`, targetType: 'perimeter_fw_rule', targetId: key });
    return rows[0];
  }

  async deleteRule(m: EntityManager, tenantId: string, actor: string, key: string) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad rule key');
    const rows = returningRows(await m.query(DELETE_FW_RULE_SQL, [tenantId, key]));
    if (!rows.length) throw new NotFoundException(`No network rule ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: 'perimeter.network_rule_deleted', targetType: 'perimeter_fw_rule', targetId: key });
    return { deleted: key };
  }

  async preview(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const opts = badRequest(() => parseComposeOptions(query));
    const rows: any[] = (await m.query(LIST_FW_RULES_SQL, [tenantId])) ?? [];
    const composed = badRequest(() => composeFirewall(rows, opts));
    const [saved] = (await m.query(GET_POLICY_SQL, [tenantId, NETWORK_SECURITY_POLICY_KEY])) ?? [];
    return {
      policy_key: NETWORK_SECURITY_POLICY_KEY, section: composed.document, section_text: composed.text, sha256: composed.sha256,
      summary: composed.summary,
      saved: saved ? { version: saved.version, sha256: saved.section_sha256, differs: saved.section_sha256 !== composed.sha256 } : null,
      core_permits: 'Every agent adds fixed permits in front of these rules: loopback, replies to permitted connections, DHCP, '
        + 'ICMPv6 neighbour discovery and the control-plane connection (a rule that would block it is refused on the device).',
    };
  }

  /**
   * Save the composed section as host-firewall policy `network-security`
   * and request a rollout for the device group. More than one device waits
   * for a second person (Host Firewall page or POST
   * agent-control/admin/firewall/rollouts/:id/approve).
   */
  async apply(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    const opts = badRequest(() => parseComposeOptions(b));
    const rows: any[] = (await m.query(LIST_FW_RULES_SQL, [p.tenantId])) ?? [];
    if (!rows.length) throw new BadRequestException('There are no network-security rules to apply.');
    const composed = badRequest(() => composeFirewall(rows, opts));
    const saved = await this.firewall.savePolicy(m, p, {
      policy_key: NETWORK_SECURITY_POLICY_KEY, name: 'Network security rules',
      description: 'Composed from Network Security rules (integrations/network-security).', document: composed.document,
    });
    const rollout = await this.firewall.requestRollout(m, p, {
      action: 'apply', policy_key: NETWORK_SECURITY_POLICY_KEY, device_group: b.device_group ?? null,
      reason: typeof b.reason === 'string' && b.reason ? b.reason : 'network-security rules applied',
    });
    return { policy: { policy_key: NETWORK_SECURITY_POLICY_KEY, version: saved.version, sha256: composed.sha256 }, rollout };
  }

  async status(m: EntityManager, tenantId: string) {
    const counts: any[] = (await m.query(COUNT_FW_RULES_SQL, [tenantId])) ?? [];
    const c = (f: (r: any) => boolean) => counts.filter(f).reduce((n, r) => n + Number(r.n), 0);
    const devices = await this.firewall.deviceStatus(m, tenantId);
    const states: Record<string, number> = {};
    for (const d of devices) states[d.state] = (states[d.state] ?? 0) + 1;
    const ev = await this.perimeter.counts24h(m, tenantId);
    const [saved] = (await m.query(GET_POLICY_SQL, [tenantId, NETWORK_SECURITY_POLICY_KEY])) ?? [];
    return {
      rules: { total: c(() => true), enabled: c((r) => r.enabled), block: c((r) => r.enabled && r.action === 'block'),
        allow: c((r) => r.enabled && r.action === 'allow'), inbound: c((r) => r.direction === 'inbound'), outbound: c((r) => r.direction === 'outbound') },
      policy: saved ? { policy_key: saved.policy_key, version: saved.version, sha256: saved.section_sha256 } : null,
      firewall_devices: { total: devices.length, by_state: states },
      health: await this.perimeter.moduleHealth(m, tenantId, ['firewall', 'netdetect']),
      last_24h: {
        detections: sum(ev, (r) => r.event_type === 'detection' && r.module === 'netdetect'),
        firewall_blocked: sum(ev, (r) => r.event_type === 'firewall_block' && r.status === 'blocked'),
        firewall_would_block: sum(ev, (r) => r.event_type === 'firewall_block' && r.status === 'detected'),
      },
      detection_basis: 'Endpoint detections from connection metadata (port scans, beaconing, indicator IPs and domains, unusual ports). '
        + 'No packet capture or payload inspection: this is not a network IDS appliance.',
      as_of: new Date().toISOString(),
    };
  }
}
