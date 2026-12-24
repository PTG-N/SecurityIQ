import { AgentEventStore, PostgresEventStore } from '../event-store/event-store';
import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { POLICY_GROUP_TARGETS_SQL } from '../agent-control/wire/fleet-sql';

/**
 * Central endpoint policy VISIBILITY (§7), for the SecurityIQ agent.
 *
 * Policy is authored and signed in Agent Fleet (agent-control); each device
 * group receives its group's newest policy, else the tenant default. This
 * service READS: which groups exist, how many devices target each, and which
 * capability each agent module provides. Coverage is measured by whether each
 * module's SIGNAL has actually arrived, which is the honest measure: a module
 * that is configured and producing nothing is not protecting anything.
 */

export interface PolicyCapability {
  key: string;
  name: string;
  description: string;
  /** The agent module that performs it (docs/agent/CONTRACTS.md "Modules"). */
  module: string;
  /** Policy section that configures it. */
  policySection: string;
  /** Where the console reads the resulting signal. */
  signal: string;
}

export const CORPORATE_ENDPOINT_POLICY: PolicyCapability[] = [
  { key: 'telemetry', name: 'Endpoint telemetry and FIM', module: 'telemetry', policySection: 'telemetry',
    description: 'Stream process, file, network, registry and logon events; watch critical paths.',
    signal: 'security_event rows from the agent (process, file, network, logon types)' },
  { key: 'malware_prevention', name: 'Malware detection and quarantine', module: 'prevent', policySection: 'prevent',
    description: 'On-access and scheduled scanning with signed hash sets and YARA rules; canaries; automatic quarantine of high and critical detections.',
    signal: 'scan_result and detection events from the agent' },
  { key: 'configuration_assessment', name: 'Configuration assessment', module: 'posture', policySection: 'posture',
    description: 'Evaluate the device against the posture rule bundle (encryption, firewall, integrity, Secure Boot and more).',
    signal: 'rule_result rows from the agent\'s posture reports' },
  { key: 'asset_inventory', name: 'Asset inventory', module: 'inventory', policySection: 'inventory',
    description: 'Services, users, local administrators and listening ports, diffed hourly; scheduled collect queries (such as installed software) add their diffs.',
    signal: 'inventory change history (change_event) from the agent' },
  { key: 'patch_assessment', name: 'Patch assessment', module: 'patch', policySection: 'patch',
    description: 'Assess missing OS updates; install only through approved INSTALL_PATCHES inside maintenance windows.',
    signal: 'patch_status events from the agent' },
  { key: 'response', name: 'Response', module: 'respond', policySection: 'respond',
    description: 'Kill, block, quarantine and isolate on a signed command that passed the eight decision gates.',
    signal: 'respond module health in the heartbeat; response_action events' },
];

@Injectable()
export class EndpointPolicyService {
  constructor(private readonly ctx: TenantContext, private readonly store: AgentEventStore = new PostgresEventStore()) {}

  /** Device groups with a policy, their newest version and device count (from agent-control). */
  async groups(principal: Principal) {
    const rows = (await this.ctx.manager.query(POLICY_GROUP_TARGETS_SQL, [principal.tenantId])) ?? [];
    const groups = rows.map((r: any) => ({
      group: r.device_group ?? '(tenant default)', latestVersion: String(r.latest_version), endpoints: Number(r.devices),
    }));
    return {
      groups,
      policy: CORPORATE_ENDPOINT_POLICY,
      enforcement: {
        owner: 'SecurityIQ agent',
        securityIqRole: 'author, sign and enforce',
        note: 'Policies are authored, signed and published in Agent Fleet → Policies. Each agent verifies the signature and '
          + 'applies the policy of its device group, or the tenant default; it reports the version it applied in its heartbeat.',
      },
      dataState: groups.length ? 'LIVE' : 'NO DATA',
      note: groups.length ? null : 'No agent policy has been published yet. Publish one in Agent Fleet → Policies.',
    };
  }

  /** Per-capability coverage across enrolled devices, by signal arrival in the last 7 days. */
  async coverage(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;
    const one = async (sql: string) => Number((await m.query(sql, [tenantId]))?.[0]?.c ?? 0);
    const agentEvents = (types: string[]) =>
      `SELECT COUNT(DISTINCT device_id)::int AS c FROM security_event
        WHERE tenant_id = $1 AND source = 'AGENT' AND occurred_at >= now() - interval '7 days'
          AND event_type IN (${types.map((t) => `'${t}'`).join(', ')})`;

    const [enrolled, telemetry, prevent, posture, inventory, patch, respond] = await Promise.all([
      one(`SELECT COUNT(*)::int AS c FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked'`),
      // Raw telemetry lives in the event store (ClickHouse in pipeline mode; docs/agent/EVENT-PIPELINE.md).
      this.store.count({ tenantId, since: new Date(Date.now() - 7 * 86_400_000), limit: 1, types: ['process_start', 'process_exit', 'file_create',
        'file_modify', 'file_delete', 'file_rename', 'fim_change', 'network_connect', 'network_listen', 'dns_query', 'registry_set', 'registry_delete',
        'logon', 'logoff'] }, m).then((c) => c.devices),
      one(agentEvents(['scan_result', 'detection'])),
      one(`SELECT COUNT(DISTINCT device_id)::int AS c FROM rule_result WHERE tenant_id = $1 AND evaluated_at >= now() - interval '7 days'`),
      one(`SELECT COUNT(DISTINCT subject_id)::int AS c FROM change_event
            WHERE tenant_id = $1 AND source = 'AGENT' AND subject_type = 'endpoint' AND first_observed_at >= now() - interval '7 days'`),
      one(agentEvents(['patch_status'])),
      one(`SELECT COUNT(*)::int AS c FROM agent_heartbeat h JOIN device_agent a ON a.tenant_id = h.tenant_id AND a.device_id = h.device_id
            WHERE h.tenant_id = $1 AND a.status <> 'revoked' AND jsonb_typeof(h.module_health) = 'array'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(h.module_health) x
                           WHERE x ->> 'module' = 'respond'
                             AND regexp_replace(lower(coalesce(x ->> 'state', '')), '^health_state_', '') = 'healthy')`),
    ]);

    const counts: Record<string, number> = {
      telemetry, malware_prevention: prevent, configuration_assessment: posture,
      asset_inventory: inventory, patch_assessment: patch, response: respond,
    };
    const pct = (n: number) => (enrolled ? Math.round((n / enrolled) * 1000) / 10 : null);
    return {
      enrolledAgents: enrolled,
      capabilities: CORPORATE_ENDPOINT_POLICY.map((c) => ({ ...c, endpointsReporting: counts[c.key], coveragePercent: pct(counts[c.key]) })),
      meaning:
        'Coverage is whether each module\'s SIGNAL arrived from a device in the last 7 days (response: the respond module '
        + 'reports healthy now), over enrolled, non-revoked agents. Inventory reports only changes after its first sweep, '
        + 'so a quiet device can read low there.',
      dataState: enrolled ? 'LIVE' : 'NO DATA',
    };
  }
}
