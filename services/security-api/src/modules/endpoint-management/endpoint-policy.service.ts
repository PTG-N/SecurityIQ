import { Injectable } from '@nestjs/common';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { ConnectorsService } from '../connectors/connectors.service';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';

/**
 * Central endpoint policy VISIBILITY (§7).
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * VISIBILITY, NOT ENFORCEMENT
 *
 * §7 says that where Wazuh already enforces a policy, SecurityIQ should
 * manage/display it through the Wazuh integration rather than reimplementing
 * enforcement. This service therefore READS: which agent groups exist, which
 * endpoints are in them, and which security capabilities each group implies.
 *
 * It does not write agent configuration, and there is no method here that
 * could. Two systems that both believe they own endpoint configuration produce
 * a fleet whose real state matches neither.
 * ══════════════════════════════════════════════════════════════════════════════
 */

export interface PolicyCapability {
  key: string;
  name: string;
  description: string;
  /** The Wazuh subsystem that actually enforces or performs this. */
  enforcedBy: string;
  /** Where SecurityIQ already consumes the resulting signal. */
  consumedBy: string;
}

/**
 * The corporate endpoint policy as §7 describes it.
 *
 * Declared as data so the console can show what a managed endpoint is supposed
 * to be doing, and name which system does it. Every entry maps to a Wazuh
 * capability that SecurityIQ already reads through the existing connector.
 */
export const CORPORATE_ENDPOINT_POLICY: PolicyCapability[] = [
  {
    key: 'fim',
    name: 'File Integrity Monitoring',
    description: 'Watch critical paths for creation, modification and deletion.',
    enforcedBy: 'Wazuh syscheck (agent configuration)',
    consumedBy: 'WazuhConnector.collectFim() → evidence and file telemetry',
  },
  {
    key: 'vulnerability_monitoring',
    name: 'Vulnerability monitoring',
    description: 'Match installed packages against known CVEs.',
    enforcedBy: 'Wazuh vulnerability detector (manager-side)',
    consumedBy: 'WazuhConnector.collectVulnerabilities() → vulnerability table and risk scoring',
  },
  {
    key: 'malware_monitoring',
    name: 'Malware monitoring',
    description: 'Rootkit detection, anomaly checks and malware rule matching.',
    enforcedBy: 'Wazuh rootcheck and ruleset; ClamAV where deployed on the endpoint',
    consumedBy: 'WazuhConnector.collectRootcheck() → detections; malware_scan verdicts',
  },
  {
    key: 'security_monitoring',
    name: 'Security event monitoring',
    description: 'Collect and evaluate security logs against the ruleset.',
    enforcedBy: 'Wazuh log collector and analysis engine',
    consumedBy: 'WazuhConnector.collectAlerts() → security_event and alert',
  },
  {
    key: 'configuration_assessment',
    name: 'Configuration assessment',
    description: 'Evaluate the endpoint against hardening benchmarks.',
    enforcedBy: 'Wazuh SCA (Security Configuration Assessment)',
    consumedBy: 'WazuhConnector.collectSca() → rule_result, preserving not-applicable',
  },
  {
    key: 'active_response',
    name: 'Active response',
    description: 'Run a configured containment command on the endpoint.',
    enforcedBy: 'Wazuh Active Response (ossec.conf command blocks)',
    consumedBy: 'EdrResponseService, behind SecurityIQ\'s eight decision gates',
  },
];

@Injectable()
export class EndpointPolicyService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly connectors: ConnectorsService,
  ) {}

  /**
   * Policy groups and their membership.
   *
   * Group membership comes from the projection already stored on `endpoint`,
   * so this answers without contacting Wazuh — and therefore keeps answering
   * when Wazuh is down, with `syncedAt` saying how current the answer is.
   */
  async groups(principal: Principal) {
    const rows = await this.ctx.manager.query(
      `SELECT g AS "group",
              COUNT(*)::int AS endpoints,
              COUNT(*) FILTER (WHERE agent_lifecycle_state = 'ACTIVE')::int AS active,
              COUNT(*) FILTER (WHERE agent_lifecycle_state = 'OFFLINE')::int AS offline,
              MAX(wazuh_synced_at) AS "syncedAt"
         FROM endpoint, unnest(
                CASE WHEN cardinality(wazuh_groups) = 0
                     THEN ARRAY['(no group)'] ELSE wazuh_groups END) AS g
        WHERE tenant_id = $1 AND wazuh_agent_id IS NOT NULL
        GROUP BY g ORDER BY endpoints DESC`,
      [principal.tenantId],
    );

    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    const reachable = wazuh ? (await wazuh.health()).health === 'healthy' : false;

    return {
      groups: rows,
      policy: CORPORATE_ENDPOINT_POLICY,
      enforcement: {
        owner: 'Wazuh',
        securityIqRole: 'visibility',
        note:
          'SecurityIQ displays policy and group membership. It does not write agent '
          + 'configuration — Wazuh owns enforcement, and two systems both believing they own '
          + 'endpoint configuration produce a fleet whose real state matches neither.',
      },
      wazuhReachable: reachable,
      dataState: rows.length ? 'LIVE' : 'NO DATA',
      note: rows.length
        ? null
        : 'No endpoint carries a Wazuh agent group yet. Run an agent sync, or confirm agents are '
          + 'assigned to groups on the manager.',
    };
  }

  /**
   * Per-capability coverage across the managed fleet.
   *
   * SecurityIQ cannot read each agent's ossec.conf through the manager API, so
   * this reports coverage by whether the SIGNAL each capability produces has
   * actually arrived — which is the honest measure anyway. A FIM policy that is
   * configured and producing nothing is not protecting anything.
   */
  async coverage(principal: Principal) {
    const tenantId = principal.tenantId;
    const m = this.ctx.manager;

    const [managed, fim, vulns, rootcheck, events, sca] = await Promise.all([
      m.query(`SELECT COUNT(*)::int AS c FROM endpoint
                WHERE tenant_id = $1 AND management_state = 'managed'`, [tenantId]),
      m.query(`SELECT COUNT(DISTINCT subject_id)::int AS c FROM evidence
                WHERE tenant_id = $1 AND evidence_type = 'file_integrity'`, [tenantId]),
      m.query(`SELECT COUNT(DISTINCT device_id)::int AS c FROM vulnerability
                WHERE tenant_id = $1`, [tenantId]),
      m.query(`SELECT COUNT(DISTINCT device_id)::int AS c FROM detection
                WHERE tenant_id = $1`, [tenantId]),
      m.query(`SELECT COUNT(DISTINCT device_id)::int AS c FROM security_event
                WHERE tenant_id = $1 AND source = 'WAZUH'`, [tenantId]),
      m.query(`SELECT COUNT(DISTINCT device_id)::int AS c FROM rule_result
                WHERE tenant_id = $1`, [tenantId]),
    ]);

    const total = Number(managed?.[0]?.c ?? 0);
    const pct = (n: number) => (total ? Math.round((n / total) * 1000) / 10 : null);
    const signal = (key: string, count: number) => {
      const capability = CORPORATE_ENDPOINT_POLICY.find((c) => c.key === key)!;
      return {
        ...capability,
        endpointsReporting: count,
        coveragePercent: pct(count),
      };
    };

    return {
      managedEndpoints: total,
      capabilities: [
        signal('fim', Number(fim?.[0]?.c ?? 0)),
        signal('vulnerability_monitoring', Number(vulns?.[0]?.c ?? 0)),
        signal('malware_monitoring', Number(rootcheck?.[0]?.c ?? 0)),
        signal('security_monitoring', Number(events?.[0]?.c ?? 0)),
        signal('configuration_assessment', Number(sca?.[0]?.c ?? 0)),
      ],
      meaning:
        'Coverage is measured by whether each capability\'s SIGNAL has arrived, not by reading '
        + 'agent configuration. A policy that is configured and producing nothing is not '
        + 'protecting anything, and this measure says so.',
      dataState: total ? 'LIVE' : 'NO DATA',
    };
  }
}
