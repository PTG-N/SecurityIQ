/**
 * Capability coverage map.
 *
 * Source: PTG SecurityIQ Strategy §1 — "Current State: Service & Capability
 * Mapping". Every module of the incumbent stack (CrowdStrike Falcon, Zscaler,
 * ManageEngine Endpoint Central) mapped to its open-source alternative, with
 * the strategy document's own honest assessment of where each falls short.
 *
 * This is encoded as DATA rather than prose for one reason: the strategy is
 * explicit that six of nine domains map cleanly, two require a staffing
 * commitment or an accepted trade-off, and one has no credible substitute at
 * all. A migration plan that loses track of which is which is how a capability
 * gap becomes a surprise during an incident.
 */

export type CoverageStatus =
  /** A production-proven open-source tool covers this. */
  | 'covered'
  /** Covered, but with a named, accepted limitation. */
  | 'partial'
  /** No tooling substitute — this is a staffing model, not a product gap. */
  | 'staffing_required'
  /** Genuine capability gap; no credible open-source equivalent today. */
  | 'gap'
  /** Explicitly out of scope / not applicable. */
  | 'not_applicable';

export interface CapabilityMapping {
  domain: 'endpoint_security' | 'network_web_security' | 'patch_asset_management';
  incumbent: string;
  module: string;
  monitoringFunction: string;
  openSourceAlternative: string;
  strength: string;
  shortfall: string;
  status: CoverageStatus;
  /** Which SecurityIQ dimension consumes this signal, where applicable. */
  dimension?: 'D1' | 'D2' | 'D3' | 'D4' | 'D5';
}

export const CAPABILITY_MAP: CapabilityMapping[] = [
  // ── §1.1 CrowdStrike Falcon — Endpoint Security ────────────────────────────
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Prevent (NGAV)',
    monitoringFunction: 'Malware/ransomware prevention',
    openSourceAlternative: 'Wazuh + ClamAV / YARA rules',
    strength: 'Solid signature and behavioural detection at zero licence cost.',
    shortfall: 'No cloud-scale ML model trained on billions of sensors; weaker zero-day catch rate.',
    status: 'partial', dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Insight (EDR)',
    monitoringFunction: 'Endpoint telemetry, attack timeline, forensics',
    openSourceAlternative: 'Wazuh (agent + manager)',
    strength: 'True EDR: process, file, registry and network telemetry with MITRE ATT&CK mapping built in.',
    shortfall: 'Rules/decoder based rather than a proprietary ML threat graph; needs tuning to cut false positives.',
    status: 'covered', dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon OverWatch (MDR)',
    monitoringFunction: '24x7 human threat hunting',
    openSourceAlternative: 'In-house SOC analysts using Wazuh data',
    strength: 'None — this is a staffing model, not a tooling gap.',
    shortfall: 'No open-source substitute exists; requires dedicated headcount or a third-party MDR retainer.',
    status: 'staffing_required',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Discover',
    monitoringFunction: 'Asset / IT hygiene visibility',
    openSourceAlternative: 'osquery (via Wazuh agent)',
    strength: 'Real-time, SQL-queryable inventory of hardware, software and users.',
    shortfall: 'Less polished shadow-IT discovery UI out of the box.',
    status: 'covered', dimension: 'D1',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Spotlight',
    monitoringFunction: 'Vulnerability management',
    openSourceAlternative: 'OpenVAS / Greenbone (GVM)',
    strength: '100,000+ actively updated NVT feed; strong OT/industrial protocol coverage.',
    shortfall: 'Scan-based and scheduled rather than continuous agent-based; scan windows need planning.',
    status: 'partial', dimension: 'D5',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Firewall Management',
    monitoringFunction: 'Centralised Windows Firewall policy',
    openSourceAlternative: 'Ansible + Group Policy',
    strength: 'Full control via playbooks; version-controlled policy.',
    shortfall: 'No single-pane visual console — policy state must be queried, not glanced at.',
    status: 'partial', dimension: 'D1',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Device Control',
    monitoringFunction: 'USB / removable media control',
    openSourceAlternative: 'USBGuard (Linux) + GPO (Windows) + Wazuh logging',
    strength: 'Functional policy enforcement.',
    shortfall: 'No unified cross-OS console; fragmented tooling.',
    status: 'partial', dimension: 'D2',
  },

  // ── §1.2 Zscaler — Network & Web Security (SSE) ────────────────────────────
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Platform Bundle (ZIA + ZPA)',
    monitoringFunction: 'SWG + ZTNA + DLP + CASB',
    openSourceAlternative: 'Squid/Privoxy (SWG) + NetBird / OpenZiti / Headscale (ZTNA)',
    strength: 'NetBird, OpenZiti and Headscale are genuinely production-grade ZTNA (WireGuard mesh, app-embedded overlay, OIDC).',
    shortfall: 'No global anycast PoP network — self-hosted proxy has real latency and scale limits for a distributed workforce; DLP/CASB parity is weak.',
    status: 'partial', dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Cyber Threat Protection',
    monitoringFunction: 'Sandbox detonation, IPS, DNS security',
    openSourceAlternative: 'Cuckoo Sandbox + Suricata (IPS)',
    strength: 'Cuckoo gives genuine malware detonation; Suricata is a mature IPS engine.',
    shortfall: 'No cloud-scale, always-current threat intel feed backing detections.',
    status: 'partial', dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'ZDX Advanced (DEM)',
    monitoringFunction: 'End-to-end user experience monitoring',
    openSourceAlternative: 'Prometheus + Grafana + Netdata',
    strength: 'Deep infrastructure and application metrics; fully customisable dashboards.',
    shortfall: 'Does not natively correlate device to ISP to SSE to SaaS the way ZDX does — that correlation layer would need custom build.',
    status: 'partial', dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Browser Isolation',
    monitoringFunction: 'Remote browser isolation for risky sites',
    openSourceAlternative: 'No strong direct open-source equivalent',
    strength: '—',
    shortfall: 'Genuine capability gap; closest options (self-hosted noVNC-based isolation) are immature.',
    status: 'gap',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Portal 2.0',
    monitoringFunction: 'Unified admin console',
    openSourceAlternative: 'Native dashboards per tool, or a custom aggregation layer',
    strength: "Each tool's own console is capable.",
    shortfall: 'No single pane of glass unless a custom aggregation app is built.',
    // This is the one SecurityIQ itself answers — see the note below.
    status: 'covered',
  },

  // ── §1.3 ManageEngine Endpoint Central — Patch & Asset Management ──────────
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central',
    module: 'Endpoint Central (Endpoints)',
    monitoringFunction: 'UEM: patch, software deploy, config, inventory',
    openSourceAlternative: 'Ansible (patch/config) + osquery (inventory)',
    strength: 'Agentless patch orchestration; version-controlled playbooks; free at any scale.',
    shortfall: 'No polished self-service portal or drag-and-drop software deployment UI.',
    status: 'partial', dimension: 'D5',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central',
    module: 'Endpoint Central (Servers)',
    monitoringFunction: 'Server patch / config lifecycle',
    openSourceAlternative: 'Ansible + Foreman/Katello (optional)',
    strength: 'The same engine handles servers and desktops consistently.',
    shortfall: 'Maintenance-window scheduling needs to be built into playbooks or AWX schedules.',
    status: 'covered', dimension: 'D5',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central',
    module: 'Administrator Licenses (RBAC)',
    monitoringFunction: 'Role-based console access',
    openSourceAlternative: 'AWX RBAC + Wazuh RBAC (native)',
    strength: 'Both tools ship native RBAC — no extra cost per admin seat.',
    shortfall: 'Two separate RBAC systems to administer unless a unified console is built.',
    status: 'covered',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central',
    module: 'Multi-Language Pack',
    monitoringFunction: 'Console / notification localisation',
    openSourceAlternative: 'Not applicable — low priority',
    strength: '—',
    shortfall: 'Wazuh/AWX consoles are English-only; low business impact for an internal admin tool.',
    status: 'not_applicable',
  },
];

/**
 * What SecurityIQ itself contributes.
 *
 * §2.1 of the strategy names the unified console as a Phase-2 enhancement:
 * "A unified custom dashboard aggregating all three via API is a viable Phase-2
 * enhancement, not a Phase-1 requirement." That is precisely what this platform
 * is — the correlation and governance layer above Wazuh, GVM and AWX, not a
 * replacement for any of them.
 */
export const SECURITYIQ_CONTRIBUTION = [
  {
    capability: 'Single pane of glass',
    addresses: 'Zscaler Portal 2.0 / two separate RBAC systems',
    detail: 'One console and one capability-based RBAC model across Wazuh, GVM and AWX.',
  },
  {
    capability: 'Cross-tool correlation',
    addresses: 'ZDX device-to-SaaS correlation gap',
    detail: 'Correlates EDR telemetry, scan findings and patch state onto one endpoint identity.',
  },
  {
    capability: 'Explainable risk scoring',
    addresses: 'Falcon Spotlight prioritisation',
    detail: 'Control-aware composite risk with an identity-confidence gate and a control waterfall.',
  },
  {
    capability: 'AI agent governance',
    addresses: 'Not covered by any incumbent tool',
    detail: 'Discovery, intent verification and guardrails for AI agents running on the estate.',
  },
  {
    capability: 'Governed response',
    addresses: 'Fragmented enforcement across three consoles',
    detail: 'Eight decision gates and graded automation before any AWX playbook is triggered.',
  },
];

export function coverageSummary() {
  const by = (status: CoverageStatus) => CAPABILITY_MAP.filter((c) => c.status === status).length;
  const scored = CAPABILITY_MAP.filter((c) => c.status !== 'not_applicable').length;
  return {
    totalModules: CAPABILITY_MAP.length,
    covered: by('covered'),
    partial: by('partial'),
    staffingRequired: by('staffing_required'),
    gap: by('gap'),
    notApplicable: by('not_applicable'),
    // Deliberately counts 'partial' separately from 'covered'. Reporting a
    // partial as covered is how an accepted trade-off quietly becomes an
    // assumed capability.
    fullyCoveredPct: scored ? Math.round((by('covered') / scored) * 100) : 0,
  };
}
