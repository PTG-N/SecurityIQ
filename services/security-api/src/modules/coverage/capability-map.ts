/**
 * Capability coverage map: incumbent commercial tools → the SecurityIQ agent
 * (decision 13, 14 Dec 2026).
 *
 * Every module of the incumbent stack (CrowdStrike Falcon, Zscaler,
 * ManageEngine Endpoint Central) is mapped to the SecurityIQ agent modules and
 * platform features that replace it, with an honest status and shortfall.
 * Sources: docs/agent/STATUS.md (what is built and where it has run) and
 * docs/agent/proposals/prevent-clamav-parity.md (the prevent module).
 *
 * Encoded as DATA so the console shows it and the specs can stop it drifting:
 * a capability gap that nobody tracks becomes a surprise during an incident.
 * Change a status only with the STATUS.md evidence that justifies it.
 */

export type CoverageStatus =
  /** The SecurityIQ agent and platform cover this, with the named shortfall. */
  | 'covered'
  /** Partly covered: some of the function is built, the rest is named. */
  | 'partial'
  /** Not covered today. `decisionPending` says whether a decision is awaited. */
  | 'gap'
  /** Deliberately not something a product replaces (a service, or not needed). */
  | 'out_of_scope';

export type AgentModule =
  | 'telemetry' | 'prevent' | 'respond' | 'inventory' | 'patch' | 'software' | 'collect' | 'posture' | 'agent'
  // Decision 14 (batch Z): private access and web filtering.
  | 'access' | 'webfilter'
  // Decision 14 (batch F1): device control.
  | 'devicecontrol'

  // Decision 14 (batch F3): configuration enforcement.
  | 'config'
  // Decision 14 (batch F2): managed host firewall.
  | 'firewall'
  // Decision 14 (batch D1): digital experience monitoring.
  | 'experience'
  // Decision 15: endpoint network detection and data loss prevention.
  | 'netdetect' | 'dlp'
  // Decision 14 (batch D2): view-only remote assistance.
  | 'assist'
  // Decision 15 (lane vulnmgmt): container image inventory.
  | 'containers'
  // Decision 17 (SME EPP-01): Windows App Control.
  | 'appcontrol'
  // Decision 17 (SME MGT-02.1, EPP-04): BitLocker escrow and the ransomware guard.
  | 'bitlocker' | 'ransomguard';

export interface CapabilityMapping {
  domain: 'endpoint_security' | 'network_web_security' | 'patch_asset_management';
  incumbent: string;
  module: string;
  monitoringFunction: string;
  /** What SecurityIQ provides for it: agent modules and platform features. */
  securityIq: string;
  /** Agent modules involved (docs/agent/CONTRACTS.md "Modules"); empty for platform-only or gaps. */
  agentModules: AgentModule[];
  status: CoverageStatus;
  /** True when the gap waits on a programme decision rather than on build work. */
  decisionPending: boolean;
  shortfall: string;
  /** Which SecurityIQ dimension consumes this signal, where applicable. */
  dimension?: 'D1' | 'D2' | 'D3' | 'D4' | 'D5';
}

export const CAPABILITY_MAP: CapabilityMapping[] = [
  // ── CrowdStrike Falcon: endpoint security ──────────────────────────────────
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Prevent (NGAV)',
    monitoringFunction: 'Malware and ransomware prevention',
    securityIq: 'prevent: signed hash sets (SHA-256, SHA-1, MD5), a YARA subset with pe/elf/macho modules, zip/gzip/tar archives, '
      + 'ransomware canaries; on-access after write and scheduled scans. respond: automatic quarantine of high and critical detections (decision 10).',
    agentModules: ['prevent', 'respond'], status: 'partial', decisionPending: false,
    shortfall: 'No machine-learning prevention; no pre-execution blocking (blocked programs are killed after they start; macOS needs the '
      + 'Endpoint Security entitlement); no rar, 7z, OLE2 or PDF parsing and no unpacking. Unit tests and the local pilot only, no VM run.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Ransomware protection (SME EPP-04)',
    monitoringFunction: 'Detect mass encryption and stop the process tree; shadow-copy deletion',
    securityIq: 'Decision 17, SME EPP-04 (docs/agent/BITLOCKER-RANSOMWARE.md 3). ransomguard: one process tree encrypting or renaming '
      + 'min_files files within a window (content sampled: no longer matching its type), shadow-copy or backup-catalogue deletion, or a '
      + 'canary touch raises a critical detection; protect mode stops the whole tree (respond), quarantines its program and isolates '
      + 'when policy says auto. Allow-list of backup, compression and build tools by image and folder; safe mode, the ransomware_guard '
      + 'kill switch and the breaker leave it detecting only. Console: Endpoint Security -> Ransomware with measured stop times.',
    agentModules: ['ransomguard', 'respond', 'prevent'], status: 'partial', decisionPending: false,
    shortfall: 'User mode, no driver: it reacts after file telemetry (about 1 s on Windows), so some files change before the stop; '
      + 'thresholds are SME "[to agree]" values measured with the safe simulator on CI runners (Windows ETW, Linux fanotify), not on '
      + 'a pilot laptop; Linux needs root for its close-write sensor; macOS has no file attribution.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Insight (EDR)',
    monitoringFunction: 'Endpoint telemetry, attack timeline, response',
    securityIq: 'telemetry: process, file, network, registry, logon and DNS events (ETW, netlink, inotify; polling on macOS). '
      + 'respond: kill, block, quarantine, isolate through the eight decision gates. Platform: detection engine, unified timeline.',
    agentModules: ['telemetry', 'respond'], status: 'partial', decisionPending: false,
    shortfall: 'No machine-learning threat graph. macOS telemetry is polled and has no DNS or image-load events. One Windows VM run so far; '
      + 'WFP isolation and Linux and macOS telemetry have not run on a VM.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Real Time Response',
    monitoringFunction: 'Live investigation and evidence collection',
    securityIq: 'collect: RUN_APPROVED_QUERY against a closed, signed query catalogue (no SQL) and COLLECT_ARTEFACT evidence bundles, '
      + 'uploaded and hash-checked; collection is gated and audited.',
    agentModules: ['collect'], status: 'partial', decisionPending: false,
    shortfall: 'No interactive shell, by design (rule 1: no generic execution): only catalogue queries and bundles. Some queries need systemd or utmp on Linux.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon OverWatch (MDR)',
    monitoringFunction: '24x7 human threat hunting',
    securityIq: 'Not a product capability. SecurityIQ supplies the data, hunting search and governed response an in-house SOC would use.',
    agentModules: [], status: 'out_of_scope', decisionPending: false,
    shortfall: 'A managed service, not software: it needs SOC headcount or a third-party MDR retainer.',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Intelligence and IOC management',
    monitoringFunction: 'Threat intelligence, IOC matching and retro-hunts',
    securityIq: 'Platform (decision 15, soc lane): an in-house indicator store (hashes, domains, IPs, URLs with confidence, TLP, provenance '
      + 'and expiry) fed by data files on a schedule, Ed25519-signed offline bundles and manual indicators; campaigns and actors; every '
      + 'agent event matched on the server (file SHA-256, remote IP, DNS name, URL), file-hash retro-hunts over stored events, alerts, incidents. '
      + 'Production feeds, curation and a signed device-side indicator set (lane ti, docs/agent/THREAT-INTEL.md).',
    agentModules: ['telemetry', 'prevent', 'webfilter', 'firewall'], status: 'partial', decisionPending: false,
    shortfall: 'No analyst-written intelligence reports or adversary profiles beyond imported STIX. Matching runs on the server about a '
      + 'minute after the event. A signed indicator set is pushed to devices (prevent blocks high-confidence hashes; webfilter and firewall '
      + 'are audit-only by default). No free commercial hash feed is on by default (abuse.ch hash feeds need a licence). Full set versions '
      + 'only, no deltas. Local pilot only, no VM run.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Discover',
    monitoringFunction: 'Asset and IT hygiene visibility',
    securityIq: 'inventory: services, users, local administrators and listening ports, diffed hourly. collect: installed software '
      + 'and other catalogue queries, on demand or scheduled. posture: encryption, firewall, integrity, Secure Boot, screen lock, admin count.',
    agentModules: ['inventory', 'collect', 'posture'], status: 'partial', decisionPending: false,
    shortfall: 'Sees only devices with an agent: no network discovery of unmanaged devices. Installed software is reported only when '
      + 'the query catalogue schedules it. Inventory has run in unit tests only.',
    dimension: 'D1',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Spotlight',
    monitoringFunction: 'Vulnerability management',
    securityIq: 'CVE matching (decision 14, batch V1): inventory sends the full software inventory, OS build and installed KBs; '
      + 'the server matches it against OSV (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky), NVD, the Microsoft Security Update Guide '
      + 'and CISA KEV, with findings fixed only when a later inventory proves it. patch reports missing OS updates. '
      + 'Network scanner (batch V2): SecurityIQ scanner nodes probe approved internal ranges with signed, approved jobs '
      + '(discovery, TCP ports, service fingerprints with CPEs matched to CVEs, TLS, HTTP and weak-configuration checks), '
      + 'so devices without the agent are assessed too; findings are validated closed by rescan. '
      + 'Decision 15: web scans (non-destructive HTTP checks), container images on Linux hosts (containers module, dpkg and apk '
      + 'images matched against OSV), dispositions with expiry, observation history, EPSS in the risk score and a validation SLA.',
    agentModules: ['inventory', 'patch', 'containers'], status: 'covered', decisionPending: false,
    shortfall: 'Third-party applications match on NVD version ranges (medium confidence); Linux distributions other than Debian, '
      + 'Ubuntu and the RHEL family are not matched. The scanner is TCP only (no UDP services) and fingerprints versions from '
      + 'banners only. Container images: rpm-based images and containerd-only stores are not inventoried. '
      + 'None of it has run on real fleet machines or the internal network yet (CI only).',
    dimension: 'D5',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Firewall Management',
    monitoringFunction: 'Centralised host firewall policy',
    securityIq: 'Decision 14, batch F2 (docs/agent/HOST-FIREWALL.md). firewall module: ordered rule groups and rules (direction, '
      + 'action, protocol, ports, remote address ranges, program on Windows, network profile on Windows) and a default inbound '
      + 'action, enforced only by a signed command in objects SecurityIQ owns (Windows filtering platform sublayer, an nftables '
      + 'table, a pf anchor); audit mode; automatic rollback when the device loses the control plane after a change; the control-'
      + 'plane connection is always kept open and policies that would block it are refused; drift and blocked-connection events. '
      + 'Console: Host Firewall, with two-person approval for rollouts to more than one device. posture still reports whether the '
      + 'OS firewall is enabled (EP-FW-002).',
    agentModules: ['firewall', 'posture'], status: 'partial', decisionPending: false,
    shortfall: 'Rules by IP address and CIDR only, no FQDN rules; program rules on Windows only, publisher rules not enforced; '
      + 'network profiles on Windows only. Blocked-connection events from the kernel on Linux only (Windows and macOS report '
      + 'would-be blocks in audit mode only). Windows drift detection sees removed filters, not filters added to our sublayer. '
      + 'Proven end to end on Linux in the local pilot; Windows filters only on a disposable CI runner, macOS pf not run at all.',
    dimension: 'D1',
  },
  {
    domain: 'endpoint_security', incumbent: 'ManageEngine Endpoint Central', module: 'Application Control Plus (App Control, SME EPP-01)',
    monitoringFunction: 'Block unapproved programs before they run (allow-listing)',
    securityIq: 'Decision 17, SME EPP-01 (docs/agent/APP-CONTROL.md). appcontrol module: Windows App Control for Business policies '
      + 'compiled by the server from typed rules (publisher, Authenticode hash, admin-writable folder; publisher and hash deny), '
      + 'Windows, Microsoft-signed code, all drivers and the agent always allowed; SecurityIQ-owned multiple-policy IDs, applied '
      + 'only by a signed command after the agent re-checks the XML; audit then enforce; removal returns the device to its previous '
      + 'policies. Safe mode, the app_control kill switch and the breaker switch enforcement to audit. Console: App Control, with '
      + 'two-person approval for enforce mode, audit ("would have been blocked") and block events, and rules suggested from audit.',
    agentModules: ['appcontrol'], status: 'partial', decisionPending: false,
    shortfall: 'Windows 10 1903+, Windows 11 and Server 2022+ only (not Home, no macOS or Linux); scripts are not restricted; no '
      + 'driver hold or scan before start (EPP-03 not built); removal needs a restart before Windows 11 24H2; a local administrator '
      + 'can remove the policy (reported). Proven end to end with a fixture backend in the local pilot and on a disposable GitHub '
      + 'Windows runner; not run on a pilot laptop or the compatibility suite.',
    dimension: 'D2',
  },
  {
    domain: 'endpoint_security', incumbent: 'CrowdStrike Falcon', module: 'Falcon Device Control',
    monitoringFunction: 'USB and removable media control',
    securityIq: 'Decision 14, batch F1 (docs/agent/DEVICE-CONTROL.md): devicecontrol module. Inventory and connect, block and '
      + 'disconnect events (vendor, product, serial, class, user) for USB storage, phones and cameras, CD/DVD, Bluetooth file '
      + 'transfer and other USB classes; per-class allow, audit, read-only or block with allow lists, approved encrypted models, '
      + 'per-group overrides and a user message; two-person, single-use, expiring exceptions removed by the device itself, even '
      + 'offline. Enforced only by a signed command naming the exact policy section. Windows: device-installation and '
      + 'removable-storage policies and device-node disable; Linux: USB authorization per interface and read-only block devices. '
      + 'Keyboards, mice, hubs and the system disk are never blocked; break glass per device. Console: Device Control.',
    agentModules: ['devicecontrol'], status: 'partial', decisionPending: false,
    shortfall: 'User mode only, no kernel filter: macOS has no pre-mount block (a blocked disk is ejected after it mounts, other '
      + 'classes are monitored only) because that needs an Endpoint Security system extension; on Linux a device plugged in while '
      + 'the agent is stopped is not blocked until it starts (unless strict mode is on). Windows read-only is class-wide. Bluetooth '
      + 'control covers file transfer only (Windows); no file content inspection or shadow copies. Unit tests and the local pilot '
      + 'with a simulated device only; not run on real machines with real USB devices.',
    dimension: 'D2',
  },


  // ── Zscaler: network and web security ──────────────────────────────────────
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Platform Bundle (ZIA + ZPA)',
    monitoringFunction: 'Secure web gateway, zero-trust network access, DLP, CASB',
    securityIq: 'Decision 14, batch Z (docs/agent/ZTNA-SWG-DESIGN.md). Private access: access module (loopback PAC/CONNECT, SOCKS5 '
      + 'and per-app forwards; each connection one HTTP/2 stream over mTLS to a SecurityIQ access gateway) and accessgw, which '
      + 'decides every connection from command-key-signed policy (app, device group, signed-in users, isolation, posture, agent '
      + 'health) and closes open connections a refresh denies. Web filtering: webfilter module (loopback DNS filter with block '
      + 'and allow lists, signed category lists, safe search, CNAME-cloaking check; optional SNI check). Console: Access.',
    agentModules: ['access', 'webfilter'], status: 'partial', decisionPending: false,
    shortfall: 'No global PoP network: we run our own gateways, and phase 1 needs the device to reach the gateway directly '
      + '(corporate network or VPN); the no-inbound-port relay is phase 2. TCP apps only, and only for clients that use the proxy, '
      + 'SOCKS or a forward (no transparent capture without a network driver). Web filtering is DNS and SNI only: no TLS '
      + 'inspection, URL paths, sandboxing or CASB, and an application with its own DNS-over-HTTPS bypasses it. DLP is endpoint '
      + 'DLP only (decision 15, dlp module: removable media and watched folders; no browser uploads, email or cloud apps). Per-user '
      + 'rules use the users logged in on the device, not an IdP login per connection. Managed devices only. Category data is '
      + 'only as good as the list we publish. Unit, integration and local-pilot tests only; no VM run.',
    dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Cyber Threat Protection',
    monitoringFunction: 'Sandbox detonation, IPS, DNS security',
    securityIq: 'webfilter blocks DNS lookups of listed and categorised domains (including malware and phishing categories from '
      + 'the signed category list) and of names whose CNAME chain reaches one. telemetry records DNS queries on Windows and Linux. '
      + 'Decision 15: netdetect flags port scans, beaconing, indicator IPs and domains and unusual ports on the endpoint from '
      + 'connection metadata (Console: Perimeter).',
    agentModules: ['webfilter', 'telemetry', 'netdetect'], status: 'partial', decisionPending: true,
    shortfall: 'DNS (and optional SNI) blocking only. No file sandbox and no IPS: no decision has been taken on either; netdetect '
      + 'detects from connection metadata and blocks nothing (no packet inspection). Threat '
      + 'domains are only as current as the category list we publish.',
    dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'ZDX Advanced (DEM)',
    monitoringFunction: 'End-to-end user experience monitoring',
    securityIq: 'Decision 14, batch D1 (docs/agent/EXPERIENCE.md). experience module: device health aggregates (CPU, memory, '
      + 'disk use and queue, battery, boot and logon time, crash and hang counts per application name), network experience '
      + '(gateway round trip and loss, DNS time, Wi-Fi signal and link rate) and synthetic https probes to up to 32 '
      + 'policy-listed internal and SaaS targets (DNS, connect, TLS, time to first byte, status), directly or through the '
      + 'SecurityIQ access gateway. A 0-100 score per device from documented components, fleet views by site, network, '
      + 'application and OS build, and alerts when a probe or a group score degrades. Aggregates only: no window titles, '
      + 'browsed URLs, keystrokes, screenshots, file names or per-user usage. Console: Experience.',
    agentModules: ['experience'], status: 'partial', decisionPending: false,
    shortfall: 'No hop-by-hop network path trace, no browser page-load or call-quality (voice and video) metrics, no '
      + 'end-user notifications or self-help. Not collected: battery health on Windows; battery, disk queue, boot time and '
      + 'Wi-Fi on macOS (macOS CPU is a load-average approximation); logon time on Linux. Probes measure from internal '
      + 'devices only (no cloud vantage points). Proven end to end on Linux in the local pilot; Windows and macOS collectors '
      + 'only on CI runners, not run on real machines.',
    dimension: 'D4',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Browser Isolation',
    monitoringFunction: 'Remote browser isolation for risky sites',
    securityIq: 'None.',
    agentModules: [], status: 'gap', decisionPending: true,
    shortfall: 'Genuine capability gap: no remote browser isolation (out of scope for now in REPLACEMENT-PLAN.md; the web filter blocks by DNS and SNI only).',
  },
  {
    domain: 'network_web_security', incumbent: 'Zscaler', module: 'Portal 2.0',
    monitoringFunction: 'Unified admin console',
    securityIq: 'The SecurityIQ console: Agent Fleet (enrolment, signed policies, releases, commands), endpoint pages, risk, audit.',
    agentModules: [], status: 'covered', decisionPending: false,
    shortfall: 'The Access section administers private apps, gateways, access rules and shows connections and web blocks; '
      + 'web-filter lists are set in the signed agent policy (no list editor yet).',
  },

  // ── ManageEngine Endpoint Central: patch and asset management ──────────────
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Endpoint Central (Endpoints)',
    monitoringFunction: 'UEM: patch, software deployment, configuration, inventory',
    securityIq: 'patch: assessment and INSTALL_PATCHES in maintenance windows (Windows Update Agent, apt, dnf, softwareupdate). '
      + 'software: allow/deny drift, approved install and uninstall from the signed package catalogue. collect: installed software.',
    agentModules: ['patch', 'software', 'collect'], status: 'partial', decisionPending: false,
    shortfall: 'Software install and uninstall are MSI only on Windows and refused on Linux and macOS. Configuration is enforced only '
      + 'for the fixed catalogue (see Configuration Management). '
      + 'Windows Update and softwareupdate have not run on a VM.',
    dimension: 'D5',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Endpoint Central (Servers)',
    monitoringFunction: 'Server patch and configuration lifecycle',
    securityIq: 'patch on Linux servers (apt, dnf) with maintenance windows, auto-approval rules and dry run; gated installs.',
    agentModules: ['patch'], status: 'partial', decisionPending: false,
    shortfall: 'No server provisioning; configuration enforcement only for the fixed catalogue (sshd, sysctl, auditd, automatic updates). '
      + 'apt checked read-only in the sandbox; dnf in fixture tests only.',
    dimension: 'D5',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Device Control Plus',
    monitoringFunction: 'Peripheral and USB device control, temporary access, device audit',
    securityIq: 'The devicecontrol module (as for Falcon Device Control): device inventory and audit trail, per-class and per-device '
      + 'policy per device group, and temporary access through the two-person response approval, expiring on the device.',
    agentModules: ['devicecontrol'], status: 'partial', decisionPending: false,
    shortfall: 'Same limits as Falcon Device Control above (no macOS pre-mount block, user mode only, no file shadowing). No '
      + 'end-user self-service request portal: exceptions are requested by an operator in the console. Not run on real machines.',
    dimension: 'D2',
  },
  {
    // Decision 14, batch D2 (docs/agent/REMOTE-ASSISTANCE.md).
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Remote Control',
    monitoringFunction: 'Remote assistance: see and control a user\'s desktop to help them',
    securityIq: 'The assist module: VIEW-ONLY screen sharing. The logged-in user accepts a prompt naming the technician and reason '
      + '(default No); an always-on-top bar with Stop sharing shows while sharing; changed screen tiles go outbound to a relay in the '
      + 'access gateway over TLS 1.3 with a pinned certificate (no inbound port). Optional second approver, signed single-use START '
      + 'bound to device, technician, relay and end time, and every step in the audit chain.',
    agentModules: ['assist'], status: 'partial', decisionPending: true,
    shortfall: 'View only: no remote control (keyboard and mouse), which needs an architect decision that does not exist; no remote '
      + 'shell, file transfer or scripts (out of scope by rule). No unattended access. Windows only: macOS and Linux desktops are '
      + 'not supported. No recording, chat or clipboard. Low frame rate (up to 5 per second). Real capture, bar and prompt ran on a '
      + 'CI Windows runner only; the helper started from the agent service in a user session has not run on a real laptop.',
    dimension: 'D5',
  },
  {
    // Decision 17 (docs/agent/BITLOCKER-RANSOMWARE.md 2).
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'BitLocker Management (SME MGT-02.1)',
    monitoringFunction: 'Disk encryption status, recovery-key escrow and retrieval',
    securityIq: 'bitlocker: per-volume protection, method and protectors through the BitLocker WMI provider (one fixed script); '
      + 'recovery passwords escrowed in a sealed message over mTLS and stored envelope-encrypted (local key in the pilot, Key Vault '
      + 'in production); control MGT-02.1 "disk encrypted and recovery key escrowed" per device (RPT-01 CSV, ZTA-02 posture input); '
      + 'automatic escrow; retrieval needs bitlocker:recover, a reason and a second person, is shown once, audited and rotated; '
      + 'turning BitLocker on is a two-person command that escrows before it encrypts.',
    agentModules: ['bitlocker'], status: 'partial', decisionPending: false,
    shortfall: 'Windows only; no continuous enforcement (turning on is a one-shot gated command, never on drift); no PIN or '
      + 'startup-key protectors, no removable-drive (To Go) policy; enable and rotation have not run on hardware with a TPM: the '
      + 'CI runner has neither TPM nor the BitLocker feature, the local pilot uses a fixture.',
    dimension: 'D1',
  },
  {
    // Decision 14, batch F3 (docs/agent/CONFIG-ENFORCEMENT.md).
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Configuration Management',
    monitoringFunction: 'Security configuration baselines enforced on endpoints, with drift correction and rollback',
    securityIq: 'config: a fixed catalogue of 30 remediations, each tied to a posture check: Windows firewall profiles, SMBv1, '
      + 'LSA protection, inactivity lock, Defender real-time, RDP NLA, Guest account, password, lockout and audit policy, BitLocker report; '
      + 'Linux sshd root login and passwords, automatic updates, auditd, 11 sysctl keys; macOS firewall, Gatekeeper, automatic updates. '
      + 'Signed APPLY_CONFIG_BASELINE and REVERT_CONFIG; audit, enforce-once and enforce-continuously modes; every change verified '
      + 'by re-running its posture check and rolled back if the check fails; previous values recorded so revert restores them; '
      + 'baselines per device group, a second person for large rollouts and for high-impact items.',
    agentModules: ['config', 'posture'], status: 'partial', decisionPending: false,
    shortfall: 'A fixed catalogue of 30 settings, not arbitrary configuration templates, registry keys or scripts (by design: no '
      + 'generic execution). Group Policy and MDM profiles win over the agent (the change fails its check and is rolled back). '
      + 'macOS screen lock and BitLocker are report-only. Windows remediations have run on a CI Windows Server VM only, macOS '
      + 'remediations not as root on any Mac, Linux end to end only on the CI runner; no fleet laptop yet.',
    dimension: 'D1',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Administrator Licenses (RBAC)',
    monitoringFunction: 'Role-based console access',
    securityIq: 'One capability-based RBAC model, enforced separation of duties (a proposer cannot approve) and a hash-chained audit trail.',
    agentModules: [], status: 'covered', decisionPending: false,
    shortfall: 'Roles are configured centrally; there is no delegated per-site administration yet.',
  },
  {
    domain: 'patch_asset_management', incumbent: 'ManageEngine Endpoint Central', module: 'Multi-Language Pack',
    monitoringFunction: 'Console and notification localisation',
    securityIq: 'English only.',
    agentModules: [], status: 'out_of_scope', decisionPending: false,
    shortfall: 'Low business impact for an internal admin tool.',
  },
];

/** What SecurityIQ brings beyond module-for-module replacement: the agent plus the platform. */
export const SECURITYIQ_CONTRIBUTION = [
  {
    capability: 'One agent',
    addresses: 'Three vendor agents on every endpoint',
    detail: 'One user-mode agent (telemetry, prevent, respond, inventory, patch, software, collect, posture) with one signed policy, '
      + 'inside a budget of 2% CPU and 150 MB memory.',
  },
  {
    capability: 'Signed control plane',
    addresses: 'Trusting a vendor cloud with execution on every endpoint',
    detail: 'Every command is signed, bound to one device, expires within 15 minutes and runs at most once; policies, rule sets and '
      + 'packages are signed artefacts; command keys rotate. No command can run an arbitrary script.',
  },
  {
    capability: 'Governed response',
    addresses: 'Response actions taken from several consoles without a common control',
    detail: 'Eight decision gates, separation of duties and a hash-chained audit before any isolate, kill, block, quarantine, patch or '
      + 'collection reaches a device.',
  },
  {
    capability: 'Explainable risk scoring',
    addresses: 'Falcon Spotlight prioritisation',
    detail: 'Control-aware composite risk with an identity-confidence gate and a control waterfall, from the agent\'s posture and telemetry.',
  },
  {
    capability: 'One device timeline',
    addresses: 'Correlation across separate tools',
    detail: 'Agent detections, posture failures, patch state and response actions on one endpoint identity and one line of time.',
  },
  {
    capability: 'AI agent governance',
    addresses: 'Not covered by any incumbent tool',
    detail: 'Discovery, intent verification and guardrails for AI agents running on the estate.',
  },
];

export const COVERAGE_NOTE =
  'Each incumbent module against the SecurityIQ agent module that replaces it. Endpoint security is partly covered and '
  + 'mostly not yet run on real machines (docs/agent/STATUS.md). Vulnerability management is covered by agent-based CVE '
  + 'matching and the network scanner, not yet proven on the fleet. Private access and DNS/SNI web filtering are built in user '
  + 'mode (decision 14) with named gaps against the incumbent. Nothing here claims coverage that is not built.';

export function coverageSummary() {
  const by = (status: CoverageStatus) => CAPABILITY_MAP.filter((c) => c.status === status).length;
  const scored = CAPABILITY_MAP.filter((c) => c.status !== 'out_of_scope').length;
  return {
    totalModules: CAPABILITY_MAP.length,
    covered: by('covered'),
    partial: by('partial'),
    gap: by('gap'),
    outOfScope: by('out_of_scope'),
    decisionPending: CAPABILITY_MAP.filter((c) => c.decisionPending).length,
    // 'partial' is counted separately from 'covered': reporting a partial as
    // covered is how an accepted shortfall becomes an assumed capability.
    fullyCoveredPct: scored ? Math.round((by('covered') / scored) * 100) : 0,
  };
}
