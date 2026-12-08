/**
 * Next-generation AV / exploit prevention — the honest capability statement.
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * WHY THIS FILE EXISTS AT ALL
 *
 * Every other module in this domain adds capability. This one subtracts a
 * claim. SecurityIQ integrates Wazuh, Velociraptor, osquery and ClamAV, and the
 * temptation with that stack is to describe it as "endpoint protection" and let
 * the reader supply the word "next-generation". It is not.
 *
 * CrowdStrike Falcon Prevent's advantage is a model trained on trillions of
 * events across millions of sensors, running IN a kernel driver, producing a
 * verdict BEFORE a process executes. SecurityIQ ships no driver, no kernel
 * module and no ML classifier, and no combination of the tools above produces
 * one. That is an architectural decision, not an oversight, and this file
 * encodes the resulting gap as DATA so it appears in the product rather than
 * only in a document nobody opens during a procurement conversation.
 * ══════════════════════════════════════════════════════════════════════════════
 */

export type PreventionCoverage = 'covered' | 'partial' | 'native_os_only' | 'gap';

export interface PreventionCapability {
  key: string;
  name: string;
  /** What SecurityIQ + open source actually does. */
  openSourceImplementation: string;
  /** What a commercial NGAV does that this does not. Stated plainly. */
  remainingGap: string;
  coverage: PreventionCoverage;
  /** 0-5. Nothing here is 5, and nothing here should ever be set to 5. */
  score: number;
  tools: string[];
}

export const PREVENTION_CAPABILITIES: PreventionCapability[] = [
  {
    key: 'signature_malware_detection',
    name: 'Signature-based malware detection',
    openSourceImplementation:
      'ClamAV signature scanning on the endpoint, results collected via Wazuh; YARA rules evaluated '
      + 'by Wazuh; optional VirusTotal hash lookup. SecurityIQ additionally scans files it holds as evidence.',
    remainingGap:
      'Detects only what a signature or rule already describes. Novel or repacked malware is missed '
      + 'until a signature exists.',
    coverage: 'covered', score: 3,
    tools: ['ClamAV', 'YARA', 'Wazuh'],
  },
  {
    key: 'ml_prevention',
    name: 'Machine-learning pre-execution prevention',
    openSourceImplementation:
      'None. There is no open-source equivalent of a cloud-scale malware classifier trained on '
      + 'sensor telemetry from millions of endpoints.',
    remainingGap:
      'This is the core of what Falcon Prevent sells, and it is the capability SecurityIQ most clearly '
      + 'does not have. No amount of rule tuning substitutes for a model that generalises to unseen binaries.',
    coverage: 'gap', score: 1,
    tools: [],
  },
  {
    key: 'behavioral_prevention',
    name: 'Behavioural prevention',
    openSourceImplementation:
      'Wazuh rules and the SecurityIQ detection engine identify malicious behaviour and can trigger '
      + 'Active Response within seconds.',
    remainingGap:
      'This is detect-then-respond, not prevention. The malicious action has already occurred by the '
      + 'time the response fires; latency is seconds to minutes, not microseconds, and the loop can be '
      + 'outrun by anything that completes quickly.',
    coverage: 'partial', score: 2,
    tools: ['Wazuh', 'SecurityIQ detection engine'],
  },
  {
    key: 'exploit_mitigation',
    name: 'Exploit mitigation (ROP, heap spray, CFG bypass)',
    openSourceImplementation:
      'Provided entirely by native OS controls, which SecurityIQ MONITORS and REPORTS rather than '
      + 'implements: Windows Exploit Protection and ASR rules, macOS SIP/Gatekeeper/Hardened Runtime, '
      + 'Linux SELinux/AppArmor and kernel hardening.',
    remainingGap:
      'SecurityIQ contributes no mitigation of its own. Coverage is exactly what the OS provides and '
      + 'the estate has configured — nothing is added by this platform.',
    coverage: 'native_os_only', score: 2,
    tools: ['Windows Exploit Guard / ASR', 'macOS SIP + Gatekeeper', 'SELinux / AppArmor'],
  },
  {
    key: 'kernel_prevention',
    name: 'Kernel-level enforcement',
    openSourceImplementation:
      'None, by deliberate architectural choice. SecurityIQ ships no kernel driver and does not intend to.',
    remainingGap:
      'Enforcement happens in userspace and can be stopped by a local administrator. SecurityIQ treats '
      + 'agent silence as a tamper signal, which is the honest mitigation — not an equivalent one.',
    coverage: 'gap', score: 1,
    tools: [],
  },
  {
    key: 'ransomware_prevention',
    name: 'Ransomware prevention',
    openSourceImplementation:
      'Wazuh FIM detects mass file modification; the detection engine carries a ransomware_behavior '
      + 'category; Active Response can isolate the endpoint. Windows Controlled Folder Access can be '
      + 'monitored where the estate enables it.',
    remainingGap:
      'Detection and containment AFTER encryption begins. Files encrypted before the response fires '
      + 'are lost, and there is no rollback capability. Recovery depends on backups, not on this platform.',
    coverage: 'partial', score: 2,
    tools: ['Wazuh FIM', 'Wazuh Active Response', 'Windows Controlled Folder Access'],
  },
  {
    key: 'quarantine_enforcement',
    name: 'Quarantine and execution blocking',
    openSourceImplementation:
      'ClamAV quarantine and Wazuh Active Response scripts (firewall-drop, host-deny, custom '
      + 'quarantine and process-kill commands), all behind SecurityIQ\'s eight decision gates.',
    remainingGap:
      'Post-detection only, and reversible by a local administrator. There is no pre-execution block '
      + 'and no fleet-wide hash blocklist enforced below the OS.',
    coverage: 'partial', score: 2,
    tools: ['ClamAV', 'Wazuh Active Response'],
  },
];

/**
 * Native OS protections SecurityIQ monitors.
 *
 * ── THE RULE THIS ENCODES ────────────────────────────────────────────────────
 * SecurityIQ reads and reports these. It does NOT disable them, and it does not
 * attempt to replace them. Reinventing kernel-level security in a userspace
 * platform produces something strictly worse than what the OS already ships,
 * while giving the estate a reason to turn the real control off.
 */
export interface NativeOsControl {
  key: string;
  platform: 'windows' | 'darwin' | 'linux';
  name: string;
  whatItPrevents: string;
  /** How SecurityIQ learns its state. */
  observedVia: string;
  /** SecurityIQ may report and recommend. It never disables. */
  securityIqRole: 'monitor' | 'monitor_and_recommend';
}

export const NATIVE_OS_CONTROLS: NativeOsControl[] = [
  {
    key: 'windows_defender', platform: 'windows', name: 'Microsoft Defender Antivirus',
    whatItPrevents: 'Known and heuristically-identified malware, with cloud-delivered protection.',
    observedVia: 'Wazuh Windows event channel + osquery services / registry state',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_exploit_protection', platform: 'windows', name: 'Windows Exploit Protection',
    whatItPrevents: 'DEP, ASLR, CFG, SEHOP and heap-integrity bypasses at process level.',
    observedVia: 'Wazuh registry monitoring of the mitigation policy keys',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_asr', platform: 'windows', name: 'Attack Surface Reduction rules',
    whatItPrevents: 'Office child processes, obfuscated scripts, credential theft from LSASS, USB execution.',
    observedVia: 'Wazuh Defender event channel; ASR rule state via registry',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_controlled_folder', platform: 'windows', name: 'Controlled Folder Access',
    whatItPrevents: 'Unauthorised processes writing to protected user directories — a ransomware control.',
    observedVia: 'Wazuh Defender event channel',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_bitlocker', platform: 'windows', name: 'BitLocker',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rules + Wazuh SCA',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_sip', platform: 'darwin', name: 'System Integrity Protection',
    whatItPrevents: 'Modification of system binaries and directories, even by root.',
    observedVia: 'SecurityIQ agent posture rules (csrutil status)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_gatekeeper', platform: 'darwin', name: 'Gatekeeper + notarisation',
    whatItPrevents: 'Execution of unsigned or un-notarised applications.',
    observedVia: 'SecurityIQ agent posture rules (spctl)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_xprotect', platform: 'darwin', name: 'XProtect',
    whatItPrevents: 'Known macOS malware families, via Apple-supplied signatures.',
    observedVia: 'SecurityIQ agent posture rules (signature version)',
    securityIqRole: 'monitor',
  },
  {
    key: 'macos_filevault', platform: 'darwin', name: 'FileVault',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rules (fdesetup status)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_selinux', platform: 'linux', name: 'SELinux / AppArmor',
    whatItPrevents: 'Mandatory access control confining processes regardless of DAC permissions.',
    observedVia: 'Wazuh SCA + SecurityIQ agent posture rules',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_kernel_hardening', platform: 'linux', name: 'Kernel hardening (sysctl)',
    whatItPrevents: 'ptrace scope abuse, kptr leaks, unprivileged BPF and userns escalation paths.',
    observedVia: 'Wazuh SCA + SecurityIQ agent posture rules',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_luks', platform: 'linux', name: 'LUKS full-disk encryption',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rules',
    securityIqRole: 'monitor_and_recommend',
  },
];

export interface PreventionAssessment {
  /** Rounded mean of the capability scores, on the same 0-5 scale. */
  score: number;
  target: number;
  maximum: number;
  label: string;
  statement: string;
  capabilities: PreventionCapability[];
  nativeOsControls: NativeOsControl[];
  /** Prominently returned so no consumer has to derive it. */
  disclaimer: string;
}

/**
 * The assessment, computed rather than asserted.
 *
 * Deriving the headline number from the individual capability scores means a
 * future contributor who adds a capability cannot quietly raise the headline
 * without also making a defensible per-capability claim.
 */
export function assessPrevention(): PreventionAssessment {
  const total = PREVENTION_CAPABILITIES.reduce((t, c) => t + c.score, 0);
  const score = Math.round((total / PREVENTION_CAPABILITIES.length) * 10) / 10;

  return {
    score,
    target: 2,
    maximum: 5,
    label: 'Next-Generation AV / Exploit Prevention',
    statement:
      'PARTIAL. SecurityIQ provides signature-based malware detection, behavioural detection with '
      + 'gated response, and visibility into the native OS protections that supply exploit mitigation. '
      + 'Machine-learning pre-execution prevention and kernel-level enforcement are NOT provided and '
      + 'have no open-source equivalent.',
    capabilities: PREVENTION_CAPABILITIES,
    nativeOsControls: NATIVE_OS_CONTROLS,
    disclaimer:
      'This is open-source malware prevention. It is NOT equivalent to CrowdStrike Falcon Prevent, '
      + 'and must not be described as such.',
  };
}

/**
 * The EDR assessment, for the paired capability indicator.
 *
 * Kept beside the prevention assessment on purpose: the two numbers are very
 * different, and showing either alone misrepresents the platform.
 */
export interface EdrCapability {
  key: string;
  name: string;
  implementation: string;
  score: number;
  tools: string[];
}

export const EDR_CAPABILITIES: EdrCapability[] = [
  { key: 'endpoint_visibility', name: 'Endpoint visibility',
    implementation: 'Wazuh syscollector inventory, SecurityIQ identity confidence, osquery live state.',
    score: 4, tools: ['Wazuh', 'osquery'] },
  { key: 'process_telemetry', name: 'Process telemetry',
    implementation: 'Wazuh process collection and alerts, sampled process_event store, osquery live queries.',
    score: 4, tools: ['Wazuh', 'osquery'] },
  { key: 'file_telemetry', name: 'File telemetry / FIM',
    implementation: 'Wazuh File Integrity Monitoring, landed as evidence and events.',
    score: 4, tools: ['Wazuh'] },
  { key: 'network_telemetry', name: 'Network telemetry',
    implementation: 'Wazuh ports and connections, osquery sockets, Zscaler web telemetry.',
    score: 4, tools: ['Wazuh', 'osquery', 'Zscaler'] },
  { key: 'detection', name: 'Threat detection',
    implementation: 'Wazuh rulesets plus the deterministic SecurityIQ detection engine, both MITRE-tagged.',
    score: 4, tools: ['Wazuh', 'SecurityIQ detection engine'] },
  { key: 'hunting', name: 'Threat hunting',
    implementation: 'Historic structured search across events, alerts, vulnerabilities and assets, plus live osquery and Velociraptor VQL.',
    score: 4, tools: ['SecurityIQ hunting', 'osquery', 'Velociraptor'] },
  { key: 'investigation', name: 'Incident investigation',
    implementation: 'Cross-vendor unified timeline, process tree, full detection context, related events and evidence.',
    score: 4, tools: ['SecurityIQ correlation', 'Wazuh', 'Velociraptor'] },
  { key: 'mitre', name: 'MITRE ATT&CK mapping',
    implementation: 'Wazuh technique tags reused directly; SecurityIQ reference table for tactic and sub-technique rollup.',
    score: 4, tools: ['Wazuh', 'MITRE ATT&CK'] },
  { key: 'active_response', name: 'Active response',
    implementation: 'Wazuh Active Response and AWX, behind eight decision gates, an allow-list and hash-chained audit.',
    score: 4, tools: ['Wazuh', 'AWX'] },
  { key: 'isolation', name: 'Endpoint isolation',
    implementation: 'Wazuh Active Response host-firewall isolation. Reversible by a local administrator.',
    score: 3, tools: ['Wazuh'] },
  { key: 'forensics', name: 'Forensic collection',
    implementation: 'Velociraptor artefact collection — prefetch, USN journal, autoruns, targeted file acquisition.',
    score: 4, tools: ['Velociraptor'] },
];

export interface EdrAssessment {
  score: number;
  target: number;
  maximum: number;
  label: string;
  statement: string;
  capabilities: EdrCapability[];
  limitations: string[];
}

export function assessEdr(): EdrAssessment {
  const total = EDR_CAPABILITIES.reduce((t, c) => t + c.score, 0);
  const score = Math.round((total / EDR_CAPABILITIES.length) * 10) / 10;

  return {
    score,
    target: 4,
    maximum: 5,
    label: 'EDR — Detection, Investigation and Response',
    statement:
      'SecurityIQ integrates open-source endpoint-security technologies to provide substantial EDR, '
      + 'detection, investigation and response capabilities, while next-generation ML-based prevention '
      + 'and advanced exploit prevention remain partially covered.',
    capabilities: EDR_CAPABILITIES,
    limitations: [
      'Process telemetry is sampled, not kernel-streamed, unless Wazuh is fed by Sysmon or auditd. A process that starts and exits between sweeps is invisible.',
      'Endpoint isolation is enforced by host firewall rules and can be reversed by a local administrator.',
      'The Wazuh agent can be stopped by a local administrator. SecurityIQ treats agent silence as a tamper signal rather than claiming anti-tamper.',
      'Wazuh alert ingestion requires the Wazuh indexer. Without it, inventory, FIM, SCA and vulnerabilities still land, but alerts are skipped rather than fabricated.',
      'Velociraptor and Fleet are optional. Where they are absent, live query and forensic collection report as unavailable rather than degrading silently.',
    ],
  };
}
