/**
 * Endpoint protection: the honest capability statement for the SecurityIQ
 * agent (decision 13, 14 Dec 2026).
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * WHY THIS FILE EXISTS AT ALL
 *
 * Every other module in this domain adds capability. This one bounds the
 * claim. The SecurityIQ agent is a user-mode agent (CLAUDE.md rule 5): no
 * kernel driver, no kext, no blocking eBPF program, and no machine-learning
 * classifier. CrowdStrike Falcon Prevent's advantage is a model trained on
 * telemetry from millions of sensors, running in a kernel driver, producing a
 * verdict BEFORE a process executes. The agent does not do that.
 *
 * Every score below is for what is BUILT, and the `verification` field says
 * where it has actually run (docs/agent/STATUS.md). Unit tests are not a VM
 * run; a sandbox is not a fleet. Change a score only together with STATUS.md.
 * ══════════════════════════════════════════════════════════════════════════════
 */

export type PreventionCoverage = 'covered' | 'partial' | 'native_os_only' | 'gap';

export interface PreventionCapability {
  key: string;
  name: string;
  /** What the SecurityIQ agent actually does. */
  implementation: string;
  /** What a commercial NGAV does that this does not. Stated plainly. */
  remainingGap: string;
  coverage: PreventionCoverage;
  /** 0-5. Nothing here is 5, and nothing here should ever be set to 5. */
  score: number;
  /** Agent modules (or OS features) that provide it. */
  components: string[];
  /** Where it has run, from docs/agent/STATUS.md. */
  verification: string;
}

export const PREVENTION_CAPABILITIES: PreventionCapability[] = [
  {
    key: 'signature_malware_detection',
    name: 'Signature-based malware detection',
    implementation:
      'prevent module: SHA-256, SHA-1 and MD5 block and allow lists from signed hash sets; a YARA subset '
      + '(text and hex strings, bounded jumps, pe/elf/macho/math modules); zip, gzip and tar archives, nested, '
      + 'with bomb limits; on-access scanning after write, full and quick scheduled scans, SCAN_PATH on demand.',
    remainingGap:
      'Detects only what a published hash set or rule describes. No regular expressions, no rar, 7z, OLE2 or PDF '
      + 'parsing, no unpacking, and no signer allow-list. Novel or repacked malware is missed until a rule exists.',
    coverage: 'partial', score: 3,
    components: ['prevent'],
    verification: 'Unit tests and benchmarks; the automatic quarantine of a test marker runs end to end in the local pilot CI (Linux).',
  },
  {
    key: 'ml_prevention',
    name: 'Machine-learning pre-execution prevention',
    implementation: 'None. The agent has no machine-learning classifier.',
    remainingGap:
      'This is the core of what Falcon Prevent sells. No amount of rule tuning substitutes for a model that '
      + 'generalises to unseen binaries.',
    coverage: 'gap', score: 0,
    components: [],
    verification: 'Not built.',
  },
  {
    key: 'behavioral_prevention',
    name: 'Behavioural prevention',
    implementation:
      'telemetry streams process, file, network and logon events; prevent raises detections, ransomware canary '
      + 'trips and mass-modification heuristics; respond can kill, block, quarantine and isolate through the '
      + 'eight decision gates.',
    remainingGap:
      'Detect then respond, not prevention. The malicious action has already happened when the response runs, '
      + 'and anything that completes quickly outruns the loop.',
    coverage: 'partial', score: 2,
    components: ['telemetry', 'prevent', 'respond'],
    verification: 'Windows Server 2025 VM for process, file and registry telemetry; Linux in the development sandbox; macOS not run.',
  },
  {
    key: 'execution_blocking',
    name: 'Execution blocking',
    implementation:
      'respond BLOCK_PROCESS and BLOCK_HASH: a block list enforced in user mode, optionally expiring. A blocked '
      + 'program is stopped as soon as it is seen.',
    remainingGap:
      'Not pre-execution: the program starts and is then killed (2.3 s on the Windows VM run). macOS cannot '
      + 'block before execution without the Endpoint Security entitlement.',
    coverage: 'partial', score: 2,
    components: ['respond'],
    verification: 'Windows Server 2025 VM (block-list enforcement); Linux sandbox; macOS not run.',
  },
  {
    key: 'exploit_mitigation',
    name: 'Exploit mitigation (ROP, heap spray, CFG bypass)',
    implementation:
      'Provided entirely by native OS controls, which the agent\'s posture rules report where a rule exists, '
      + 'rather than implement.',
    remainingGap:
      'The agent contributes no mitigation of its own. Coverage is exactly what the OS provides and the estate '
      + 'has configured.',
    coverage: 'native_os_only', score: 2,
    components: ['posture', 'Windows Exploit Protection / ASR', 'macOS SIP + Gatekeeper', 'SELinux / AppArmor'],
    verification: 'Posture rules: unit tests and the local pilot; not checked on a VM.',
  },
  {
    key: 'kernel_prevention',
    name: 'Kernel-level enforcement',
    implementation: 'None, by rule 5: no kernel driver, kext or blocking eBPF program without the architect\'s written approval.',
    remainingGap:
      'Enforcement runs in user mode and a local administrator can stop the agent. Heartbeat silence is treated '
      + 'as a tamper signal, which is a mitigation, not an equivalent.',
    coverage: 'gap', score: 1,
    components: [],
    verification: 'Not built.',
  },
  {
    key: 'ransomware_prevention',
    name: 'Ransomware prevention',
    implementation:
      'prevent canary files and a mass-modification heuristic over file events; automatic quarantine of high and '
      + 'critical detections (decision 10); isolation through the gates.',
    remainingGap:
      'Detection and containment after encryption begins. There is no rollback; recovery depends on backups. '
      + 'Canaries in protected folders trip only for elevated processes.',
    coverage: 'partial', score: 2,
    components: ['prevent', 'respond'],
    verification: 'Unit tests; the Windows canary folder permissions have not run on a VM.',
  },
  {
    key: 'quarantine_enforcement',
    name: 'Quarantine and restore',
    implementation:
      'respond QUARANTINE_FILE and RESTORE_FILE (protected permissions on the quarantine store), and automatic '
      + 'quarantine of high and critical prevent detections under policy (decision 10).',
    remainingGap:
      'After detection only. A local administrator can reverse it.',
    coverage: 'covered', score: 3,
    components: ['respond', 'prevent'],
    verification: 'Windows Server 2025 VM (quarantine permissions); automatic quarantine and restore in the local pilot CI (Linux).',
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
    observedVia: 'Not checked yet: no baseline posture rule reads Defender state',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_exploit_protection', platform: 'windows', name: 'Windows Exploit Protection',
    whatItPrevents: 'DEP, ASLR, CFG, SEHOP and heap-integrity bypasses at process level.',
    observedVia: 'Not checked yet: no baseline posture rule reads the mitigation policy',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_asr', platform: 'windows', name: 'Attack Surface Reduction rules',
    whatItPrevents: 'Office child processes, obfuscated scripts, credential theft from LSASS, USB execution.',
    observedVia: 'Not checked yet: no baseline posture rule reads ASR rule state',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_controlled_folder', platform: 'windows', name: 'Controlled Folder Access',
    whatItPrevents: 'Unauthorised processes writing to protected user directories — a ransomware control.',
    observedVia: 'Not checked yet: no baseline posture rule reads Controlled Folder Access',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'windows_bitlocker', platform: 'windows', name: 'BitLocker',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rule EP-ENC-001-WIN (system drive encrypted)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_sip', platform: 'darwin', name: 'System Integrity Protection',
    whatItPrevents: 'Modification of system binaries and directories, even by root.',
    observedVia: 'SecurityIQ agent posture rule EP-INT-004 (OS integrity protection)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_gatekeeper', platform: 'darwin', name: 'Gatekeeper + notarisation',
    whatItPrevents: 'Execution of unsigned or un-notarised applications.',
    observedVia: 'Not checked yet: no baseline posture rule reads Gatekeeper state',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'macos_xprotect', platform: 'darwin', name: 'XProtect',
    whatItPrevents: 'Known macOS malware families, via Apple-supplied signatures.',
    observedVia: 'Not checked yet: no baseline posture rule reads the XProtect version',
    securityIqRole: 'monitor',
  },
  {
    key: 'macos_filevault', platform: 'darwin', name: 'FileVault',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rule EP-ENC-001 (system drive encrypted)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_selinux', platform: 'linux', name: 'SELinux / AppArmor',
    whatItPrevents: 'Mandatory access control confining processes regardless of DAC permissions.',
    observedVia: 'SecurityIQ agent posture rule EP-INT-004 (OS integrity protection)',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_kernel_hardening', platform: 'linux', name: 'Kernel hardening (sysctl)',
    whatItPrevents: 'ptrace scope abuse, kptr leaks, unprivileged BPF and userns escalation paths.',
    observedVia: 'Not checked yet: no baseline posture rule reads these sysctls',
    securityIqRole: 'monitor_and_recommend',
  },
  {
    key: 'linux_luks', platform: 'linux', name: 'LUKS full-disk encryption',
    whatItPrevents: 'Offline data access on a lost or stolen device.',
    observedVia: 'SecurityIQ agent posture rule EP-ENC-001 (system drive encrypted)',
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
  /** The honest gaps, as footnotes every surface must show. */
  gaps: string[];
  /** Prominently returned so no consumer has to derive it. */
  disclaimer: string;
}

/** The gaps every capability surface shows as a footnote. */
export const HONEST_GAPS: string[] = [
  'No machine-learning prevention: detection is by published hash sets and rules only.',
  'No pre-execution blocking on macOS without the Endpoint Security entitlement: blocked programs are killed after they start.',
  'User mode only: no kernel driver, so a local administrator can stop the agent; silence is reported, not prevented.',
  'Most modules have run only in unit tests or the development sandbox; one Windows VM run exists and macOS has not run anywhere (docs/agent/STATUS.md).',
];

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
    label: 'Prevention (prevent and respond modules)',
    statement:
      'PARTIAL. The SecurityIQ agent detects malware by signed hash sets, a YARA subset and archive scanning, '
      + 'quarantines high and critical detections automatically, and kills blocked programs after they start. '
      + 'It has no machine-learning prevention and no kernel-level enforcement.',
    capabilities: PREVENTION_CAPABILITIES,
    nativeOsControls: NATIVE_OS_CONTROLS,
    gaps: HONEST_GAPS,
    disclaimer:
      'This is signature and rule based prevention. It is NOT equivalent to CrowdStrike Falcon Prevent, '
      + 'and must not be described as such.',
  };
}

/**
 * The EDR assessment, for the paired capability indicator.
 *
 * Kept beside the prevention assessment on purpose: the two numbers are very
 * different, and showing either alone misrepresents the agent.
 */
export interface EdrCapability {
  key: string;
  name: string;
  implementation: string;
  score: number;
  components: string[];
  verification: string;
}

export const EDR_CAPABILITIES: EdrCapability[] = [
  { key: 'endpoint_visibility', name: 'Endpoint visibility',
    implementation: 'inventory module (services, users, local administrators, listening ports), collect queries (installed software and more), posture reports, heartbeat with module health.',
    score: 3, components: ['inventory', 'collect', 'posture', 'agent'],
    verification: 'Inventory: unit tests only. Posture and heartbeat: local pilot CI.' },
  { key: 'process_telemetry', name: 'Process telemetry',
    implementation: 'Windows ETW, Linux netlink process events, macOS polling (sampled).',
    score: 3, components: ['telemetry'],
    verification: 'Windows Server 2025 VM; Linux sandbox; macOS not run.' },
  { key: 'file_telemetry', name: 'File telemetry / FIM',
    implementation: 'Windows ETW file events, Linux inotify FIM, macOS kqueue FIM.',
    score: 3, components: ['telemetry'],
    verification: 'Windows Server 2025 VM; Linux sandbox; macOS not run.' },
  { key: 'network_telemetry', name: 'Network telemetry',
    implementation: 'Connections and listening sockets on every OS; DNS queries on Windows and Linux (systemd-resolved).',
    score: 3, components: ['telemetry'],
    verification: 'Windows listening sockets on the VM; DNS not yet on a VM; macOS has no DNS events.' },
  { key: 'detection', name: 'Threat detection',
    implementation: 'prevent detections (hash sets, YARA subset, archives, canaries) plus the SecurityIQ detection engine.',
    score: 3, components: ['prevent', 'SecurityIQ detection engine'],
    verification: 'Unit tests; local pilot CI for the YARA test marker.' },
  { key: 'hunting', name: 'Threat hunting',
    implementation: 'Search over stored agent events, plus RUN_APPROVED_QUERY against the closed query catalogue of the collect module (no SQL).',
    score: 3, components: ['collect', 'SecurityIQ hunting'],
    verification: 'Windows Server 2025 VM (queries); local pilot CI (processes query).' },
  { key: 'investigation', name: 'Incident investigation',
    implementation: 'Unified timeline and process tree per device; full detection context; collected evidence bundles.',
    score: 3, components: ['SecurityIQ correlation', 'collect'],
    verification: 'Local pilot CI (triage bundle uploaded and downloaded).' },
  { key: 'mitre', name: 'MITRE ATT&CK mapping',
    implementation: 'Technique tags carried by agent events and engine rules, rolled up with the ATT&CK reference table. Untagged detections are shown as untagged.',
    score: 2, components: ['MITRE ATT&CK'],
    verification: 'Only rules that carry a technique tag are mapped.' },
  { key: 'active_response', name: 'Active response',
    implementation: 'respond kill, block, quarantine and their reversals: signed commands bound to one device and to the approving gate evaluation, behind eight decision gates and a hash-chained audit.',
    score: 4, components: ['respond', 'agent-control'],
    verification: 'Local pilot CI end to end (Linux); Windows VM for block list and quarantine.' },
  { key: 'isolation', name: 'Endpoint isolation',
    implementation: 'respond ISOLATE_ENDPOINT / RELEASE_ISOLATION: WFP (netsh fallback) on Windows, nftables on Linux, pf on macOS; the control plane stays reachable; the heartbeat reports isolation.',
    score: 3, components: ['respond'],
    verification: 'Linux in the local pilot CI; WFP isolation not yet run on a VM; macOS not run.' },
  { key: 'forensics', name: 'Forensic collection',
    implementation: 'collect COLLECT_ARTEFACT: catalogue-defined evidence bundles, approved through the gates, uploaded and hash-checked.',
    score: 3, components: ['collect'],
    verification: 'Local pilot CI (Linux triage bundle); Linux sandbox soak.' },
];

export interface EdrAssessment {
  score: number;
  target: number;
  maximum: number;
  label: string;
  statement: string;
  capabilities: EdrCapability[];
  limitations: string[];
  gaps: string[];
}

export function assessEdr(): EdrAssessment {
  const total = EDR_CAPABILITIES.reduce((t, c) => t + c.score, 0);
  const score = Math.round((total / EDR_CAPABILITIES.length) * 10) / 10;

  return {
    score,
    target: 4,
    maximum: 5,
    label: 'EDR: telemetry, detection, investigation and response',
    statement:
      'The SecurityIQ agent provides endpoint telemetry, signature and rule based detection, investigation '
      + '(approved queries and evidence bundles) and gated response (isolate, kill, block, quarantine and '
      + 'automatic quarantine). Most of it has not yet run on a real machine of every OS, so it scores below target.',
    capabilities: EDR_CAPABILITIES,
    limitations: [
      'macOS process telemetry is sampled by polling, not streamed: a process that starts and exits between polls is invisible.',
      'Isolation uses host firewall rules and can be reversed by a local administrator.',
      'The agent can be stopped by a local administrator. SecurityIQ reports heartbeat silence as a tamper signal rather than claiming anti-tamper.',
      'Under CPU or memory pressure the agent sheds optional events (file, network, DNS, registry) first; every shed event is counted in the heartbeat.',
    ],
    gaps: HONEST_GAPS,
  };
}
