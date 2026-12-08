/**
 * EDR detection rules — deterministic, auditable, MITRE-tagged.
 *
 * ── DESIGN CONSTRAINT ────────────────────────────────────────────────────────
 * Every rule here is a pure function over observed facts. No model, no
 * heuristic scoring, no network call. A security decision that cannot be
 * replayed and explained six months later is not a security decision, and an
 * LLM must never be the authoritative detector.
 *
 * Detection confidence expresses HOW WELL THE BEHAVIOUR MATCHED THE RULE. It is
 * not risk and it is not certainty of malicious intent — a legitimate admin
 * doing admin things can match a rule at high confidence.
 */

export type Technique =
  | 'process_behavior' | 'script_abuse' | 'privilege_escalation' | 'persistence'
  | 'credential_access' | 'defense_evasion' | 'suspicious_file'
  | 'network_anomaly' | 'lateral_movement' | 'ransomware_behavior';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface ProcessFact {
  pid: number;
  ppid?: number | null;
  name: string;
  path?: string | null;
  cmdline?: string | null;
  parentName?: string | null;
  parentPath?: string | null;
  parentKnown?: boolean;
  userName?: string | null;
  uid?: number | null;
}

export interface ConnectionFact {
  process?: string | null;
  remoteAddress?: string | null;
  remotePort?: number | null;
  protocol?: string | null;
  direction?: string | null;
}

export interface SessionFact {
  userName: string;
  sessionType?: string | null;
  remoteHost?: string | null;
}

export interface DetectionContext {
  deviceId: string;
  platform: string;
  processes: ProcessFact[];
  connections: ConnectionFact[];
  sessions: SessionFact[];
  services: Record<string, unknown>[];
  observedAt: Date;
}

export interface DetectionHit {
  ruleId: string;
  ruleVersion: string;
  name: string;
  technique: Technique;
  severity: Severity;
  mitreTechnique?: string;
  mitreTactic?: string;
  /** 0..1 — match strength, NOT risk. */
  confidence: number;
  explanation: string;
  evidence: Record<string, unknown>[];
  processChain?: string[];
  /** Shadow rules are evaluated and recorded but never actioned. */
  actionable: boolean;
}

export interface DetectionRuleDef {
  ruleId: string;
  version: string;
  name: string;
  technique: Technique;
  severity: Severity;
  mitreTechnique?: string;
  mitreTactic?: string;
  platforms?: string[];
  status: 'active' | 'shadow';
  evaluate(ctx: DetectionContext): DetectionHit[];
}

// ── Shared vocabulary ────────────────────────────────────────────────────────

const SHELLS = ['powershell.exe', 'pwsh', 'pwsh.exe', 'cmd.exe', 'bash', 'sh', 'zsh', 'python', 'python3'];
const OFFICE = ['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe',
                'microsoft word', 'microsoft excel', 'microsoft powerpoint'];
const BROWSERS = ['chrome', 'firefox', 'msedge.exe', 'safari', 'brave'];
const LOLBINS = ['certutil.exe', 'bitsadmin.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe',
                 'wmic.exe', 'cscript.exe', 'wscript.exe', 'installutil.exe', 'msbuild.exe',
                 'curl', 'wget', 'nc', 'ncat', 'socat'];
const CRED_TARGETS = ['lsass.exe', 'sam', 'ntds.dit', 'shadow', '/etc/shadow',
                      'keychain', 'login.keychain-db', 'credentials'];
const AV_TOOLS = ['defender', 'msmpeng', 'falcon', 'sentinel', 'crowdstrike', 'wdav', 'clamav'];

function lower(s?: string | null): string {
  return (s ?? '').toLowerCase();
}

/**
 * Substring search, for phrases only.
 *
 * NEVER use this for short tokens. Naive substring matching produced three
 * real false positives against a live macOS machine:
 *   'sh'    matched "MacintoshExtension" and "ShortcutsWidgetExtension"
 *   'sam'   matched "sample"
 *   'runas' matched "/usr/libexec/lsd runAsRoot"
 * Use matchesProcessName for executables and matchesToken for command-line
 * markers instead.
 */
function includesPhrase(haystack: string, needles: string[]): string | null {
  const h = lower(haystack);
  return needles.find((n) => n.length >= 6 && h.includes(n)) ?? null;
}

/** Strip a path and any extension so "C:\\Windows\\powershell.exe" -> "powershell". */
function basename(value?: string | null): string {
  let v = lower(value).trim();
  const cut = Math.max(v.lastIndexOf('/'), v.lastIndexOf('\\'));
  if (cut >= 0) v = v.slice(cut + 1);
  if (v.endsWith('.exe')) v = v.slice(0, -4);
  return v;
}

/**
 * Exact executable-name match on the basename.
 *
 * "sh" matches `sh` and `/bin/sh` but NOT `MacintoshExtension` — which is the
 * whole point.
 */
function matchesProcessName(value: string | null | undefined, names: string[]): string | null {
  const base = basename(value);
  if (!base) return null;
  return names.find((n) => basename(n) === base) ?? null;
}

/**
 * Word-boundary match for command-line markers.
 *
 * "runas" matches `runas /user:x` but NOT `lsd runAsRoot`, because the latter
 * has no boundary after "runas".
 */
function matchesToken(haystack: string | null | undefined, tokens: string[]): string | null {
  const h = lower(haystack);
  if (!h) return null;
  return tokens.find((t) => {
    const needle = lower(t).trim();
    if (!needle) return false;
    const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // \b is unreliable next to punctuation like "/" or "\", so bound
    // explicitly on start/end or a non-word character.
    return new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, 'i').test(h);
  }) ?? null;
}

/**
 * Credential-store reference: the target must appear as a path component or a
 * standalone token, not merely as letters inside another word.
 */
function matchesCredentialTarget(cmdline: string | null | undefined, targets: string[]): string | null {
  const h = lower(cmdline);
  if (!h) return null;
  return targets.find((t) => {
    const needle = lower(t);
    if (needle.includes('/')) return h.includes(needle);
    return new RegExp(`(^|[\\s/\\\\"'=])${needle}(\\.[a-z0-9-]+)?($|[\\s/\\\\"'])`, 'i').test(h);
  }) ?? null;
}

/** Encoded-command detection: base64 payloads passed to an interpreter. */
function encodedCommandFlag(cmdline: string): string | null {
  const c = lower(cmdline);
  const flags = ['-encodedcommand', '-enc ', '-e ', '/enc ', '-encoded'];
  const hit = flags.find((f) => c.includes(f));
  if (hit) return hit.trim();
  // Long unbroken base64 with no spaces is the same behaviour without the flag.
  const m = cmdline.match(/[A-Za-z0-9+/=]{80,}/);
  return m ? 'inline-base64' : null;
}

// ── Rules ────────────────────────────────────────────────────────────────────

/**
 * R-EDR-001 · Office or a browser spawning an interpreter.
 *
 * This is the single highest-signal endpoint behaviour there is. A document
 * does not need a shell.
 */
const officeSpawnsInterpreter: DetectionRuleDef = {
  ruleId: 'R-EDR-001', version: '1.0',
  name: 'Office or browser spawned a script interpreter',
  technique: 'process_behavior', severity: 'high',
  mitreTechnique: 'T1059', mitreTactic: 'Execution',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      const parent = matchesProcessName(p.parentName, OFFICE) ?? includesPhrase(p.parentName ?? '', OFFICE) ?? matchesProcessName(p.parentName, BROWSERS);
      const child = matchesProcessName(p.name, SHELLS);
      if (!parent || !child) continue;

      // An interpreter with arguments is materially more interesting than one
      // launched bare, so it scores higher.
      const hasArgs = (p.cmdline ?? '').trim().split(/\s+/).length > 1;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: hasArgs ? 0.85 : 0.6,
        explanation: `${p.parentName} spawned ${p.name}${hasArgs ? ' with arguments' : ''}. Document and browser processes have no legitimate need to launch a script interpreter.`,
        evidence: [{ pid: p.pid, ppid: p.ppid, parent: p.parentName, child: p.name, cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-002 · Encoded / obfuscated interpreter command. */
const encodedInterpreterCommand: DetectionRuleDef = {
  ruleId: 'R-EDR-002', version: '1.0',
  name: 'Script interpreter invoked with an encoded command',
  technique: 'script_abuse', severity: 'high',
  mitreTechnique: 'T1059.001', mitreTactic: 'Execution',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      if (!matchesProcessName(p.name, SHELLS)) continue;
      const flag = encodedCommandFlag(p.cmdline ?? '');
      if (!flag) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: flag === 'inline-base64' ? 0.7 : 0.9,
        explanation: `${p.name} was invoked with an encoded payload (${flag}). Encoding hides intent from logs and from review.`,
        evidence: [{ pid: p.pid, name: p.name, indicator: flag, cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-003 · Living-off-the-land binary used for download or execution. */
const lolbinAbuse: DetectionRuleDef = {
  ruleId: 'R-EDR-003', version: '1.0',
  name: 'Living-off-the-land binary used to fetch or execute remote content',
  technique: 'defense_evasion', severity: 'high',
  mitreTechnique: 'T1218', mitreTactic: 'Defense Evasion',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      const bin = matchesProcessName(p.name, LOLBINS);
      if (!bin) continue;
      const cmd = lower(p.cmdline);
      const remote = /https?:\/\/|ftp:\/\/|\\\\[a-z0-9.-]+\\/i.test(p.cmdline ?? '');
      const decodes = cmd.includes('-decode') || cmd.includes('-urlcache');
      if (!remote && !decodes) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: remote && decodes ? 0.9 : 0.75,
        explanation: `${bin} was used with ${remote ? 'a remote URL' : 'decode flags'}. Signed system binaries are abused this way to bypass application control.`,
        evidence: [{ pid: p.pid, binary: bin, cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-004 · Credential store access. */
const credentialAccess: DetectionRuleDef = {
  ruleId: 'R-EDR-004', version: '1.0',
  name: 'Process referenced a credential store',
  technique: 'credential_access', severity: 'critical',
  mitreTechnique: 'T1003', mitreTactic: 'Credential Access',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      const target = matchesCredentialTarget(p.cmdline, CRED_TARGETS);
      if (!target) continue;
      // The credential store's own owning process referencing itself is not
      // an attack; excluding it removes the single largest false positive.
      if (basename(p.name) === basename(target)) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.8,
        explanation: `${p.name} referenced the credential store '${target}'. Credential material access is a precursor to lateral movement.`,
        evidence: [{ pid: p.pid, name: p.name, target, cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-005 · Attempt to disable or tamper with security tooling. */
const securityToolTampering: DetectionRuleDef = {
  ruleId: 'R-EDR-005', version: '1.0',
  name: 'Attempt to stop or disable security tooling',
  technique: 'defense_evasion', severity: 'critical',
  mitreTechnique: 'T1562.001', mitreTactic: 'Defense Evasion',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    const verbs = ['stop-service', 'sc stop', 'sc delete', 'systemctl stop', 'systemctl disable',
                   'kill ', 'pkill', 'taskkill', 'set-mppreference', 'launchctl unload'];
    for (const p of ctx.processes) {
      const cmd = lower(p.cmdline);
      const verb = verbs.find((v) => cmd.includes(v));
      const tool = includesPhrase(p.cmdline ?? '', AV_TOOLS) ?? matchesToken(p.cmdline, AV_TOOLS);
      if (!verb || !tool) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.9,
        explanation: `${p.name} attempted '${verb.trim()}' against security tooling ('${tool}'). Disabling defences is rarely benign and always worth an alert.`,
        evidence: [{ pid: p.pid, name: p.name, verb: verb.trim(), tool, cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-006 · Interpreter holding a network connection. */
const interpreterNetworkActivity: DetectionRuleDef = {
  ruleId: 'R-EDR-006', version: '1.0',
  name: 'Script interpreter holding an outbound network connection',
  technique: 'network_anomaly', severity: 'medium',
  mitreTechnique: 'T1071', mitreTactic: 'Command and Control',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const c of ctx.connections) {
      const shell = matchesProcessName(c.process, SHELLS);
      if (!shell) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.6,
        explanation: `${c.process} holds an outbound connection to ${c.remoteAddress}:${c.remotePort}. Interpreters with network sockets are a common command-and-control pattern.`,
        evidence: [{ process: c.process, remote: `${c.remoteAddress}:${c.remotePort}`, protocol: c.protocol }],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-007 · Privilege escalation attempt. */
const privilegeEscalation: DetectionRuleDef = {
  ruleId: 'R-EDR-007', version: '1.0',
  name: 'Privilege escalation attempt',
  technique: 'privilege_escalation', severity: 'high',
  mitreTechnique: 'T1548', mitreTactic: 'Privilege Escalation',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    const markers = ['sudo ', 'runas', 'psexec', 'seDebugPrivilege', 'start-process -verb runas', 'osascript -e do shell script'];
    for (const p of ctx.processes) {
      const marker = matchesToken(p.cmdline, markers);
      if (!marker) continue;
      // Escalation launched BY an interpreter is materially more suspicious
      // than an admin typing sudo at a terminal.
      const fromShell = !!matchesProcessName(p.parentName, SHELLS);
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: fromShell ? 0.75 : 0.45,
        explanation: `${p.name} invoked '${marker.trim()}'${fromShell ? ` from ${p.parentName}` : ''}. ${fromShell ? 'Escalation driven by a script rather than a user is the notable part.' : 'Interactive escalation is common; recorded for baseline.'}`,
        evidence: [{ pid: p.pid, name: p.name, marker: marker.trim(), parent: p.parentName }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: fromShell,
      });
    }
    return hits;
  },
};

/** R-EDR-008 · Persistence mechanism created. */
const persistenceMechanism: DetectionRuleDef = {
  ruleId: 'R-EDR-008', version: '1.0',
  name: 'Persistence mechanism created',
  technique: 'persistence', severity: 'high',
  mitreTechnique: 'T1543', mitreTactic: 'Persistence',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    const markers = ['schtasks /create', 'new-scheduledtask', 'crontab -', 'launchctl load',
                     'systemctl enable', 'sc create', 'run key', 'currentversion\\run'];
    for (const p of ctx.processes) {
      const marker = includesPhrase(p.cmdline ?? '', markers);
      if (!marker) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.7,
        explanation: `${p.name} created a persistence mechanism via '${marker.trim()}'. Persistence is how a foothold survives a reboot.`,
        evidence: [{ pid: p.pid, name: p.name, marker: marker.trim(), cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-009 · Ransomware-like behaviour: mass file operations + shadow copy deletion. */
const ransomwareBehavior: DetectionRuleDef = {
  ruleId: 'R-EDR-009', version: '1.0',
  name: 'Ransomware-like behaviour',
  technique: 'ransomware_behavior', severity: 'critical',
  mitreTechnique: 'T1490', mitreTactic: 'Impact',
  status: 'active',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    const markers = ['vssadmin delete shadows', 'wbadmin delete', 'bcdedit /set recoveryenabled no',
                     'cipher /w', 'wmic shadowcopy delete'];
    for (const p of ctx.processes) {
      const marker = includesPhrase(p.cmdline ?? '', markers);
      if (!marker) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.95,
        explanation: `${p.name} attempted to destroy recovery data ('${marker.trim()}'). Removing shadow copies has essentially no legitimate use and precedes encryption.`,
        evidence: [{ pid: p.pid, name: p.name, marker: marker.trim(), cmdline: p.cmdline }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: true,
      });
    }
    return hits;
  },
};

/** R-EDR-010 · Remote session running an interpreter — lateral movement shape. */
const remoteSessionInterpreter: DetectionRuleDef = {
  ruleId: 'R-EDR-010', version: '1.0',
  name: 'Interpreter running under a remote session',
  technique: 'lateral_movement', severity: 'medium',
  mitreTechnique: 'T1021', mitreTactic: 'Lateral Movement',
  // Shadow: this fires on every legitimate SSH admin session, so its real
  // false-positive rate must be measured on the fleet before it can action.
  status: 'shadow',
  evaluate(ctx) {
    const remoteUsers = new Set(
      ctx.sessions.filter((s) => s.sessionType === 'remote').map((s) => s.userName),
    );
    if (remoteUsers.size === 0) return [];
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      if (!p.userName || !remoteUsers.has(p.userName)) continue;
      if (!matchesProcessName(p.name, SHELLS)) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.5,
        explanation: `${p.name} is running under remote session user '${p.userName}'.`,
        evidence: [{ pid: p.pid, name: p.name, user: p.userName }],
        processChain: [p.parentName ?? 'unknown', p.name],
        actionable: false,
      });
    }
    return hits;
  },
};

/** R-EDR-011 · Orphaned interpreter — parent exited. */
const orphanedInterpreter: DetectionRuleDef = {
  ruleId: 'R-EDR-011', version: '1.0',
  name: 'Interpreter whose parent process is gone',
  technique: 'defense_evasion', severity: 'medium',
  mitreTechnique: 'T1055', mitreTactic: 'Defense Evasion',
  status: 'shadow',
  evaluate(ctx) {
    const hits: DetectionHit[] = [];
    for (const p of ctx.processes) {
      if (p.parentKnown !== false) continue;
      if (!matchesProcessName(p.name, SHELLS)) continue;
      hits.push({
        ruleId: this.ruleId, ruleVersion: this.version, name: this.name,
        technique: this.technique, severity: this.severity,
        mitreTechnique: this.mitreTechnique, mitreTactic: this.mitreTactic,
        confidence: 0.4,
        explanation: `${p.name} (pid ${p.pid}) has no live parent. Sampled telemetry orphans processes routinely, so this is measured rather than actioned.`,
        evidence: [{ pid: p.pid, ppid: p.ppid, name: p.name }],
        actionable: false,
      });
    }
    return hits;
  },
};

export const DETECTION_RULES: DetectionRuleDef[] = [
  officeSpawnsInterpreter,
  encodedInterpreterCommand,
  lolbinAbuse,
  credentialAccess,
  securityToolTampering,
  interpreterNetworkActivity,
  privilegeEscalation,
  persistenceMechanism,
  ransomwareBehavior,
  remoteSessionInterpreter,
  orphanedInterpreter,
];
