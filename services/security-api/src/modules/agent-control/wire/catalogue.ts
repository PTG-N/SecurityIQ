/**
 * TypeScript copy of the agent command catalogue
 * (agent/securityiq-agent/internal/command/command.go).
 *
 * The control plane validates every command against THIS copy before signing,
 * so a command the agent would reject is never issued. `catalogue.spec.ts`
 * parses command.go and fails when the two drift — the mirror of the Go test
 * that parses the server's action-catalogue.ts.
 *
 * Dependency-free (plain TS) so the self-check can run it without node_modules.
 */

import { checkLocalAbsPath } from './pathsafe';

export type AgentCommandType =
  | 'TERMINATE_PROCESS' | 'BLOCK_PROCESS' | 'QUARANTINE_FILE' | 'BLOCK_HASH' | 'ISOLATE_ENDPOINT'
  | 'UNBLOCK_PROCESS' | 'RESTORE_FILE' | 'UNBLOCK_HASH' | 'RELEASE_ISOLATION'
  | 'RUN_APPROVED_QUERY' | 'COLLECT_ARTEFACT' | 'SCAN_PATH' | 'INSTALL_PATCHES' | 'REFRESH_POLICY'
  | 'INSTALL_SOFTWARE' | 'UNINSTALL_SOFTWARE'
  | 'APPLY_DNS_FILTER' | 'REMOVE_DNS_FILTER'
  | 'APPLY_DEVICE_CONTROL' | 'REMOVE_DEVICE_CONTROL' | 'ALLOW_DEVICE_TEMPORARILY' | 'REVOKE_DEVICE_EXCEPTION'
  | 'APPLY_CONFIG_BASELINE' | 'REVERT_CONFIG'
  | 'APPLY_FIREWALL_POLICY' | 'REMOVE_FIREWALL_POLICY'
  | 'START_ASSIST_SESSION' | 'END_ASSIST_SESSION'
  | 'SCAN_DEVICE'
  | 'ASSESS_PATCHES'
  | 'COLLECT_CONTAINER_IMAGES'
  | 'APPLY_DLP_POLICY' | 'REMOVE_DLP_POLICY'
  // Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md): module agentctl.
  | 'SET_SAFE_MODE' | 'RESET_CIRCUIT_BREAKER' | 'ROLLBACK_AGENT_UPDATE' | 'SET_UNINSTALL_CODE'
  // Decision 17, SME EPP-01 (docs/agent/APP-CONTROL.md): module appcontrol.
  | 'APPLY_APP_CONTROL_POLICY' | 'REMOVE_APP_CONTROL_POLICY'
  // Decision 17 (docs/agent/BITLOCKER-RANSOMWARE.md 2): module bitlocker.
  | 'ESCROW_BITLOCKER_KEY' | 'ROTATE_BITLOCKER_KEY' | 'ENABLE_BITLOCKER';

export type ParamKind =
  | 'pid' | 'process_name'
  /**
   * An absolute path on a local volume of the device (Go KindLocalPath,
   * pathsafe.Local; SR-04). Replaced `abs_path`, which accepted UNC. Checked
   * with wire/pathsafe.ts: UNC, device and namespace paths, relative paths,
   * `..`, NUL/CR/LF and a second ':' are refused.
   */
  | 'local_abs_path'
  | 'sha256' | 'catalog_id' | 'catalog_id_list'
  /** Unix seconds, 1_000_000_000..9_999_999_999 (e.g. a block's expiry; decision 1). */
  | 'unix_time'
  /** "vvvv:pppp" or "vvvv:pppp:serial" (Go KindUSBDevice; device control, decision 14 F1). */
  | 'usb_device_id'
  /**
   * Configuration baseline items (Go KindConfigItems, batch F3):
   * `id=mode[,name:value]*` joined by ';'. Syntax only; the agent's config
   * module resolves ids against its fixed catalogue (CONFIG-ENFORCEMENT.md 4).
   */
  | 'config_items'
  /** An account name shown to a user, local@domain (Go KindPrincipal; remote assistance, batch D2). */
  | 'principal'
  /**
   * Short text shown to a user and never interpreted (Go KindDisplayText):
   * 1-200 code points of letters, marks, numbers, dashes, spaces and
   * `.,:;!?'"()[]/#&+-_@%*=`, at least one not a space.
   */
  | 'display_text';

export interface AgentParamSpec {
  name: string;
  kind: ParamKind;
  required: boolean;
}

export interface AgentCommandSpec {
  type: AgentCommandType;
  params: AgentParamSpec[];
  needsApproval: boolean;
  reversible: boolean;
  reversedBy?: AgentCommandType;
}

const p = (name: string, kind: ParamKind, required: boolean): AgentParamSpec => ({ name, kind, required });

export const AGENT_COMMAND_CATALOGUE: Record<AgentCommandType, AgentCommandSpec> = {
  TERMINATE_PROCESS: { type: 'TERMINATE_PROCESS', needsApproval: true, reversible: false,
    params: [p('pid', 'pid', true), p('processName', 'process_name', true), p('guardOverride', 'catalog_id', false)] },
  // expiresAt (optional): the block lifts itself at that time (decision 1).
  BLOCK_PROCESS: { type: 'BLOCK_PROCESS', needsApproval: true, reversible: true, reversedBy: 'UNBLOCK_PROCESS',
    params: [p('processName', 'process_name', true), p('expiresAt', 'unix_time', false), p('guardOverride', 'catalog_id', false)] },
  QUARANTINE_FILE: { type: 'QUARANTINE_FILE', needsApproval: true, reversible: true, reversedBy: 'RESTORE_FILE',
    params: [p('path', 'local_abs_path', true), p('sha256', 'sha256', false), p('guardOverride', 'catalog_id', false)] },
  BLOCK_HASH: { type: 'BLOCK_HASH', needsApproval: true, reversible: true, reversedBy: 'UNBLOCK_HASH',
    params: [p('sha256', 'sha256', true), p('expiresAt', 'unix_time', false), p('guardOverride', 'catalog_id', false)] },
  // guardOverride (optional, the five above and APPLY_FIREWALL_POLICY): an
  // approved two-person override of a protected-asset guardrail, added only
  // by the agent-guard command guard after the approval matched (lane agentctl).
  ISOLATE_ENDPOINT: { type: 'ISOLATE_ENDPOINT', needsApproval: true, reversible: true, reversedBy: 'RELEASE_ISOLATION',
    params: [p('guardOverride', 'catalog_id', false)] },

  UNBLOCK_PROCESS: { type: 'UNBLOCK_PROCESS', needsApproval: true, reversible: false,
    params: [p('processName', 'process_name', true)] },
  RESTORE_FILE: { type: 'RESTORE_FILE', needsApproval: true, reversible: false,
    params: [p('quarantineId', 'catalog_id', true)] },
  UNBLOCK_HASH: { type: 'UNBLOCK_HASH', needsApproval: true, reversible: false,
    params: [p('sha256', 'sha256', true)] },
  RELEASE_ISOLATION: { type: 'RELEASE_ISOLATION', needsApproval: true, reversible: false, params: [] },

  RUN_APPROVED_QUERY: { type: 'RUN_APPROVED_QUERY', needsApproval: false, reversible: false,
    params: [p('queryId', 'catalog_id', true)] },
  COLLECT_ARTEFACT: { type: 'COLLECT_ARTEFACT', needsApproval: true, reversible: false,
    params: [p('artefactId', 'catalog_id', true)] },
  SCAN_PATH: { type: 'SCAN_PATH', needsApproval: false, reversible: false,
    params: [p('path', 'local_abs_path', true)] },
  INSTALL_PATCHES: { type: 'INSTALL_PATCHES', needsApproval: true, reversible: false,
    params: [p('patchIds', 'catalog_id_list', true)] },
  REFRESH_POLICY: { type: 'REFRESH_POLICY', needsApproval: false, reversible: false, params: [] },

  // Software from the approved, signed package catalogue (decision 4).
  // softwareId is a catalogue id; the package is a signed artefact
  // (ARTIFACT_KIND_SOFTWARE_PACKAGE, version = softwareId). No installer
  // path, URL or command line is ever sent.
  INSTALL_SOFTWARE: { type: 'INSTALL_SOFTWARE', needsApproval: true, reversible: false,
    params: [p('softwareId', 'catalog_id', true)] },
  UNINSTALL_SOFTWARE: { type: 'UNINSTALL_SOFTWARE', needsApproval: true, reversible: false,
    params: [p('softwareId', 'catalog_id', true)] },

  // Decision 14: point the device's DNS client at the webfilter resolver
  // and undo it. No parameters (the address is in the signed policy), no
  // approval: DNS client configuration only, reversible.
  APPLY_DNS_FILTER: { type: 'APPLY_DNS_FILTER', needsApproval: false, reversible: true, reversedBy: 'REMOVE_DNS_FILTER',
    params: [] },
  REMOVE_DNS_FILTER: { type: 'REMOVE_DNS_FILTER', needsApproval: false, reversible: false, params: [] },

  // Device control (decision 14 F1, docs/agent/DEVICE-CONTROL.md). APPLY
  // names the SHA-256 of the signed devicecontrol section to enforce; the
  // exception is a two-person gated operation; break glass and revoke only
  // remove restrictions.
  APPLY_DEVICE_CONTROL: { type: 'APPLY_DEVICE_CONTROL', needsApproval: false, reversible: true, reversedBy: 'REMOVE_DEVICE_CONTROL',
    params: [p('policySha256', 'sha256', true)] },
  REMOVE_DEVICE_CONTROL: { type: 'REMOVE_DEVICE_CONTROL', needsApproval: false, reversible: false, params: [] },
  ALLOW_DEVICE_TEMPORARILY: { type: 'ALLOW_DEVICE_TEMPORARILY', needsApproval: true, reversible: true, reversedBy: 'REVOKE_DEVICE_EXCEPTION',
    params: [p('device', 'usb_device_id', true), p('expiresAt', 'unix_time', true)] },
  REVOKE_DEVICE_EXCEPTION: { type: 'REVOKE_DEVICE_EXCEPTION', needsApproval: false, reversible: false,
    params: [p('device', 'usb_device_id', true)] },
  // Batch F3: the device's whole configuration baseline. Approval only for
  // high-impact items (commandNeedsApproval below); low-impact items need none.
  APPLY_CONFIG_BASELINE: { type: 'APPLY_CONFIG_BASELINE', needsApproval: false, reversible: true, reversedBy: 'REVERT_CONFIG',
    params: [p('items', 'config_items', true), p('baselineId', 'catalog_id', false), p('baselineVersion', 'catalog_id', false)] },
  REVERT_CONFIG: { type: 'REVERT_CONFIG', needsApproval: false, reversible: false,
    params: [p('remediationIds', 'catalog_id_list', false)] },

  // Decision 14, batch F2 (docs/agent/HOST-FIREWALL.md): enforce the signed
  // `firewall` section whose SHA-256 is policySha256, and remove it. No
  // approval at the agent; the firewall rollout requires a second person
  // for more than one device, and the generic command route refuses both.
  APPLY_FIREWALL_POLICY: { type: 'APPLY_FIREWALL_POLICY', needsApproval: false, reversible: true, reversedBy: 'REMOVE_FIREWALL_POLICY',
    params: [p('policySha256', 'sha256', true), p('guardOverride', 'catalog_id', false)] },
  REMOVE_FIREWALL_POLICY: { type: 'REMOVE_FIREWALL_POLICY', needsApproval: false, reversible: false, params: [] },

  // Decision 15 (docs/agent/scope/netdata.md): arm endpoint-DLP blocking for
  // the signed `dlp` section whose SHA-256 is policySha256, and disarm it.
  // Issued only by the DLP enforcement rollout (perimeter/dlp.service.ts),
  // which needs a second person for more than one device.
  APPLY_DLP_POLICY: { type: 'APPLY_DLP_POLICY', needsApproval: false, reversible: true, reversedBy: 'REMOVE_DLP_POLICY',
    params: [p('policySha256', 'sha256', true)] },
  REMOVE_DLP_POLICY: { type: 'REMOVE_DLP_POLICY', needsApproval: false, reversible: false, params: [] },
  // Decision 14, batch D2 (docs/agent/REMOTE-ASSISTANCE.md): view-only
  // remote assistance. No approval at the agent (the user's consent on the
  // device is the gate); the assist service can require a second person.
  START_ASSIST_SESSION: { type: 'START_ASSIST_SESSION', needsApproval: false, reversible: true, reversedBy: 'END_ASSIST_SESSION',
    params: [p('sessionId', 'catalog_id', true), p('relayId', 'catalog_id', true), p('technician', 'principal', true),
      p('reason', 'display_text', true), p('ticket', 'display_text', false), p('endsAt', 'unix_time', true)] },
  END_ASSIST_SESSION: { type: 'END_ASSIST_SESSION', needsApproval: false, reversible: false, params: [p('sessionId', 'catalog_id', true)] },
  // Decision 15: on-demand quick or full scan; the device chooses the roots
  // from its signed prevent policy. scope is one of SCAN_DEVICE_SCOPES.
  SCAN_DEVICE: { type: 'SCAN_DEVICE', needsApproval: false, reversible: false,
    params: [p('scope', 'catalog_id', true)] },
  // Decision 15 (scope lane itops): one patch assessment now. Read-only, no
  // parameters, no approval; long-running (accepted, then the counts).
  ASSESS_PATCHES: { type: 'ASSESS_PATCHES', needsApproval: false, reversible: false, params: [] },
  // Decision 15: read-only container image inventory (containers module,
  // Linux). scanId is the container scan key; no path or image name is sent.
  COLLECT_CONTAINER_IMAGES: { type: 'COLLECT_CONTAINER_IMAGES', needsApproval: false, reversible: false,
    params: [p('scanId', 'catalog_id', true)] },
  // Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md). No approval at
  // the agent; issued only by the agent-guard module (safe mode needs a
  // second person beyond one device: blast radius).
  SET_SAFE_MODE: { type: 'SET_SAFE_MODE', needsApproval: false, reversible: true, reversedBy: 'SET_SAFE_MODE',
    params: [p('state', 'catalog_id', true), p('reason', 'display_text', true)] },
  RESET_CIRCUIT_BREAKER: { type: 'RESET_CIRCUIT_BREAKER', needsApproval: false, reversible: false,
    params: [p('module', 'catalog_id', true)] },
  ROLLBACK_AGENT_UPDATE: { type: 'ROLLBACK_AGENT_UPDATE', needsApproval: false, reversible: false,
    params: [p('version', 'catalog_id', true), p('sha256', 'sha256', true)] },
  SET_UNINSTALL_CODE: { type: 'SET_UNINSTALL_CODE', needsApproval: false, reversible: false,
    params: [p('codeVerifier', 'sha256', true), p('generation', 'catalog_id', true)] },
  // Decision 17 (docs/agent/APP-CONTROL.md): apply the SecurityIQ App Control
  // policy pair of the signed `appcontrol` section whose SHA-256 is
  // policySha256, in mode audit|enforce (APP_CONTROL_MODES), and remove it.
  // No approval at the agent; issued only by an App Control rollout, which
  // needs a second person for enforce mode or more than five devices.
  // guardOverride: added by agent-guard for enforce mode on a protected device.
  APPLY_APP_CONTROL_POLICY: { type: 'APPLY_APP_CONTROL_POLICY', needsApproval: false, reversible: true, reversedBy: 'REMOVE_APP_CONTROL_POLICY',
    params: [p('policySha256', 'sha256', true), p('mode', 'catalog_id', true), p('guardOverride', 'catalog_id', false)] },
  REMOVE_APP_CONTROL_POLICY: { type: 'REMOVE_APP_CONTROL_POLICY', needsApproval: false, reversible: false, params: [] },
  // Decision 17 (docs/agent/BITLOCKER-RANSOMWARE.md 2): escrow and rotation
  // need no approval (they only copy a key to its escrow, or replace a viewed
  // one); ENABLE_BITLOCKER is a gated agent operation (two people). volume:
  // lower-case drive letter (BITLOCKER_VOLUME_RE); protectorId: lower-case
  // GUID (BITLOCKER_PROTECTOR_RE); addProtector: only 'yes'.
  ESCROW_BITLOCKER_KEY: { type: 'ESCROW_BITLOCKER_KEY', needsApproval: false, reversible: false,
    params: [p('volume', 'catalog_id', false), p('addProtector', 'catalog_id', false)] },
  ROTATE_BITLOCKER_KEY: { type: 'ROTATE_BITLOCKER_KEY', needsApproval: false, reversible: false,
    params: [p('volume', 'catalog_id', true), p('protectorId', 'catalog_id', true)] },
  ENABLE_BITLOCKER: { type: 'ENABLE_BITLOCKER', needsApproval: true, reversible: false, params: [p('volume', 'catalog_id', true)] },
};

/** Mirrors of Go command.BitLockerVolumeRe and BitLockerProtectorRe. */
export const BITLOCKER_VOLUME_RE = /^[a-z]$/;
export const BITLOCKER_PROTECTOR_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Mirror of Go command.AppControlModes. */
export const APP_CONTROL_MODES = ['audit', 'enforce'] as const;

/** Lane agentctl: issued only by the agent-guard module, never on the generic command route. */
export const AGENTCTL_ONLY_COMMANDS: AgentCommandType[] = ['SET_SAFE_MODE', 'RESET_CIRCUIT_BREAKER', 'ROLLBACK_AGENT_UPDATE', 'SET_UNINSTALL_CODE'];

/** Decision 15-style mirror of Go command.SafeModeStates. */
export const SAFE_MODE_STATES = ['on', 'off'] as const;

/** Issued only by the remote-assistance service (assist.service.ts), never on the generic command route. */
export const ASSIST_ONLY_COMMANDS: AgentCommandType[] = ['START_ASSIST_SESSION', 'END_ASSIST_SESSION'];

/** Issued only by a firewall rollout (firewall.service.ts), never on the generic command route. */
export const ROLLOUT_ONLY_COMMANDS: AgentCommandType[] = ['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY',
  // Decision 15: issued only by a DLP enforcement rollout.
  'APPLY_DLP_POLICY', 'REMOVE_DLP_POLICY',
  // Decision 17: issued only by an App Control rollout (app-control.service.ts).
  'APPLY_APP_CONTROL_POLICY', 'REMOVE_APP_CONTROL_POLICY'];

/**
 * Remediations of the agent's config module that change something which can
 * lock people out (internal/modules/config/catalogue.go, Impact "high"). An
 * APPLY_CONFIG_BASELINE that enforces one of them needs a passed decision-gate
 * approval of exactly its parameters (two-person: proposer != approver), like
 * a gated operation; the agent refuses it without approval_ref. A spec checks
 * this list against catalogue.go.
 */
export const HIGH_IMPACT_REMEDIATIONS: readonly string[] = [
  'win.lsa.protection', 'win.rdp.nla', 'win.account_policy.lockout',
  'linux.sshd.permit_root_login', 'linux.sshd.password_auth',
];

/** Types whose approval depends on their parameters (see commandNeedsApproval). */
export const AGENT_CONDITIONALLY_GATED: AgentCommandType[] = ['APPLY_CONFIG_BASELINE'];

export interface ConfigItem { id: string; mode: 'audit' | 'enforce_once' | 'enforce_continuous'; params: Record<string, number> }

const CONFIG_MODE_RE = /^(audit|enforce_once|enforce_continuous)$/;
const CONFIG_NAME_RE = /^[a-z][a-z0-9_]{0,31}$/;
const CONFIG_VALUE_RE = /^[0-9]{1,9}$/;
export const MAX_CONFIG_ITEMS = 64;
export const MAX_CONFIG_ITEM_PARAMS = 8;
export const MAX_CONFIG_ITEMS_LENGTH = 4096;

/** Mirrors Go command.ParseConfigItems: an error string, or the items. */
export function parseConfigItems(v: string): ConfigItem[] | string {
  if (!v || Buffer.byteLength(v) > MAX_CONFIG_ITEMS_LENGTH) return `must be 1-${MAX_CONFIG_ITEMS_LENGTH} bytes of baseline items`;
  const parts = v.split(';');
  if (parts.length > MAX_CONFIG_ITEMS) return `at most ${MAX_CONFIG_ITEMS} items`;
  const seen = new Set<string>();
  const out: ConfigItem[] = [];
  for (const part of parts) {
    const fields = part.split(',');
    const eq = fields[0].indexOf('=');
    const id = eq < 0 ? '' : fields[0].slice(0, eq);
    const mode = eq < 0 ? '' : fields[0].slice(eq + 1);
    if (!CATALOG_ID_RE.test(id) || !CONFIG_MODE_RE.test(mode)) return `item "${fields[0]}" must be <catalogue id>=audit|enforce_once|enforce_continuous`;
    if (seen.has(id)) return `item "${id}" appears twice`;
    seen.add(id);
    if (fields.length - 1 > MAX_CONFIG_ITEM_PARAMS) return `item "${id}": at most ${MAX_CONFIG_ITEM_PARAMS} parameters`;
    const params: Record<string, number> = {};
    for (const f of fields.slice(1)) {
      const c = f.indexOf(':');
      const name = c < 0 ? '' : f.slice(0, c);
      const value = c < 0 ? '' : f.slice(c + 1);
      if (!CONFIG_NAME_RE.test(name) || !CONFIG_VALUE_RE.test(value)) return `item "${id}": parameter "${f}" must be <name>:<decimal integer>`;
      if (Object.prototype.hasOwnProperty.call(params, name)) return `item "${id}": parameter "${name}" appears twice`;
      params[name] = Number(value);
    }
    out.push({ id, mode: mode as ConfigItem['mode'], params });
  }
  return out;
}

/** Canonical items string: items sorted by id, parameters by name. */
export function formatConfigItems(items: ConfigItem[]): string {
  return [...items].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((i) => [`${i.id}=${i.mode}`, ...Object.keys(i.params).sort().map((k) => `${k}:${i.params[k]}`)].join(','))
    .join(';');
}

/**
 * Does this command need a decision-gate approval? The catalogue flag, or for
 * APPLY_CONFIG_BASELINE any high-impact remediation in an enforce mode.
 * An unparsable items value is treated as needing approval (fail closed;
 * validateAgentParams refuses it anyway).
 */
export function commandNeedsApproval(type: AgentCommandType, params: Record<string, string>): boolean {
  if (AGENT_COMMAND_CATALOGUE[type].needsApproval) return true;
  if (type !== 'APPLY_CONFIG_BASELINE') return false;
  const items = parseConfigItems(params.items ?? '');
  if (typeof items === 'string') return true;
  return items.some((i) => i.mode !== 'audit' && HIGH_IMPACT_REMEDIATIONS.includes(i.id));
}

/**
 * Commands that need decision-gate approval but are NOT containment: the
 * server ACTION_CATALOGUE lists them with mode `agent_operation`, not
 * `edr_delegate`. They are issued through the dispatcher's agent_operation
 * branch (AgentCommandService.dispatchGatedOperation) or
 * AgentCommandService.issueGatedOperation, and their approval reference must
 * be a passed gate evaluation of a response action of the SAME type targeting
 * the SAME device (see agent-command.service.ts).
 */
export const AGENT_GATED_OPERATIONS: AgentCommandType[] = [
  'COLLECT_ARTEFACT', 'INSTALL_PATCHES', 'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE',
  // Decision 14 F1: a temporary device-control exception (two people, single use).
  'ALLOW_DEVICE_TEMPORARILY',
  // Batch F3: gated only when it enforces a high-impact item (commandNeedsApproval).
  'APPLY_CONFIG_BASELINE',
  // Decision 17: turning BitLocker on (escrow first at the agent; irreversible).
  'ENABLE_BITLOCKER',
];

/**
 * The agent module whose heartbeat must report healthy before the dispatcher
 * issues a gated operation (docs/agent/CONTRACTS.md, "Modules"). The
 * `collect` module (collect lane) takes COLLECT_ARTEFACT; until a module of
 * that name is healthy and declares the command, the dispatcher reports the
 * action as approved but NOT enforced.
 */
export const GATED_OPERATION_MODULE: Record<string, string> = {
  INSTALL_SOFTWARE: 'software',
  UNINSTALL_SOFTWARE: 'software',
  INSTALL_PATCHES: 'patch',
  COLLECT_ARTEFACT: 'collect',
  ALLOW_DEVICE_TEMPORARILY: 'devicecontrol',
  APPLY_CONFIG_BASELINE: 'config',
  ENABLE_BITLOCKER: 'bitlocker',
};

/**
 * Decision 3: how long an `accepted` (long-running) command may stay open
 * after it was issued before the server fails it. Types not listed keep their
 * normal expiry.
 */
export const LONG_RUNNING_DEADLINE_SECONDS: Partial<Record<AgentCommandType, number>> = {
  INSTALL_PATCHES: 24 * 3600,
  INSTALL_SOFTWARE: 24 * 3600,
  UNINSTALL_SOFTWARE: 24 * 3600,
  // The collect module answers `accepted` and uploads the artefact later
  // (WIRE.md documents the 2-hour deadline).
  COLLECT_ARTEFACT: 2 * 3600,
  // The agent answers `accepted` when the policy carrying the named section
  // has not reached it yet, and completes when it arrives (30 min on the agent).
  APPLY_DEVICE_CONTROL: 3600,
  // The assist module answers `accepted` and completes when the session
  // ends (consent timeout plus at most 240 minutes of session).
  START_ASSIST_SESSION: 5 * 3600,
  // Decision 15: prevent answers `accepted` and reports the totals when every
  // root is done; the whole scan is bounded by prevent's limits.max_duration
  // (at most 2 h by default), plus slack for a busy device.
  SCAN_DEVICE: 3 * 3600,
  // A Windows Update search can take many minutes on a slow link.
  ASSESS_PATCHES: 3600,
  // Decision 17: bitlocker answers `accepted` and completes when the volume
  // is protected (used-space encryption of a laptop disk).
  ENABLE_BITLOCKER: 12 * 3600,
};

/** Decision 15: the scopes SCAN_DEVICE accepts (Go command.ScanScopes). */
export const SCAN_DEVICE_SCOPES = ['quick', 'full'] as const;

/** The response actions the dispatcher may hand to an agent (server mode edr_delegate). */
export const AGENT_RESPONSE_ACTIONS: AgentCommandType[] = [
  'TERMINATE_PROCESS', 'BLOCK_PROCESS', 'QUARANTINE_FILE', 'BLOCK_HASH', 'ISOLATE_ENDPOINT',
];

/** Hard cap from the agent's Verifier.MaxLifetime default. */
export const MAX_COMMAND_LIFETIME_SECONDS = 15 * 60;

export function isAgentCommandType(value: string): value is AgentCommandType {
  return Object.prototype.hasOwnProperty.call(AGENT_COMMAND_CATALOGUE, value);
}

const SHA256_RE = /^[0-9a-f]{64}$/;
const CATALOG_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const USB_DEVICE_RE = /^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$/;
const PRINCIPAL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$/;
/** Go CheckDisplayText: unicode.IsLetter/IsMark/IsNumber, Pd, space and the listed punctuation. */
const DISPLAY_TEXT_CHAR_RE = /^[\p{L}\p{M}\p{N}\p{Pd} .,:;!?'"()[\]/#&+\-_@%*=]$/u;

/** Mirrors Go command.CheckDisplayText. */
export function checkDisplayText(v: string): string | null {
  const chars = Array.from(v);
  let visible = false;
  for (const c of chars) {
    if (c === ' ') continue;
    if (!DISPLAY_TEXT_CHAR_RE.test(c)) return `character U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')} is not allowed in display text`;
    visible = true;
  }
  if (chars.length === 0 || chars.length > 200 || !visible) return 'must be 1-200 characters with at least one that is not a space';
  return null;
}
// Go: ^[^/\\:*?"<>|\x00-\x1f]{1,255}$ — counted in runes. Array.from counts
// code points, which matches Go's rune count for valid UTF-8.
const PROC_NAME_FORBIDDEN_RE = /[/\\:*?"<>|\x00-\x1f]/;

/**
 * Mirrors Go `checkKind`. The server validates as the strictest agent would.
 * `goos` (the device's enrolled platform), when known, adds the per-OS form
 * of pathsafe.ForOS to `local_abs_path`; without it, pathsafe.LocalAbs.
 */
export function checkKind(kind: ParamKind, v: string, goos?: string): string | null {
  switch (kind) {
    case 'pid': {
      // Go: strconv.ParseInt(v, 10, 64) and n > 4. ParseInt accepts a leading
      // sign; reject anything that is not plain decimal to stay strictly inside.
      if (!/^[+-]?\d{1,19}$/.test(v)) return 'must be a user-space process id';
      const n = BigInt(v);
      if (n > BigInt('9223372036854775807') || n <= BigInt(4)) return 'must be a user-space process id';
      return null;
    }
    case 'process_name': {
      const runes = Array.from(v).length;
      if (runes < 1 || runes > 255 || PROC_NAME_FORBIDDEN_RE.test(v)) return 'must be a bare executable name';
      return null;
    }
    case 'local_abs_path':
      // pathsafe.LocalAbs (or ForOS for the device's OS). The agent's
      // pathsafe.Local also checks the drive type on Windows.
      return checkLocalAbsPath(v, goos && ['windows', 'linux', 'darwin'].includes(goos) ? goos : undefined);
    case 'sha256':
      return SHA256_RE.test(v) ? null : 'must be lowercase hex SHA-256';
    case 'catalog_id':
      return CATALOG_ID_RE.test(v) ? null : 'must be a catalogue id';
    case 'catalog_id_list':
      for (const id of v.split(',')) {
        if (!CATALOG_ID_RE.test(id)) return `"${id}" is not a catalogue id`;
      }
      return null;
    case 'config_items': {
      const r = parseConfigItems(v);
      return typeof r === 'string' ? r : null;
    }
    case 'unix_time': {
      // Go: strconv.ParseInt(v, 10, 64), 1_000_000_000 <= n <= 9_999_999_999.
      // ParseInt takes a sign; "+1765195200" is accepted there, so here too.
      if (!/^[+-]?\d{1,19}$/.test(v)) return 'must be a Unix time in seconds';
      const n = BigInt(v);
      if (n < BigInt(1_000_000_000) || n > BigInt(9_999_999_999)) return 'must be a Unix time in seconds';
      return null;
    }
    case 'usb_device_id':
      return USB_DEVICE_RE.test(v) ? null : 'must be vvvv:pppp or vvvv:pppp:serial';
    case 'principal':
      return PRINCIPAL_RE.test(v) ? null : 'must be an account name local@domain';
    case 'display_text':
      return checkDisplayText(v);
    default:
      return `unknown parameter kind "${kind as string}"`;
  }
}

/** Mirrors Go `checkParams`: declared, required and well-formed; nothing else. */
export function validateAgentParams(type: string, params: Record<string, unknown>, goos?: string): string[] {
  if (!isAgentCommandType(type)) return [`unknown command type "${type}"`];
  const spec = AGENT_COMMAND_CATALOGUE[type];
  const errors: string[] = [];
  const declared = new Set<string>();
  for (const param of spec.params) {
    declared.add(param.name);
    const raw = params[param.name];
    if (raw === undefined || raw === null || raw === '') {
      if (param.required) errors.push(`missing parameter "${param.name}"`);
      continue;
    }
    if (typeof raw !== 'string') {
      errors.push(`parameter "${param.name}": must be a string`);
      continue;
    }
    const err = checkKind(param.kind, raw, goos);
    if (err) errors.push(`parameter "${param.name}": ${err}`);
  }
  for (const name of Object.keys(params)) {
    if (!declared.has(name)) errors.push(`undeclared parameter "${name}"`);
  }
  if (type === 'SCAN_DEVICE' && typeof params.scope === 'string' && params.scope !== ''
    && !(SCAN_DEVICE_SCOPES as readonly string[]).includes(params.scope)) {
    errors.push(`parameter "scope": must be one of ${SCAN_DEVICE_SCOPES.join(', ')}`);
  }
  if (type === 'APPLY_APP_CONTROL_POLICY' && typeof params.mode === 'string' && params.mode !== ''
    && !(APP_CONTROL_MODES as readonly string[]).includes(params.mode)) {
    errors.push(`parameter "mode": must be one of ${APP_CONTROL_MODES.join(', ')}`);
  }
  if (type === 'ESCROW_BITLOCKER_KEY' || type === 'ROTATE_BITLOCKER_KEY' || type === 'ENABLE_BITLOCKER') {
    if (typeof params.volume === 'string' && params.volume !== '' && !BITLOCKER_VOLUME_RE.test(params.volume)) {
      errors.push('parameter "volume": must be one drive letter in lower case, without the colon');
    }
    if (typeof params.protectorId === 'string' && params.protectorId !== '' && !BITLOCKER_PROTECTOR_RE.test(params.protectorId)) {
      errors.push('parameter "protectorId": must be a protector GUID in lower case, without braces');
    }
    if (typeof params.addProtector === 'string' && params.addProtector !== '' && params.addProtector !== 'yes') {
      errors.push('parameter "addProtector": must be yes');
    }
  }
  return errors;
}

/**
 * Convert response-action parameters (numbers allowed, e.g. pid) into the
 * string map the agent signs. Empty optional values are dropped, because the
 * agent treats "" as absent and a signed empty value is noise.
 */
export function toAgentParams(params: Record<string, unknown> | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(params ?? {})) {
    if (v === undefined || v === null || v === '') continue;
    // A non-integral number becomes e.g. "1.5" and fails the pid check later.
    if (typeof v === 'number' && Number.isFinite(v)) out[k] = String(v);
    else if (typeof v === 'string') out[k] = v;
    else out[k] = JSON.stringify(v); // rejected later by validateAgentParams' kind checks
  }
  return out;
}
