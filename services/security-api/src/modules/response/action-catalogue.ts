/**
 * The response action catalogue.
 *
 * ── THE CENTRAL CONSTRAINT ───────────────────────────────────────────────────
 * This is a CLOSED SET. There is no `RUN_COMMAND`, no `EXECUTE_SCRIPT`, no
 * arbitrary remote shell — and there must never be one. An endpoint platform
 * with a generic remote-execution primitive IS a remote-execution platform, and
 * every control around it becomes advisory the moment someone needs a shortcut.
 *
 * Adding an action means adding a typed entry here with declared reversibility,
 * blast radius and required capability. That is deliberately more friction than
 * passing a string.
 */

export type ActionType =
  | 'BLOCK_PROCESS'
  | 'TERMINATE_PROCESS'
  | 'QUARANTINE_FILE'
  | 'BLOCK_HASH'
  | 'BLOCK_IP'
  | 'BLOCK_DOMAIN'
  | 'ISOLATE_ENDPOINT'
  | 'ENABLE_FIREWALL'
  | 'ENABLE_ENCRYPTION'
  | 'RESTORE_CONFIGURATION'
  // ── Data Security / AI Security / Agentic SecOps ──────────────────────────
  | 'BLOCK_ACCESS'
  | 'RESTRICT_ACCESS'
  | 'PROTECT_DATA'
  | 'DISABLE_AGENT_ACTION'
  | 'REVOKE_TOOL_ACCESS'
  | 'REVOKE_SESSION'
  | 'CREATE_INCIDENT'
  | 'REQUEST_HUMAN_APPROVAL'
  // ── Agent operations (approved 9 Dec 2026; control-plane lane) ────────────
  | 'INSTALL_SOFTWARE'
  | 'UNINSTALL_SOFTWARE'
  | 'INSTALL_PATCHES'
  | 'COLLECT_ARTEFACT'
  // ── Device control (decision 14 F1; docs/agent/DEVICE-CONTROL.md) ─────────
  | 'ALLOW_DEVICE_TEMPORARILY'
  // ── Configuration enforcement (decision 14, batch F3) ─────────────────────
  | 'APPLY_CONFIG_BASELINE'
  // ── BitLocker (decision 17; docs/agent/BITLOCKER-RANSOMWARE.md 2.6) ──────
  | 'ENABLE_BITLOCKER';

export type ExecutionMode =
  | 'mdm_delegate' | 'edr_delegate' | 'network_delegate'
  /** Enforced by the agent runtime / policy plane rather than a device change. */
  | 'policy_enforce'
  /** Handled inside SecurityIQ — no external system touched. */
  | 'internal'
  /**
   * A typed, catalogue-bound operation performed by the in-house SecurityIQ
   * agent (install/uninstall from the signed package catalogue, approved
   * patches, a catalogued artefact). Not containment, so not edr_delegate.
   * Parameters are catalogue ids only: never a path, URL or command line.
   */
  | 'agent_operation'
  | 'recommend';

export interface ParameterSpec {
  name: string;
  type: 'string' | 'number' | 'hash' | 'ip' | 'domain' | 'path'
    /** An id from an approved catalogue (agent KindCatalogID). Never a path or URL. */
    | 'catalog_id'
    /** Comma-separated catalogue ids (agent KindIDList), e.g. patch ids. */
    | 'catalog_id_list'
    /** Unix seconds (agent KindUnixTime), e.g. an expiry. */
    | 'unix_time'
    /** "vvvv:pppp" or "vvvv:pppp:serial" (agent KindUSBDevice). */
    | 'usb_device_id'
    /** Configuration baseline items (agent KindConfigItems): `id=mode[,name:value]*` joined by ';'. */
    | 'config_items';

  required: boolean;
  description: string;
}

export interface ActionSpec {
  type: ActionType;
  label: string;
  description: string;
  /** Who actually performs the change. SecurityIQ never touches the endpoint. */
  mode: ExecutionMode;
  capability: string;
  reversible: boolean;
  blastRadius: 'device' | 'user' | 'zone' | 'fleet';
  /** Highest automation level this action may ever run at. */
  maxAutomationLevel: 'recommend_only' | 'one_click_approve' | 'pre_authorized' | 'automatic_low_impact';
  parameters: ParameterSpec[];
  /** Stated plainly because an operator approving this must understand it. */
  userImpact: string;
}

const HASH = { name: 'sha256', type: 'hash' as const, required: true, description: 'SHA-256 of the file' };
const PID = { name: 'pid', type: 'number' as const, required: true, description: 'Process identifier' };
const PROCESS_NAME = { name: 'processName', type: 'string' as const, required: true, description: 'Process image name' };

export const ACTION_CATALOGUE: Record<ActionType, ActionSpec> = {
  TERMINATE_PROCESS: {
    type: 'TERMINATE_PROCESS',
    label: 'Terminate process',
    description: 'Stop a single running process on one endpoint.',
    mode: 'edr_delegate',
    capability: 'response:execute',
    // The process is gone; you cannot un-kill it. Whatever it was doing stops.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [PID, PROCESS_NAME],
    userImpact: 'The application stops immediately. Unsaved work in that process is lost.',
  },

  BLOCK_PROCESS: {
    type: 'BLOCK_PROCESS',
    label: 'Block process execution',
    description: 'Prevent a named executable from launching on an endpoint.',
    mode: 'edr_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [PROCESS_NAME],
    userImpact: 'The application will not start until the block is lifted.',
  },

  QUARANTINE_FILE: {
    type: 'QUARANTINE_FILE',
    label: 'Quarantine file',
    description: 'Move a file to protected storage where it cannot execute.',
    mode: 'edr_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'path', type: 'path', required: true, description: 'Absolute file path' },
      { ...HASH, required: false },
    ],
    userImpact: 'The file disappears from its location. It is retained and restorable.',
  },

  BLOCK_HASH: {
    type: 'BLOCK_HASH',
    label: 'Block file hash',
    description: 'Prevent a specific binary from executing anywhere in the estate.',
    mode: 'edr_delegate',
    capability: 'response:execute',
    reversible: true,
    // Fleet-wide by nature — one wrong hash stops a legitimate application
    // everywhere at once.
    blastRadius: 'fleet',
    maxAutomationLevel: 'recommend_only',
    parameters: [HASH],
    userImpact: 'That binary will not run on any endpoint until the block is lifted.',
  },

  BLOCK_IP: {
    type: 'BLOCK_IP',
    label: 'Block IP address',
    description: 'Deny traffic to an address at the network control point.',
    mode: 'network_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'zone',
    maxAutomationLevel: 'one_click_approve',
    parameters: [{ name: 'address', type: 'ip', required: true, description: 'IPv4 or IPv6 address' }],
    userImpact: 'All traffic to that address is dropped for hosts in scope.',
  },

  BLOCK_DOMAIN: {
    type: 'BLOCK_DOMAIN',
    label: 'Block domain',
    description: 'Deny DNS resolution for a domain.',
    mode: 'network_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'zone',
    maxAutomationLevel: 'one_click_approve',
    parameters: [{ name: 'domain', type: 'domain', required: true, description: 'Fully qualified domain name' }],
    userImpact: 'The domain becomes unreachable for hosts in scope.',
  },

  ISOLATE_ENDPOINT: {
    type: 'ISOLATE_ENDPOINT',
    label: 'Isolate endpoint',
    description: 'Cut network access except the management channel.',
    mode: 'edr_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    // Never automatic. Isolating the wrong laptop takes someone offline with no
    // warning, and the person best placed to judge that is a human.
    maxAutomationLevel: 'one_click_approve',
    parameters: [],
    userImpact: 'The user loses all network access immediately. They will notice within seconds.',
  },

  ENABLE_FIREWALL: {
    type: 'ENABLE_FIREWALL',
    label: 'Enable host firewall',
    description: 'Turn the host firewall on via policy.',
    mode: 'mdm_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'automatic_low_impact',
    parameters: [],
    userImpact: 'Usually none. Locally-listening services may become unreachable.',
  },

  ENABLE_ENCRYPTION: {
    type: 'ENABLE_ENCRYPTION',
    label: 'Enable disk encryption',
    description: 'Apply the encryption policy via MDM.',
    mode: 'mdm_delegate',
    capability: 'response:execute',
    // Initial encryption cannot be cleanly undone, and it is I/O heavy.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [],
    userImpact: 'Initial encryption runs in the background and may slow the device for hours. A restart and key escrow are typically required.',
  },

  RESTORE_CONFIGURATION: {
    type: 'RESTORE_CONFIGURATION',
    label: 'Restore configuration baseline',
    description: 'Re-apply the approved configuration baseline via MDM.',
    mode: 'mdm_delegate',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'baselineRef', type: 'string', required: true, description: 'Baseline or policy identifier' },
    ],
    userImpact: 'Local configuration changes are overwritten by the approved baseline.',
  },

  // ── Data Security ─────────────────────────────────────────────────────────

  BLOCK_ACCESS: {
    type: 'BLOCK_ACCESS',
    label: 'Block access to data',
    description: 'Deny an actor access to a specific data asset.',
    mode: 'policy_enforce',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'user',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'assetKey', type: 'string', required: true, description: 'Data asset identifier' },
      { name: 'actorId', type: 'string', required: true, description: 'User, process or agent identifier' },
    ],
    userImpact: 'The actor can no longer read the asset. Work depending on it will fail.',
  },

  RESTRICT_ACCESS: {
    type: 'RESTRICT_ACCESS',
    label: 'Restrict access to read-only',
    description: 'Downgrade an actor to read-only on a data asset or scope.',
    mode: 'policy_enforce',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'user',
    maxAutomationLevel: 'automatic_low_impact',
    parameters: [
      { name: 'assetKey', type: 'string', required: true, description: 'Data asset or scope identifier' },
      { name: 'actorId', type: 'string', required: true, description: 'Actor identifier' },
    ],
    userImpact: 'Reads continue; writes and exports are refused.',
  },

  PROTECT_DATA: {
    type: 'PROTECT_DATA',
    label: 'Apply data protection',
    description: 'Apply the protection control (encrypt, tokenise or label) to a data asset.',
    mode: 'policy_enforce',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'assetKey', type: 'string', required: true, description: 'Data asset identifier' },
      { name: 'protection', type: 'string', required: true, description: 'encrypt | tokenize | label' },
    ],
    userImpact: 'The asset gains a protection control. Applications not honouring the label may fail to open it.',
  },

  // ── AI Security ───────────────────────────────────────────────────────────

  DISABLE_AGENT_ACTION: {
    type: 'DISABLE_AGENT_ACTION',
    label: 'Disable an agent action type',
    description: 'Prevent an AI agent from performing a class of action.',
    mode: 'policy_enforce',
    capability: 'agent:constrain',
    reversible: true,
    blastRadius: 'user',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'agentKey', type: 'string', required: true, description: 'Agent identifier' },
      { name: 'actionType', type: 'string', required: true, description: 'tool_call | data_access | delegation' },
    ],
    userImpact: 'The agent stops performing that action class. Workflows relying on it stall.',
  },

  REVOKE_TOOL_ACCESS: {
    type: 'REVOKE_TOOL_ACCESS',
    label: 'Revoke agent tool access',
    description: 'Remove a tool from an AI agent\'s authorized capability set.',
    mode: 'policy_enforce',
    capability: 'agent:constrain',
    reversible: true,
    blastRadius: 'user',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'agentKey', type: 'string', required: true, description: 'Agent identifier' },
      { name: 'tool', type: 'string', required: true, description: 'Tool name to revoke' },
    ],
    userImpact: 'The agent can no longer invoke that tool. It should fail cleanly rather than silently.',
  },

  REVOKE_SESSION: {
    type: 'REVOKE_SESSION',
    label: 'Revoke session',
    description: 'Terminate an authenticated session and force re-authentication.',
    mode: 'policy_enforce',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'user',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'principal', type: 'string', required: true, description: 'User or agent principal' },
    ],
    userImpact: 'The user or agent is signed out immediately and must authenticate again.',
  },

  // ── Agentic SecOps ────────────────────────────────────────────────────────

  CREATE_INCIDENT: {
    type: 'CREATE_INCIDENT',
    label: 'Create incident',
    description: 'Open a tracked incident from a detection or policy decision.',
    // Handled entirely inside SecurityIQ. Nothing on any endpoint changes,
    // which is why this is the one action safe to fully automate.
    mode: 'internal',
    capability: 'case:write',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'automatic_low_impact',
    parameters: [
      { name: 'title', type: 'string', required: true, description: 'Incident title' },
      { name: 'subjectId', type: 'string', required: true, description: 'Endpoint, agent or user' },
    ],
    userImpact: 'None. An incident record is opened for analysts.',
  },

  REQUEST_HUMAN_APPROVAL: {
    type: 'REQUEST_HUMAN_APPROVAL',
    label: 'Request human approval',
    description: 'Pause and ask a named approver before proceeding.',
    mode: 'internal',
    capability: 'response:recommend',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'automatic_low_impact',
    parameters: [
      { name: 'approver', type: 'string', required: true, description: 'Approver identity or role' },
      { name: 'reason', type: 'string', required: true, description: 'What is being asked and why' },
    ],
    userImpact: 'None directly. The pending action waits for a decision.',
  },

  // ── Agent operations ──────────────────────────────────────────────────────
  // Performed by the SecurityIQ agent through a signed, device-bound command
  // that carries the decision-gate evaluation approving THIS action
  // (docs/agent/proposals/control-plane-gated-operations.md). Parameter names
  // mirror agent/securityiq-agent/internal/command/command.go exactly, and
  // every parameter is a catalogue id: the agent resolves it against its own
  // approved catalogue, so no caller can name an installer, URL or command.
  //
  // All four are declared IRREVERSIBLE, so the reversibility gate always
  // demands an explicit human approval and refuses pre_authorized/automatic
  // runs, on top of the one_click_approve ceiling.

  INSTALL_SOFTWARE: {
    type: 'INSTALL_SOFTWARE',
    label: 'Install approved software',
    description: 'Install a package from the signed, approved software catalogue on one endpoint.',
    mode: 'agent_operation',
    capability: 'response:execute',
    // An installer runs with system rights and may change shared components,
    // services and configuration. Uninstalling afterwards does not reliably
    // restore the previous state, so this is not honestly reversible.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'softwareId', type: 'catalog_id', required: true, description: 'Approved software catalogue id' },
    ],
    userImpact: 'New software is installed. The application may close or restart, and a reboot may be needed.',
  },

  UNINSTALL_SOFTWARE: {
    type: 'UNINSTALL_SOFTWARE',
    label: 'Uninstall software',
    description: 'Remove a catalogued software package from one endpoint.',
    mode: 'agent_operation',
    capability: 'response:execute',
    // Not reversible, although INSTALL_SOFTWARE exists: reinstalling is only
    // possible if the package is still in the approved catalogue, and the
    // uninstaller may delete the user's settings and local data. The agent
    // catalogue also declares it irreversible.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'softwareId', type: 'catalog_id', required: true, description: 'Software catalogue id to remove' },
    ],
    userImpact: 'The application is removed and stops working. Its settings and local data may be lost.',
  },

  INSTALL_PATCHES: {
    type: 'INSTALL_PATCHES',
    label: 'Install approved patches',
    description: 'Install specific patches from the approved patch catalogue on one endpoint.',
    mode: 'agent_operation',
    capability: 'response:execute',
    // Many OS and firmware updates cannot be rolled back at all, and those
    // that can need a separate, tested rollback.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'patchIds', type: 'catalog_id_list', required: true, description: 'Comma-separated approved patch catalogue ids' },
    ],
    userImpact: 'Patches install in the background. Applications may restart and a reboot may be required.',
  },

  COLLECT_ARTEFACT: {
    type: 'COLLECT_ARTEFACT',
    label: 'Collect forensic artefact',
    description: 'Copy one catalogued forensic artefact from an endpoint to SecurityIQ.',
    mode: 'agent_operation',
    capability: 'response:execute',
    // The device is not changed, but data that has left it cannot be
    // un-collected. Treated as irreversible so it always needs approval.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'artefactId', type: 'catalog_id', required: true, description: 'Approved artefact catalogue id' },
    ],
    userImpact: 'Usually none visible. Data from the device, which may include personal data, is copied to SecurityIQ.',
  },

  ALLOW_DEVICE_TEMPORARILY: {
    type: 'ALLOW_DEVICE_TEMPORARILY',
    label: 'Allow a USB device temporarily',
    description: 'Let one USB device (vendor:product[:serial]) be used on one endpoint until the expiry, despite device control.',
    mode: 'agent_operation',
    capability: 'response:execute',
    // REVOKE_DEVICE_EXCEPTION ends it early, and the agent removes it at
    // expiresAt by itself, online or offline.
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'device', type: 'usb_device_id', required: true, description: 'USB vendor:product, optionally :serial (lowercase hex ids)' },
      { name: 'expiresAt', type: 'unix_time', required: true, description: 'When the exception ends (Unix seconds)' },
    ],
    userImpact: 'The named device works on that endpoint until the expiry. Data can be copied to or from it in that time.',
  },

  // Batch F3 (docs/agent/CONFIG-ENFORCEMENT.md 6.2): the response-action
  // route is used for baselines that enforce a HIGH-IMPACT remediation
  // (lockout policy, LSA protection, RDP NLA, sshd root login and password
  // authentication), so a second person approves exactly those items and the
  // eight gates run. Low-impact items are dispatched by the Configuration
  // service without this route. Reversible: REVERT_CONFIG restores the
  // values the agent recorded before the change.
  APPLY_CONFIG_BASELINE: {
    type: 'APPLY_CONFIG_BASELINE',
    label: 'Enforce configuration baseline items',
    description: 'Apply items from the fixed configuration remediation catalogue on one endpoint, verified by their posture checks.',
    mode: 'agent_operation',
    capability: 'response:execute',
    reversible: true,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'items', type: 'config_items', required: true, description: 'Baseline items: catalogue id, mode and bounded integer parameters' },
      { name: 'baselineId', type: 'catalog_id', required: false, description: 'Baseline key (reporting only)' },
      { name: 'baselineVersion', type: 'catalog_id', required: false, description: 'Baseline version (reporting only)' },
    ],
    userImpact: 'Security settings change (for example account lockout, LSA protection, RDP or SSH sign-in rules). Users or admins relying on the old setting may be unable to sign in the old way.',
  },
  // Decision 17 (docs/agent/BITLOCKER-RANSOMWARE.md 2.6): turn BitLocker on
  // with a TPM and a recovery password protector. The agent escrows the
  // recovery password to SecurityIQ and starts encryption only after the
  // escrow is acknowledged. A second person approves; the eight gates run.
  ENABLE_BITLOCKER: {
    type: 'ENABLE_BITLOCKER',
    label: 'Turn on BitLocker',
    description: 'Protect one volume with BitLocker (TPM plus an escrowed recovery password, XTS-AES 256, used space only).',
    mode: 'agent_operation',
    capability: 'response:execute',
    // Initial encryption cannot be cleanly undone.
    reversible: false,
    blastRadius: 'device',
    maxAutomationLevel: 'one_click_approve',
    parameters: [
      { name: 'volume', type: 'catalog_id', required: true, description: 'Drive letter in lower case without the colon (c)' },
    ],
    userImpact: 'Encryption runs in the background and may slow the laptop for some hours. The recovery password is escrowed first.',
  },

};

export function isKnownAction(value: string): value is ActionType {
  return Object.prototype.hasOwnProperty.call(ACTION_CATALOGUE, value);
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  spec?: ActionSpec;
}

// Same as the agent's catalogIDRe (command.go); a catalogue id can never be a
// path, URL or command line.
const CATALOG_ID = '[a-z0-9][a-z0-9._-]{0,127}';

const PATTERNS: Record<string, RegExp> = {
  catalog_id: new RegExp(`^${CATALOG_ID}$`),
  catalog_id_list: new RegExp(`^${CATALOG_ID}(,${CATALOG_ID})*$`),
  // Syntax of agent KindConfigItems; the agent catalogue mirror re-checks limits.
  config_items: new RegExp(`^${CATALOG_ID}=(audit|enforce_once|enforce_continuous)(,[a-z][a-z0-9_]{0,31}:[0-9]{1,9}){0,8}(;${CATALOG_ID}=(audit|enforce_once|enforce_continuous)(,[a-z][a-z0-9_]{0,31}:[0-9]{1,9}){0,8}){0,63}$`),
  hash: /^[a-fA-F0-9]{64}$/,
  ip: /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/,
  domain: /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/,
  path: /^(\/|[A-Za-z]:\\).+/,
  unix_time: /^\d{10}$/,
  usb_device_id: /^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$/,
};

/**
 * Validate an action request against its spec.
 *
 * Strict rejection of unknown parameters matters as much as validating known
 * ones: an unknown key is how a caller smuggles something into a downstream
 * connector that the type system never saw.
 */
export function validateAction(
  type: string,
  parameters: Record<string, unknown> = {},
  automationLevel?: string,
): ValidationResult {
  const errors: string[] = [];

  if (!isKnownAction(type)) {
    return {
      valid: false,
      errors: [
        `Unknown action '${type}'. Actions are a closed set; arbitrary command execution is never permitted. Allowed: ${Object.keys(ACTION_CATALOGUE).join(', ')}.`,
      ],
    };
  }

  const spec = ACTION_CATALOGUE[type];

  for (const p of spec.parameters) {
    const value = parameters[p.name];
    if (value === undefined || value === null || value === '') {
      if (p.required) errors.push(`Missing required parameter '${p.name}' (${p.description}).`);
      continue;
    }
    if (p.type === 'number') {
      if (Number.isNaN(Number(value))) errors.push(`Parameter '${p.name}' must be a number.`);
      continue;
    }
    if ((p.type === 'catalog_id' || p.type === 'catalog_id_list' || p.type === 'usb_device_id' || p.type === 'unix_time' || p.type === 'config_items') && typeof value !== 'string') {
      // String(['a','b']) would read as "a,b" here and reach the agent as JSON.
      errors.push(`Parameter '${p.name}' must be a string.`);
      continue;
    }
    const pattern = PATTERNS[p.type];
    if (pattern && !pattern.test(String(value))) {
      errors.push(`Parameter '${p.name}' is not a valid ${p.type}.`);
    }
  }

  const allowed = new Set(spec.parameters.map((p) => p.name));
  for (const key of Object.keys(parameters)) {
    if (!allowed.has(key)) {
      errors.push(`Unexpected parameter '${key}' for ${type}. Only ${[...allowed].join(', ') || 'no parameters'} accepted.`);
    }
  }

  if (automationLevel) {
    const ladder = ['recommend_only', 'one_click_approve', 'pre_authorized', 'automatic_low_impact', 'break_glass'];
    const requested = ladder.indexOf(automationLevel);
    const ceiling = ladder.indexOf(spec.maxAutomationLevel);
    if (requested > ceiling && automationLevel !== 'break_glass') {
      errors.push(
        `${type} may not run at '${automationLevel}'. Its ceiling is '${spec.maxAutomationLevel}'.`,
      );
    }
  }

  return { valid: errors.length === 0, errors, spec };
}
