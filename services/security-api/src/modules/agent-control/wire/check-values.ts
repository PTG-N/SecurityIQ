/**
 * Values of a closed-set CHECK as pg_get_constraintdef prints it:
 * `CHECK ((type = ANY (ARRAY['A'::text, ...])))` or `CHECK (type IN ('A', ...))`.
 * Used by migrations that widen a constraint other lanes widen too, so they
 * add to its CURRENT values instead of replacing them with a fixed list.
 * (Kept out of the migration file: TypeORM treats every export of a
 * migration file as a migration class.) Dependency-free.
 */
export function checkValues(def: string): string[] {
  return [...def.matchAll(/'([A-Z_]+)'/g)].map((m) => m[1]);
}

/** The command types migration 1736064000000 adds (host firewall, batch F2). */
export const FIREWALL_COMMAND_TYPES = ['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY'];

/** The command type migration 1736093200000 adds (container images, decision 15). */
export const CONTAINER_COMMAND_TYPES = ['COLLECT_CONTAINER_IMAGES'];

/**
 * Every agent command type known when migration 1736064000000 was written
 * (after device control, batch F1, and configuration enforcement, batch F3): the migration's CHECK holds all of
 * these plus whatever the constraint already allowed (a lane merged later).
 */
export const ALL_AGENT_COMMAND_TYPES = [
  'TERMINATE_PROCESS', 'BLOCK_PROCESS', 'QUARANTINE_FILE', 'BLOCK_HASH', 'ISOLATE_ENDPOINT',
  'UNBLOCK_PROCESS', 'RESTORE_FILE', 'UNBLOCK_HASH', 'RELEASE_ISOLATION',
  'RUN_APPROVED_QUERY', 'COLLECT_ARTEFACT', 'SCAN_PATH', 'INSTALL_PATCHES', 'REFRESH_POLICY',
  'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'APPLY_DNS_FILTER', 'REMOVE_DNS_FILTER',
  'APPLY_DEVICE_CONTROL', 'REMOVE_DEVICE_CONTROL', 'ALLOW_DEVICE_TEMPORARILY', 'REVOKE_DEVICE_EXCEPTION',
  'APPLY_CONFIG_BASELINE', 'REVERT_CONFIG',
  ...FIREWALL_COMMAND_TYPES,
  // Decision 15 (lane vulnmgmt): a migration that runs after this list grew
  // widens to it as well; widening is harmless (the type was refused before).
  ...CONTAINER_COMMAND_TYPES,
];

/** The command types migration 1736095000000 adds (endpoint DLP, decision 15). */
export const DLP_COMMAND_TYPES = ['APPLY_DLP_POLICY', 'REMOVE_DLP_POLICY'];

/** The command types migration 1736083000000 adds (remote assistance, batch D2). */
export const ASSIST_COMMAND_TYPES = ['START_ASSIST_SESSION', 'END_ASSIST_SESSION'];

/**
 * Every agent command type known when migration 1736083000000 was written:
 * its CHECK holds all of these plus whatever the constraint already allowed.
 * (ALL_AGENT_COMMAND_TYPES above stays as 1736064000000 wrote it.)
 */
export const ALL_AGENT_COMMAND_TYPES_D2 = [...ALL_AGENT_COMMAND_TYPES, ...ASSIST_COMMAND_TYPES];

/**
 * Every response_action type known when migration 1736083000000 was written.
 * The two assist types are listed so the closed set names every agent
 * command a person can cause; the assist service records its own approval
 * (assist_session) and does not dispatch through the response pipeline.
 */
export const ALL_RESPONSE_ACTION_TYPES_D2 = [
  'BLOCK_PROCESS', 'TERMINATE_PROCESS', 'QUARANTINE_FILE', 'BLOCK_HASH',
  'BLOCK_IP', 'BLOCK_DOMAIN', 'ISOLATE_ENDPOINT', 'ENABLE_FIREWALL',
  'ENABLE_ENCRYPTION', 'RESTORE_CONFIGURATION',
  'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT',
  'ALLOW_DEVICE_TEMPORARILY',
  'APPLY_CONFIG_BASELINE',
  ...ASSIST_COMMAND_TYPES,
];

/** The command type migration 1736091000000 adds (decision 15, detect lane). */
export const SCAN_DEVICE_COMMAND_TYPES = ['SCAN_DEVICE'];

/** The command type migration 1736093000000 adds (on-demand patch assessment, decision 15, itops). */
export const ITOPS_COMMAND_TYPES = ['ASSESS_PATCHES'];

/**
 * Every agent command type this branch knows when migration 1736093000000 was
 * written: its CHECK holds all of these plus whatever the constraint already
 * allowed (types of lanes merged before or after keep theirs).
 */
export const ALL_AGENT_COMMAND_TYPES_ITOPS = [...ALL_AGENT_COMMAND_TYPES_D2, ...SCAN_DEVICE_COMMAND_TYPES, ...ITOPS_COMMAND_TYPES];

/**
 * Every agent command type known when migration 1736095000000 (endpoint
 * DLP, decision 15) was written: remote assistance's, SCAN_DEVICE and
 * ASSESS_PATCHES included, so the list names every type. Its CHECK holds
 * all of these plus whatever the constraint already allowed.
 */
export const ALL_AGENT_COMMAND_TYPES_DLP = [...ALL_AGENT_COMMAND_TYPES_ITOPS, ...DLP_COMMAND_TYPES];

/** The command types migration 1736099000000 adds (lane agentctl, agent control and guardrails). */
export const AGENTCTL_COMMAND_TYPES = ['SET_SAFE_MODE', 'RESET_CIRCUIT_BREAKER', 'ROLLBACK_AGENT_UPDATE', 'SET_UNINSTALL_CODE'];

/**
 * Every agent command type known when migration 1736099000000 (lane
 * agentctl) was written: its CHECK holds all of these plus whatever the
 * constraint already allowed (types of lanes merged before or after keep theirs).
 */
export const ALL_AGENT_COMMAND_TYPES_AGENTCTL = [...ALL_AGENT_COMMAND_TYPES_DLP, ...AGENTCTL_COMMAND_TYPES];

/** The command types migration 1736101900000 adds (decision 17, App Control, SME EPP-01). */
export const APPCTL_COMMAND_TYPES = ['APPLY_APP_CONTROL_POLICY', 'REMOVE_APP_CONTROL_POLICY'];

/**
 * Every agent command type known when migration 1736101900000 (lane appctl)
 * was written: its CHECK holds all of these plus whatever the constraint
 * already allowed.
 */
export const ALL_AGENT_COMMAND_TYPES_APPCTL = [...ALL_AGENT_COMMAND_TYPES_AGENTCTL, ...APPCTL_COMMAND_TYPES];

/** The command types migration 1736102500000 adds (decision 17, BitLocker, SME MGT-02.1). */
export const BITLOCKER_COMMAND_TYPES = ['ESCROW_BITLOCKER_KEY', 'ROTATE_BITLOCKER_KEY', 'ENABLE_BITLOCKER'];

/**
 * Every agent command type known when migration 1736102500000 (lane
 * bitransom) was written: its CHECK holds all of these plus whatever the
 * constraint already allowed.
 */
export const ALL_AGENT_COMMAND_TYPES_BITLOCKER = [...ALL_AGENT_COMMAND_TYPES_APPCTL, ...BITLOCKER_COMMAND_TYPES];

/** The response action type migration 1736102500000 adds (gated ENABLE_BITLOCKER). */
export const BITLOCKER_RESPONSE_ACTION_TYPES = ['ENABLE_BITLOCKER'];
