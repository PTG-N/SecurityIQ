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

export type AgentCommandType =
  | 'TERMINATE_PROCESS' | 'BLOCK_PROCESS' | 'QUARANTINE_FILE' | 'BLOCK_HASH' | 'ISOLATE_ENDPOINT'
  | 'UNBLOCK_PROCESS' | 'RESTORE_FILE' | 'UNBLOCK_HASH' | 'RELEASE_ISOLATION'
  | 'RUN_APPROVED_QUERY' | 'COLLECT_ARTEFACT' | 'SCAN_PATH' | 'INSTALL_PATCHES' | 'REFRESH_POLICY'
  | 'INSTALL_SOFTWARE' | 'UNINSTALL_SOFTWARE';

export type ParamKind =
  | 'pid' | 'process_name' | 'abs_path' | 'sha256' | 'catalog_id' | 'catalog_id_list'
  /** Unix seconds, 1_000_000_000..9_999_999_999 (e.g. a block's expiry; decision 1). */
  | 'unix_time';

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
    params: [p('pid', 'pid', true), p('processName', 'process_name', true)] },
  // expiresAt (optional): the block lifts itself at that time (decision 1).
  BLOCK_PROCESS: { type: 'BLOCK_PROCESS', needsApproval: true, reversible: true, reversedBy: 'UNBLOCK_PROCESS',
    params: [p('processName', 'process_name', true), p('expiresAt', 'unix_time', false)] },
  QUARANTINE_FILE: { type: 'QUARANTINE_FILE', needsApproval: true, reversible: true, reversedBy: 'RESTORE_FILE',
    params: [p('path', 'abs_path', true), p('sha256', 'sha256', false)] },
  BLOCK_HASH: { type: 'BLOCK_HASH', needsApproval: true, reversible: true, reversedBy: 'UNBLOCK_HASH',
    params: [p('sha256', 'sha256', true), p('expiresAt', 'unix_time', false)] },
  ISOLATE_ENDPOINT: { type: 'ISOLATE_ENDPOINT', needsApproval: true, reversible: true, reversedBy: 'RELEASE_ISOLATION',
    params: [] },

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
    params: [p('path', 'abs_path', true)] },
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
};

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
};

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
// Go: ^[^/\\:*?"<>|\x00-\x1f]{1,255}$ — counted in runes. Array.from counts
// code points, which matches Go's rune count for valid UTF-8.
const PROC_NAME_FORBIDDEN_RE = /[/\\:*?"<>|\x00-\x1f]/;

function isWindowsAbs(v: string): boolean {
  if (v.length >= 3 && v[1] === ':' && (v[2] === '\\' || v[2] === '/')) {
    const c = v.charCodeAt(0) | 0x20;
    return c >= 0x61 && c <= 0x7a;
  }
  return v.startsWith('\\\\');
}

/** Mirrors Go `checkKind`. The server validates as the strictest agent would. */
export function checkKind(kind: ParamKind, v: string): string | null {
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
    case 'abs_path': {
      // The agent accepts filepath.IsAbs for its own OS or a Windows absolute
      // path. The server cannot know which OS the agent's IsAbs follows, so it
      // accepts `/...` (POSIX) and Windows forms, and the agent re-checks.
      if (!(v.startsWith('/') || isWindowsAbs(v)) || /[\x00\r\n]/.test(v)) return 'must be an absolute path';
      if (v.includes('../') || v.includes('..\\')) return "must not contain '..'";
      return null;
    }
    case 'sha256':
      return SHA256_RE.test(v) ? null : 'must be lowercase hex SHA-256';
    case 'catalog_id':
      return CATALOG_ID_RE.test(v) ? null : 'must be a catalogue id';
    case 'catalog_id_list':
      for (const id of v.split(',')) {
        if (!CATALOG_ID_RE.test(id)) return `"${id}" is not a catalogue id`;
      }
      return null;
    case 'unix_time': {
      // Go: strconv.ParseInt(v, 10, 64), 1_000_000_000 <= n <= 9_999_999_999.
      // ParseInt takes a sign; "+1765195200" is accepted there, so here too.
      if (!/^[+-]?\d{1,19}$/.test(v)) return 'must be a Unix time in seconds';
      const n = BigInt(v);
      if (n < BigInt(1_000_000_000) || n > BigInt(9_999_999_999)) return 'must be a Unix time in seconds';
      return null;
    }
    default:
      return `unknown parameter kind "${kind as string}"`;
  }
}

/** Mirrors Go `checkParams`: declared, required and well-formed; nothing else. */
export function validateAgentParams(type: string, params: Record<string, unknown>): string[] {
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
    const err = checkKind(param.kind, raw);
    if (err) errors.push(`parameter "${param.name}": ${err}`);
  }
  for (const name of Object.keys(params)) {
    if (!declared.has(name)) errors.push(`undeclared parameter "${name}"`);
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
