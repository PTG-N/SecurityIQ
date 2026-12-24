/**
 * Agent Fleet console: request building, response types, client-side
 * validation and derived state. PURE: no imports, no DOM, no React, so it
 * runs under `node --experimental-strip-types` (src/lib/fleet.test.mjs).
 * `fleet.ts` binds these requests to the app's API client.
 *
 * Types mirror services/security-api/src/modules/agent-control/
 * agent-control-admin.controller.ts and the services it calls. Shapes
 * marked PENDING are proposed in docs/agent/proposals/console-missing-apis.md
 * and do not exist on the server yet.
 *
 * Never put an Authorization header, enrolment token or key material in an
 * error message, log line or thrown value here.
 */

export const ADMIN = '/api/v1/agent-control/admin';

// ── Server constants (copied; the server is the authority) ──────────────────

/** agent-policy.service.ts POLICY_SECTIONS */
export const POLICY_SECTIONS = ['posture', 'telemetry', 'respond', 'prevent', 'inventory', 'patch', 'software', 'collect', 'agent',
  // Decision 14 (batch F3): configuration enforcement settings.
  'config'] as const;
/** agent-policy.service.ts MAX_POLICY_BYTES */
export const MAX_POLICY_BYTES = 256 * 1024;
/** wire/enrolment-tokens.ts */
export const TOKEN_DEFAULT_TTL_DAYS = 30;
export const TOKEN_MAX_TTL_DAYS = 90;
export const TOKEN_MAX_DEVICES = 100_000;
export const DEVICE_GROUP_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** artifacts/artifact-ref.ts PUSHED_ARTIFACT_KINDS */
export const PUSHED_ARTIFACT_KINDS = [
  'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET', 'ARTIFACT_KIND_HASH_SET',
  'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_AGENT_BINARY',
  'ARTIFACT_KIND_WEB_CATEGORIES', 'ARTIFACT_KIND_INDICATOR_SET', 'ARTIFACT_KIND_DETECTION_RULES',
] as const;
export type PushedArtifactKind = (typeof PUSHED_ARTIFACT_KINDS)[number];
export const ARTIFACT_KIND_LABELS: Record<PushedArtifactKind, string> = {
  ARTIFACT_KIND_RULE_BUNDLE: 'Rule bundle',
  ARTIFACT_KIND_YARA_SET: 'YARA set',
  ARTIFACT_KIND_HASH_SET: 'Hash set',
  ARTIFACT_KIND_PATCH_CATALOGUE: 'Patch catalogue',
  ARTIFACT_KIND_QUERY_CATALOGUE: 'Query catalogue',
  ARTIFACT_KIND_AGENT_BINARY: 'Agent binary',
  ARTIFACT_KIND_WEB_CATEGORIES: 'Web categories',
  ARTIFACT_KIND_INDICATOR_SET: 'Indicator set',
  ARTIFACT_KIND_DETECTION_RULES: 'Detection rules',
};
/** artifacts/artifact-ref.ts ARTIFACT_MAX_BYTES (pushed kinds) */
export const ARTIFACT_MAX_BYTES: Record<PushedArtifactKind, number> = {
  ARTIFACT_KIND_AGENT_BINARY: 200 * 1024 * 1024,
  ARTIFACT_KIND_RULE_BUNDLE: 10 * 1024 * 1024,
  ARTIFACT_KIND_YARA_SET: 50 * 1024 * 1024,
  ARTIFACT_KIND_PATCH_CATALOGUE: 20 * 1024 * 1024,
  ARTIFACT_KIND_QUERY_CATALOGUE: 5 * 1024 * 1024,
  ARTIFACT_KIND_HASH_SET: 50 * 1024 * 1024,
  ARTIFACT_KIND_WEB_CATEGORIES: 50 * 1024 * 1024,
  ARTIFACT_KIND_INDICATOR_SET: 48 * 1024 * 1024,
  ARTIFACT_KIND_DETECTION_RULES: 4 * 1024 * 1024,
};
export const PLATFORMS = ['windows', 'darwin', 'linux', 'any'] as const;
export const ARCHES = ['amd64', 'arm64', 'any'] as const;
/** wire/software-manifest.ts */
export const SOFTWARE_FORMATS = ['msi', 'msix', 'pkg', 'deb', 'rpm'] as const;
export const SOFTWARE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
export const MSI_PRODUCT_CODE_RE = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;
/** wire/artifact-version.ts AGENT_VERSION_RE */
export const ARTIFACT_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
/** Key rotation lead (agent-key-rotation.service.ts → rotationSchedule): 60 s – 30 days. */
export const ROTATION_LEAD_MIN_SECONDS = 60;
export const ROTATION_LEAD_MAX_SECONDS = 30 * 24 * 3600;
export const ROTATION_GRACE_HOURS = 24;
/**
 * A device whose latest heartbeat is older than this is shown as stale. It
 * is the server's default AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS: past it
 * the device cannot take a response action (or a reversal).
 */
export const STALE_AFTER_SECONDS = 300;

/** Agent response command → the command that reverses it (wire/catalogue.ts reversedBy). */
export const REVERSAL_OF: Record<string, string> = {
  ISOLATE_ENDPOINT: 'RELEASE_ISOLATION',
  BLOCK_HASH: 'UNBLOCK_HASH',
  BLOCK_PROCESS: 'UNBLOCK_PROCESS',
  QUARANTINE_FILE: 'RESTORE_FILE',
};

// ── Capabilities (common/auth/capabilities.ts) ─────────────────────────────

export const CAP = {
  read: 'endpoint:read',
  manage: 'endpoint:agent_manage',
  publishPolicy: 'agent_policy:publish',
  issueCommand: 'agent_command:issue',
  respond: 'response:execute',
  configWrite: 'config:write',
  caseRead: 'case:read',
  /** View-only remote assistance (decision 14, batch D2). */
  assist: 'assist:request',
  approve: 'response:approve',
} as const;

/** The Shell's rule: a capability is held, or the wildcard. */
export function hasCap(caps: readonly string[] | null | undefined, cap: string): boolean {
  return !!caps && (caps.includes(cap) || caps.includes('*'));
}

// ── Response types (server DTOs) ───────────────────────────────────────────

export interface ReadinessProblem { check: string; severity: 'error' | 'warning'; detail: string }
export interface ReadinessReport {
  ready: boolean; checked_at: string; checks: Array<{ check: string; ok: boolean }>; problems: ReadinessProblem[];
}

export type TokenKind = 'single_use' | 'reusable';
export type TokenStatus = 'active' | 'revoked' | 'expired' | 'used' | 'exhausted';
export interface EnrolmentToken {
  id: string; kind: TokenKind; label: string | null; device_group: string | null; max_devices: number | null;
  use_count: number; status: TokenStatus; expires_at: string; created_by: string; created_at: string;
  last_used_at: string | null; revoked_at: string | null; revoked_by: string | null;
}
/** POST enrolment-tokens. `token` is the plaintext, returned once. */
export interface CreatedToken {
  id: string; token: string; kind: TokenKind; device_group: string | null; max_devices: number | null; expires_at: string;
}
export interface TokenUse {
  device_id: string; device_group: string | null; hostname: string; platform: string; reenrolment: boolean;
  command_key_sha256: string | null; used_at: string;
}

export interface ModuleHealth { module: string; state: string; detail?: string; since?: string }
/**
 * Device isolation as the server resolves it (wire/isolation.ts): from the
 * agent's heartbeat report (`source: 'heartbeat'`), else, for agents that do
 * not report it, from the newest succeeded isolate / release command
 * (`source: 'commands'`); `source: null` when neither says anything.
 */
export type IsolationMethod = 'wfp' | 'netsh' | 'nft' | 'pf';
export interface DeviceIsolation {
  isolated: boolean; source: 'heartbeat' | 'commands' | null; since: string | null; method: IsolationMethod | null;
}
export const ISOLATION_METHOD_LABELS: Record<IsolationMethod, string> = {
  wfp: 'Windows Filtering Platform', netsh: 'Windows Firewall (netsh fallback)', nft: 'nftables', pf: 'pf',
};
/** The agent_heartbeat entity as TypeORM serialises it (camelCase). */
export interface Heartbeat {
  deviceId: string; sentAt: string | null; receivedAt: string | null; moduleHealth: ModuleHealth[];
  spoolDepth: number; eventsDropped: string; cpuPercent: number; rssBytes: string; isolated: boolean;
  isolationReported?: boolean; isolatedSince?: string | null; isolationMethod?: IsolationMethod | null;
  clockSkewMs: string; agentVersion: string | null; eventSchemaVersion: string | null; modules: string[];
  supportedCommands: string[] | null; helloAt: string | null; policyVersionApplied: string | null;
  policyErrors: Record<string, string> | null; policyAckedAt: string | null;
  updateStatus: Record<string, unknown>; artifactsHeld: Record<string, { version: string; at: string }> | null;
}
export interface Certificate {
  id: string; status: string; serial: string | null; fingerprintSha256: string | null; notBefore: string | null;
  notAfter: string | null; revokedAt: string | null; revocationReason: string | null; createdAt: string;
}
/** GET devices/:deviceId */
export interface DeviceDetail {
  commandKey: { reportedSha256: string | null; needsReenrolment: boolean } | null;
  agent: {
    deviceId: string; hostname: string; platform: string; agentVersion: string; keyBackend: string;
    status: 'active' | 'silent' | 'revoked'; enrolledAt: string; lastHeartbeatAt: string | null; deviceGroup: string | null;
  };
  heartbeat: Heartbeat | null;
  /** Absent from servers older than migration 1736000000000: use deviceIsolation(). */
  isolation?: DeviceIsolation;
  certificates: Certificate[];
  policy: { latest: string | null; deviceGroup: string | null; applied: string | null; errors: Record<string, string> | null; aheadOfTarget: boolean };
}

export type CommandStatus = 'queued' | 'delivered' | 'accepted' | 'succeeded' | 'failed' | 'rejected' | 'unsupported' | 'expired';
/** GET devices/:deviceId/commands item */
export interface DeviceCommand {
  id: string; type: string; device_id: string; params: Record<string, string>; approval_ref: string;
  issued_at: string; expires_at: string; signature: string; status: CommandStatus;
  result: { status?: string; detail?: string; module?: string; finished_at?: string; output?: unknown } | null;
  issued_by: string; delivered_at: string | null; delivery_count: number; finished_at: string | null;
  accepted_at: string | null; final_deadline_at: string | null; response_action_id: string | null;
  /** PENDING (console-missing-apis.md §7): the action key, so a reversal needs no join. */
  response_action_key?: string | null;
}
/** POST devices/:deviceId/reversals */
export interface ReversalIssued {
  id: string; type: string; device_id: string; status: CommandStatus;
  reverses: { response_action_key: string; command_id: string };
}
/** POST devices/:deviceId/revoke */
export interface DeviceRevoked {
  revoked: true; certificates_revoked: number; commands_closed: number; response_actions_failed: number;
  last_reported_isolated: boolean; isolation?: DeviceIsolation; warning?: string;
}

export interface PolicySummary { version: string; device_group: string | null; sections: string[]; created_by: string; created_at: string }
export interface PolicyPublished { version: string; device_group: string | null; sections: string[]; devices_targeted: number }
/** PENDING (§3) GET policies/:version */
export interface PolicyDocument extends PolicySummary { content: Record<string, unknown> }

export interface ReleasePublished { kind: string; version: string; platform: string; arch: string; sha256: string; size: number }
/** PENDING (§4) GET artifacts */
export interface ReleaseRow extends ReleasePublished { created_by?: string; created_at?: string }

export interface SoftwarePublished {
  software_id: string; platform: string; arch: string; sha256: string; size: number; manifest: Record<string, unknown>;
}
/** PENDING (§5) GET software-packages */
export interface SoftwarePackage {
  software_id: string; platform: string; arch: string; format: string; sha256: string; size: number;
  product: { name: string; version?: string; publisher?: string }; msi_product_code: string | null;
  created_by: string; created_at: string;
}

/** GET devices/:deviceId/artefacts item */
export interface DeviceArtefact {
  artefact_ref: string | null; command_id: string; state: string; sha256: string; size: number; chunks: number;
  format: string | null; detail: string | null; created_at: string; stored_at: string | null;
  expires_at: string | null; deleted_at: string | null;
}

export interface KeyRotationView {
  id: string; state: string; provider: string; old_key_sha256: string; new_key_sha256: string;
  new_public_key: string; not_before: string; grace_ends_at: string;
}
export interface KeyRotationProgress {
  devices: number; reportingNewKey: number; needsReenrolment: number;
  resignQueued?: number; resignInProgress?: number; resignDone?: number; resignAbandoned?: number;
}
export interface KeyRotationList {
  active: (KeyRotationView & { progress: KeyRotationProgress | null }) | null;
  items: Array<{
    id: string; state: string; provider: string; old_key_sha256: string; new_key_sha256: string;
    not_before: string; grace_ends_at: string; created_by: string; created_at: string;
    completed_at: string | null; devices_flagged: number | null;
  }>;
}

// PENDING shapes (§1, §2, §6) ──────────────────────────────────────────────

export type DeviceState = 'online' | 'stale' | 'isolated' | 'revoked' | 'reenrolment_needed';
export const DEVICE_STATE_LABELS: Record<DeviceState, string> = {
  online: 'Online', stale: 'Stale', isolated: 'Isolated', revoked: 'Revoked', reenrolment_needed: 'Re-enrolment needed',
};
/** PENDING (§1) GET devices item */
export interface FleetDevice {
  device_id: string; hostname: string; platform: string; os_version: string | null; agent_version: string;
  device_group: string | null; status: 'active' | 'silent' | 'revoked'; last_heartbeat_at: string | null;
  isolated: boolean; isolation?: DeviceIsolation; needs_reenrolment: boolean; reports_current_key: boolean | null;
  module_health: ModuleHealth[]; states: DeviceState[];
}
export interface FleetDeviceList { items: FleetDevice[]; total: number; stale_after_seconds: number }
/** PENDING (§2) GET fleet/overview */
export interface FleetOverview {
  generated_at: string; stale_after_seconds: number; total: number;
  states: Record<DeviceState, number>;
  modules: Array<{ module: string; states: Record<string, number> }>;
  agent_versions: Array<{ version: string; devices: number }>;
}
/** PENDING (§6) GET command-key/rotations/active/devices */
export interface RotationPendingDevice {
  device_id: string; hostname: string; reported_sha256: string | null; last_heartbeat_at: string | null; needs_reenrolment: boolean;
}

// ── Requests ──────────────────────────────────────────────────────────────

export interface FleetRequest {
  method: 'GET' | 'POST';
  path: string;
  /** JSON body (serialised by toFetchInit). */
  json?: unknown;
  /** Raw body for streamed uploads (a File or Blob in the browser). */
  raw?: unknown;
}

const seg = (s: string) => encodeURIComponent(String(s ?? ''));
function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

export const fleetRequests = {
  readiness: (): FleetRequest => ({ method: 'GET', path: `${ADMIN}/readiness` }),

  listTokens: (includeInactive = true): FleetRequest =>
    ({ method: 'GET', path: `${ADMIN}/enrolment-tokens${qs({ include_inactive: includeInactive ? 'true' : undefined })}` }),
  createToken: (body: TokenRequestBody): FleetRequest => ({ method: 'POST', path: `${ADMIN}/enrolment-tokens`, json: body }),
  tokenUses: (id: string): FleetRequest => ({ method: 'GET', path: `${ADMIN}/enrolment-tokens/${seg(id)}/uses` }),
  revokeToken: (id: string): FleetRequest => ({ method: 'POST', path: `${ADMIN}/enrolment-tokens/${seg(id)}/revoke`, json: {} }),

  device: (deviceId: string): FleetRequest => ({ method: 'GET', path: `${ADMIN}/devices/${seg(deviceId)}` }),
  deviceCommands: (deviceId: string, limit = 100): FleetRequest =>
    ({ method: 'GET', path: `${ADMIN}/devices/${seg(deviceId)}/commands${qs({ limit })}` }),
  deviceArtefacts: (deviceId: string, limit = 100): FleetRequest =>
    ({ method: 'GET', path: `${ADMIN}/devices/${seg(deviceId)}/artefacts${qs({ limit })}` }),
  revokeDevice: (deviceId: string, reason: string): FleetRequest =>
    ({ method: 'POST', path: `${ADMIN}/devices/${seg(deviceId)}/revoke`, json: { reason } }),
  reverse: (deviceId: string, responseActionKey: string, reason: string): FleetRequest =>
    ({ method: 'POST', path: `${ADMIN}/devices/${seg(deviceId)}/reversals`, json: { response_action_key: responseActionKey, reason } }),
  downloadArtefact: (artefactRef: string): FleetRequest => ({ method: 'GET', path: `${ADMIN}/artefacts/${seg(artefactRef)}` }),

  listPolicies: (limit = 50): FleetRequest => ({ method: 'GET', path: `${ADMIN}/policies${qs({ limit })}` }),
  publishPolicy: (sections: Record<string, unknown>, deviceGroup: string | null): FleetRequest =>
    ({ method: 'POST', path: `${ADMIN}/policies`, json: deviceGroup ? { sections, device_group: deviceGroup } : { sections } }),

  publishRelease: (kind: string, version: string, platform: string, arch: string, file: unknown): FleetRequest =>
    ({ method: 'POST', path: `${ADMIN}/artifacts/${seg(kind)}/${seg(version)}${qs({ platform: platform || 'any', arch: arch || 'any' })}`, raw: file }),

  uploadSoftware: (m: SoftwareMeta, file: unknown): FleetRequest => ({
    method: 'POST',
    path: `${ADMIN}/software-packages/${seg(m.software_id)}${qs({
      platform: m.platform, arch: m.arch || 'any', format: m.format, product_name: m.product_name,
      product_version: m.product_version, product_publisher: m.product_publisher, msi_product_code: m.msi_product_code,
    })}`,
    raw: file,
  }),

  listRotations: (limit = 20): FleetRequest => ({ method: 'GET', path: `${ADMIN}/command-key/rotations${qs({ limit })}` }),
  startRotation: (notBeforeInSeconds?: number): FleetRequest => ({
    method: 'POST', path: `${ADMIN}/command-key/rotations`,
    json: notBeforeInSeconds === undefined ? {} : { not_before_in_seconds: notBeforeInSeconds },
  }),

  // Existing response layer (read-only here): maps response_action_id → action key.
  responseActions: (): FleetRequest => ({ method: 'GET', path: '/api/v1/response/actions' }),

  // PENDING (docs/agent/proposals/console-missing-apis.md)
  fleetOverview: (): FleetRequest => ({ method: 'GET', path: `${ADMIN}/fleet/overview` }),
  listDevices: (f: { q?: string; state?: string; device_group?: string; limit?: number; offset?: number } = {}): FleetRequest =>
    ({ method: 'GET', path: `${ADMIN}/devices${qs({ q: f.q?.trim(), state: f.state, device_group: f.device_group, limit: f.limit ?? 50, offset: f.offset ?? 0 })}` }),
  policy: (version: string): FleetRequest => ({ method: 'GET', path: `${ADMIN}/policies/${seg(version)}` }),
  listReleases: (): FleetRequest => ({ method: 'GET', path: `${ADMIN}/artifacts` }),
  listSoftware: (): FleetRequest => ({ method: 'GET', path: `${ADMIN}/software-packages` }),
  rotationPendingDevices: (): FleetRequest => ({ method: 'GET', path: `${ADMIN}/command-key/rotations/active/devices` }),
};

/** RequestInit for the app's `api()` (which adds Authorization and parses JSON). */
export function toFetchInit(r: FleetRequest): { method: string; body?: unknown; headers?: Record<string, string> } {
  if (r.raw !== undefined) return { method: r.method, body: r.raw, headers: { 'Content-Type': 'application/octet-stream' } };
  if (r.json !== undefined) return { method: r.method, body: JSON.stringify(r.json) };
  return { method: r.method };
}

// ── Response parsing ───────────────────────────────────────────────────────

/** `{ items: [...] }` → the array; anything else → []. */
export function itemsOf<T>(body: unknown): T[] {
  const items = (body as { items?: unknown } | null)?.items;
  return Array.isArray(items) ? (items as T[]) : [];
}

/**
 * The server's message for a failed request. Errors are RFC 7807 problems
 * (common/errors/problem.filter.ts): the capability guard sets `detail`,
 * Nest exceptions set `message` (string or string[]), others `title`.
 */
export function errorMessage(err: unknown): string {
  const e = err as { status?: number; problem?: any; message?: string } | null;
  const p = e?.problem;
  const m = p?.detail ?? (Array.isArray(p?.message) ? p.message.join('; ') : p?.message) ?? p?.title ?? e?.message;
  const text = typeof m === 'string' && m.trim() ? m : 'Request failed.';
  return e?.status ? `${text} (HTTP ${e.status})` : text;
}

export function errorStatus(err: unknown): number | undefined {
  const s = (err as { status?: unknown } | null)?.status;
  return typeof s === 'number' ? s : undefined;
}

/**
 * True when the route itself does not exist on this server (Nest's default
 * 404 "Cannot GET /path"), as opposed to a 404 about a resource (e.g. "Device
 * x has no enrolled agent"). Pages show "API pending" for the former.
 */
export function isRouteMissing(err: unknown): boolean {
  const e = err as { status?: number; problem?: any } | null;
  if (e?.status !== 404 && e?.status !== 405) return false;
  const msg = String(e?.problem?.message ?? e?.problem?.title ?? '');
  return /^Cannot (GET|POST|PUT|PATCH|DELETE) /.test(msg);
}

// ── Enrolment-token form (mirrors wire/enrolment-tokens.ts parseTokenRequest) ──

export interface TokenForm {
  kind: TokenKind; label: string; device_group: string; max_devices: string; expires_in_days: string;
}
export interface TokenRequestBody {
  kind: TokenKind; label?: string; device_group?: string; max_devices?: number; expires_in_days: number;
}
// Both branches name both fields: the web app compiles without strict, where
// `if (!v.ok)` does not narrow a boolean discriminant.
export type Validated<T> =
  | { ok: true; value: T; errors?: undefined; warnings: string[] }
  | { ok: false; value?: undefined; errors: string[]; warnings: string[] };

export function validateTokenForm(f: TokenForm): Validated<TokenRequestBody> {
  const errors: string[] = [];
  const days = f.expires_in_days.trim() === '' ? TOKEN_DEFAULT_TTL_DAYS : Number(f.expires_in_days);
  if (!Number.isInteger(days) || days < 1) errors.push('Expiry must be a whole number of days, at least 1.');
  else if (days > TOKEN_MAX_TTL_DAYS) errors.push(`Enrolment tokens expire within ${TOKEN_MAX_TTL_DAYS} days at most (decision 9).`);
  const group = f.device_group.trim();
  if (group && !DEVICE_GROUP_RE.test(group)) errors.push('Device group: lowercase letters, digits, . _ - (at most 64, starting with a letter or digit).');
  let max: number | undefined;
  if (f.kind === 'reusable') {
    if (f.max_devices.trim() === '') errors.push('A reusable token needs a maximum number of devices.');
    else {
      max = Number(f.max_devices);
      if (!Number.isInteger(max) || max < 1 || max > TOKEN_MAX_DEVICES) errors.push(`Max devices must be 1–${TOKEN_MAX_DEVICES}.`);
    }
  } else if (f.kind !== 'single_use') {
    errors.push("Kind must be 'single_use' or 'reusable'.");
  }
  if (errors.length) return { ok: false, errors, warnings: [] };
  const body: TokenRequestBody = { kind: f.kind, expires_in_days: days };
  const label = f.label.trim();
  if (label) body.label = label.slice(0, 200);
  if (group) body.device_group = group;
  if (max !== undefined) body.max_devices = max;
  const warnings = group ? [] : ['No device group: devices enrolled with this token get the tenant default policy.'];
  return { ok: true, value: body, warnings };
}

// ── Policy JSON (mirrors AgentPolicyService.sectionsFrom; the server re-checks paths) ──

export interface PolicyDraft { sections: Record<string, unknown>; stripped: string[]; bytes: number }

export function validatePolicyJson(text: string, deviceGroup: string): Validated<PolicyDraft & { device_group: string | null }> {
  const errors: string[] = [];
  const warnings: string[] = [];
  const group = deviceGroup.trim();
  if (group && !DEVICE_GROUP_RE.test(group)) errors.push('Device group: lowercase letters, digits, . _ - (at most 64), or empty for the tenant default.');
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    return { ok: false, errors: [...errors, `Not valid JSON: ${(err as Error).message}`], warnings };
  }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
    return { ok: false, errors: [...errors, 'The policy must be a JSON object keyed by module name.'], warnings };
  }
  // Accept either the sections object itself or { sections: {...} }.
  let raw = doc as Record<string, unknown>;
  if ('sections' in raw && typeof raw.sections === 'object' && raw.sections !== null && !Array.isArray(raw.sections)) {
    raw = raw.sections as Record<string, unknown>;
  }
  const sections: Record<string, unknown> = {};
  const stripped: string[] = [];
  for (const [name, value] of Object.entries(raw)) {
    if (name.startsWith('_')) { stripped.push(name); continue; }
    if (!(POLICY_SECTIONS as readonly string[]).includes(name)) {
      errors.push(`Unknown policy section '${name}'. Allowed: ${POLICY_SECTIONS.join(', ')}.`);
      continue;
    }
    if (value !== null && (typeof value !== 'object' || Array.isArray(value))) {
      errors.push(`Section '${name}' must be a JSON object (or null for the module defaults).`);
      continue;
    }
    sections[name] = value;
  }
  if (!Object.keys(sections).length && !errors.length) errors.push('The policy has no sections.');
  const bytes = Object.values(sections).reduce<number>((n, v) => n + utf8Length(JSON.stringify(v)), 0);
  if (bytes > MAX_POLICY_BYTES) errors.push(`Policy exceeds ${MAX_POLICY_BYTES} bytes (${bytes}).`);
  if (stripped.length) warnings.push(`Comment keys removed before publishing: ${stripped.join(', ')}.`);
  if (/change-me/i.test(JSON.stringify(sections))) {
    warnings.push('The policy still contains CHANGE-ME values. They fail closed (isolation and software installs are refused) until replaced.');
  }
  if (group) warnings.push(`A group policy replaces the tenant default for '${group}' devices; it is not an overlay. Include every section the group needs.`);
  if (errors.length) return { ok: false, errors, warnings };
  return { ok: true, value: { sections, stripped, bytes, device_group: group || null }, warnings };
}

function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

// ── Release versions (mirrors wire/artifact-version.ts) ────────────────────

export function parseArtifactVersion(v: string): bigint[] | null {
  const parts = (v.startsWith('v') ? v.slice(1) : v).split('.');
  if (parts.length === 0 || parts.length > 8) return null;
  const out: bigint[] = [];
  for (const p of parts) {
    if (!/^[0-9]{1,18}$/.test(p)) return null;
    out.push(BigInt(p));
  }
  return out;
}

export function compareArtifactVersions(a: string, b: string): number {
  const x = parseArtifactVersion(a);
  const y = parseArtifactVersion(b);
  if (!x || !y) return a < b ? -1 : a > b ? 1 : 0;
  for (let i = 0; i < x.length || i < y.length; i++) {
    const p = i < x.length ? x[i] : BigInt(0);
    const q = i < y.length ? y[i] : BigInt(0);
    if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

/** Highest version per kind from a release list. */
export function highestByKind(rows: Array<{ kind: string; version: string }>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of rows) {
    if (!out[r.kind] || compareArtifactVersions(r.version, out[r.kind]) > 0) out[r.kind] = r.version;
  }
  return out;
}

export interface ReleaseForm { kind: string; version: string; platform: string; arch: string; fileSize: number | null }

/**
 * Local checks before streaming. `currentHighest` is known only once the
 * release list API exists; the server enforces "higher than every published
 * version" either way (409).
 */
export function validateReleaseForm(f: ReleaseForm, currentHighest?: string | null): Validated<ReleaseForm> {
  const errors: string[] = [];
  if (!(PUSHED_ARTIFACT_KINDS as readonly string[]).includes(f.kind)) errors.push('Choose an artefact kind.');
  const v = f.version.trim();
  if (!ARTIFACT_VERSION_RE.test(v) || !parseArtifactVersion(v)) {
    errors.push('Version must be dotted numeric (e.g. 2026.12.11.1; up to 8 parts of at most 18 digits, optional leading "v").');
  } else if (currentHighest && compareArtifactVersions(v, currentHighest) < 0) {
    errors.push(`Version must be higher than the published ${currentHighest}.`);
  }
  if (!(PLATFORMS as readonly string[]).includes(f.platform)) errors.push('Choose a platform.');
  if (!(ARCHES as readonly string[]).includes(f.arch)) errors.push('Choose an architecture.');
  if (f.fileSize === null) errors.push('Choose a file.');
  else if (f.fileSize <= 0) errors.push('The file is empty.');
  else if ((PUSHED_ARTIFACT_KINDS as readonly string[]).includes(f.kind) && f.fileSize > ARTIFACT_MAX_BYTES[f.kind as PushedArtifactKind]) {
    errors.push(`The file is larger than the agent's ${formatBytes(ARTIFACT_MAX_BYTES[f.kind as PushedArtifactKind])} limit for this kind.`);
  }
  const warnings: string[] = [];
  if (f.arch !== 'any') warnings.push("Agents are only announced arch 'any' builds; publish with arch 'any' unless you know otherwise.");
  if (errors.length) return { ok: false, errors, warnings };
  return { ok: true, value: { ...f, version: v }, warnings };
}

// ── Software package upload (mirrors parseSoftwareManifest) ────────────────

export interface SoftwareMeta {
  software_id: string; platform: string; arch: string; format: string; product_name: string;
  product_version?: string; product_publisher?: string; msi_product_code?: string;
}

export function validateSoftwareMeta(m: SoftwareMeta, fileSize: number | null): Validated<SoftwareMeta> {
  const errors: string[] = [];
  const id = m.software_id.trim();
  if (!SOFTWARE_ID_RE.test(id)) errors.push('Package id: lowercase letters, digits, . _ - (at most 128, starting with a letter or digit).');
  if (!(PLATFORMS as readonly string[]).includes(m.platform)) errors.push('Choose a platform.');
  if (!(ARCHES as readonly string[]).includes(m.arch || 'any')) errors.push('Choose an architecture.');
  if (!(SOFTWARE_FORMATS as readonly string[]).includes(m.format)) errors.push(`Format must be one of ${SOFTWARE_FORMATS.join(', ')}.`);
  if (!m.product_name.trim()) errors.push('Product name is required.');
  const code = (m.msi_product_code ?? '').trim();
  if (m.format === 'msi' && !MSI_PRODUCT_CODE_RE.test(code)) errors.push('An MSI needs its ProductCode as {GUID} (used to uninstall).');
  else if (code && !MSI_PRODUCT_CODE_RE.test(code)) errors.push('MSI product code must be a {GUID}.');
  if (fileSize === null) errors.push('Choose a file.');
  else if (fileSize <= 0) errors.push('The file is empty.');
  if (errors.length) return { ok: false, errors, warnings: [] };
  const value: SoftwareMeta = {
    software_id: id, platform: m.platform, arch: m.arch || 'any', format: m.format, product_name: m.product_name.trim(),
  };
  if (m.product_version?.trim()) value.product_version = m.product_version.trim();
  if (m.product_publisher?.trim()) value.product_publisher = m.product_publisher.trim();
  if (code) value.msi_product_code = code;
  return { ok: true, value, warnings: [] };
}

// ── Reversals (decision 11) ─────────────────────────────────────────────────

export function validateReversal(responseActionKey: string, reason: string): Validated<{ key: string; reason: string }> {
  const errors: string[] = [];
  const key = responseActionKey.trim();
  const why = reason.trim();
  if (!key) errors.push('The original response action key is required.');
  else if (key.length > 64) errors.push('The response action key is at most 64 characters.');
  if (!why) errors.push('A written reason is required (decision 11); it is recorded in the audit log.');
  else if (why.length > 500) errors.push('The reason is at most 500 characters.');
  if (errors.length) return { ok: false, errors, warnings: [] };
  return { ok: true, value: { key, reason: why }, warnings: [] };
}

export interface ReversalCandidate {
  original: DeviceCommand;
  reversalType: string;
  /** Response action key, when known (the commands list or the response-actions join). */
  actionKey: string | null;
  /** A reversal already open or succeeded for this original. */
  existing: DeviceCommand | null;
}

const NOTHING_APPLIED = ['rejected', 'unsupported'];
const REVERSAL_DONE_OR_OPEN = ['queued', 'delivered', 'accepted', 'succeeded'];

/**
 * Response commands on this device that a reversal could undo: reversible
 * type, delivered, not refused by the agent, issued for a response action
 * (wire/reversal.ts planReversal; the server decides). A reversal carries
 * the original's approval_ref, which links the two.
 */
export function reversalCandidates(commands: DeviceCommand[], actionKeys: Record<string, string> = {}): ReversalCandidate[] {
  const out: ReversalCandidate[] = [];
  for (const c of commands) {
    const reversalType = REVERSAL_OF[c.type];
    if (!reversalType || !c.response_action_id) continue;
    if (!c.delivered_at || NOTHING_APPLIED.includes(c.status)) continue;
    const existing = commands.find((r) => r.type === reversalType && r.approval_ref === c.approval_ref
      && REVERSAL_DONE_OR_OPEN.includes(r.status)) ?? null;
    out.push({
      original: c, reversalType,
      actionKey: c.response_action_key ?? actionKeys[c.response_action_id] ?? null,
      existing,
    });
  }
  return out;
}

/** response_action_id → action_key from GET /api/v1/response/actions. */
export function actionKeyMap(body: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const a of itemsOf<{ id?: string; actionKey?: string }>(body)) {
    if (a?.id && a.actionKey) out[a.id] = a.actionKey;
  }
  return out;
}

// ── Command lifecycle ──────────────────────────────────────────────────────

export const FINAL_STATUSES: CommandStatus[] = ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'];

/** queued → delivered → accepted → final, with times, for display. */
export function commandTimeline(c: DeviceCommand): Array<{ step: string; at: string | null; done: boolean }> {
  const final = FINAL_STATUSES.includes(c.status);
  return [
    { step: 'issued', at: c.issued_at, done: true },
    { step: 'delivered', at: c.delivered_at, done: !!c.delivered_at },
    ...(c.accepted_at || c.status === 'accepted' ? [{ step: 'accepted', at: c.accepted_at, done: true }] : []),
    { step: final ? c.status : 'final', at: c.finished_at, done: final },
  ];
}

// ── Device state (client-side for one device; the list API computes it server-side) ──

/** The device's isolation: the server's resolution, else the heartbeat flag (older servers). */
export function deviceIsolation(d: Pick<DeviceDetail, 'heartbeat' | 'isolation'>): DeviceIsolation {
  if (d.isolation) return d.isolation;
  const hb = d.heartbeat;
  return { isolated: !!hb?.isolated, source: hb ? 'heartbeat' : null, since: hb?.isolatedSince ?? null, method: hb?.isolationMethod ?? null };
}

/** One line on how isolation is known, for the device page. */
export function isolationSummary(i: DeviceIsolation): string {
  if (!i.isolated) return 'Not isolated.';
  const how = i.method ? ` by ${ISOLATION_METHOD_LABELS[i.method] ?? i.method}` : '';
  return i.source === 'commands'
    ? 'Isolated: the newest isolate or release command is a succeeded ISOLATE_ENDPOINT (this agent does not report isolation).'
    : `Isolated${how}, as the agent reports in its heartbeat.`;
}

/** Short form for the device list: "nftables" / "from commands". */
export function isolationLabel(i: DeviceIsolation): string {
  if (!i.isolated) return '';
  if (i.source === 'commands') return 'from commands';
  return i.method ? (ISOLATION_METHOD_LABELS[i.method] ?? i.method) : 'reported';
}

export function deviceStates(d: Pick<DeviceDetail, 'agent' | 'heartbeat' | 'commandKey'> & Partial<Pick<DeviceDetail, 'isolation'>>, now = new Date(), staleAfterSeconds = STALE_AFTER_SECONDS): DeviceState[] {
  if (d.agent.status === 'revoked') return ['revoked'];
  const out: DeviceState[] = [];
  const last = d.heartbeat?.receivedAt ?? d.agent.lastHeartbeatAt;
  const ageMs = last ? now.getTime() - Date.parse(last) : Infinity;
  out.push(ageMs <= staleAfterSeconds * 1000 && d.agent.status !== 'silent' ? 'online' : 'stale');
  if (deviceIsolation(d).isolated) out.push('isolated');
  if (d.commandKey?.needsReenrolment) out.push('reenrolment_needed');
  return out;
}

/** Module health across devices: module → state → count. */
export function moduleHealthMatrix(devices: Array<{ module_health: ModuleHealth[] }>): Array<{ module: string; states: Record<string, number> }> {
  const m = new Map<string, Record<string, number>>();
  for (const d of devices) {
    for (const h of d.module_health ?? []) {
      const row = m.get(h.module) ?? {};
      row[h.state] = (row[h.state] ?? 0) + 1;
      m.set(h.module, row);
    }
  }
  return Array.from(m.entries()).sort(([a], [b]) => a.localeCompare(b)).map(([module, states]) => ({ module, states }));
}

export function healthTone(state: string): 'good' | 'warn' | 'bad' | 'muted' {
  const s = state.toLowerCase();
  if (s === 'ok' || s === 'healthy' || s === 'running') return 'good';
  if (s === 'degraded' || s === 'starting' || s === 'warning') return 'warn';
  if (s === 'disabled' || s === 'stopped' || s === 'unsupported') return 'muted';
  return 'bad';
}

// ── Formatting ─────────────────────────────────────────────────────────────

export function formatBytes(n: number | string | null | undefined): string {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return `${i === 0 ? x : x.toFixed(1)} ${units[i]}`;
}

export function shortSha(sha: string | null | undefined): string {
  return sha ? `${sha.slice(0, 12)}…` : '—';
}

export function formatTime(t: string | null | undefined): string {
  if (!t) return '—';
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}
