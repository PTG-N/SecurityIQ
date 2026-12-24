/**
 * Server-side validation of agent telemetry, mirroring Go `events.Event.Validate`
 * (agent/securityiq-agent/internal/events/event.go), and the mapping onto the
 * canonical `security_event` row.
 *
 * The agent validates before sending; the server validates again because the
 * agent is not trusted to be bug-free (or unmodified). An invalid event is
 * counted in `rejected` and never stored.
 *
 * Dependency-free (plain TS + node:net) for the self-check.
 */
import { isIP } from 'node:net';
import { validateAutomatic } from './auto-quarantine';

export const EVENT_SCHEMA_VERSION = '2.12.0';
export const AGENT_EVENT_SOURCE = 'AGENT';

/** The closed set from events.Type. `events.spec.ts` fails if it drifts. */
export const EVENT_TYPES = [
  'process_start', 'process_exit', 'image_load',
  'file_create', 'file_modify', 'file_delete', 'file_rename', 'fim_change',
  'network_connect', 'network_listen', 'dns_query',
  'registry_set', 'registry_delete',
  'logon', 'logoff',
  'device_connect', 'device_blocked',
  // Device control (decision 14 batch F1, docs/agent/DEVICE-CONTROL.md; schema 2.4.0).
  'device_disconnect',
  'detection', 'scan_result', 'response_action', 'patch_status', 'policy_drift',
  'inventory_change', 'inventory_snapshot',
  // Private access and web filtering (decision 14, docs/agent/ZTNA-SWG-DESIGN.md).
  'access_connection', 'web_block',
  // Configuration enforcement (decision 14, batch F3, docs/agent/CONFIG-ENFORCEMENT.md).
  'config_change', 'config_drift',
  // Host firewall management (decision 14, docs/agent/HOST-FIREWALL.md).
  'firewall_block', 'firewall_status',
  // Digital experience monitoring (decision 14, batch D1, docs/agent/EXPERIENCE.md).
  'experience_sample', 'experience_probe',
  // Endpoint data loss prevention (decision 15, docs/agent/scope/netdata.md; schema 2.10.0).
  'dlp_match',
  // Remote assistance, view only (decision 14, batch D2, docs/agent/REMOTE-ASSISTANCE.md; schema 2.8.0).
  'assist_session_consent', 'assist_session_start', 'assist_session_end',
  // Container image inventory (decision 15, docs/agent/scope/vulnmgmt.md; schema 2.9.0).
  'container_inventory',
  // App Control (SME EPP-01, decision 17, docs/agent/APP-CONTROL.md; schema 2.11.0).
  'app_control_event', 'app_control_status',
  // BitLocker (SME MGT-02.1, decision 17, docs/agent/BITLOCKER-RANSOMWARE.md; schema 2.12.0).
  'bitlocker_status', 'bitlocker_escrow',
  'agent_health', 'agent_tamper',
] as const;

export type AgentEventType = (typeof EVENT_TYPES)[number];

const KNOWN = new Set<string>(EVENT_TYPES);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const RESPONSE_STATUSES = new Set(['none', 'detected', 'blocked', 'quarantined', 'isolated', 'allowed', 'failed']);
const SHA256_RE = /^[0-9a-f]{64}$/;
const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
const USB_ID_RE = /^[0-9a-f]{4}$/;
/** events.DeviceClasses and events.DeviceBuses. */
export const DEVICE_CLASSES = ['mass_storage', 'mtp', 'cd_dvd', 'bluetooth', 'printer', 'audio', 'video', 'smart_card',
  'network', 'hid', 'hub', 'other'] as const;
export const DEVICE_BUSES = ['usb', 'bluetooth', 'thunderbolt', 'pci', 'sata', 'scsi', 'other'] as const;
const CLASSES = new Set<string>(DEVICE_CLASSES);
const BUSES = new Set<string>(DEVICE_BUSES);

/** Upper bounds that keep one hostile event from bloating the store. */
const MAX_TEXT = 32 * 1024;
const MAX_RAW_BYTES = 64 * 1024;

export const MAX_EVENTS_PER_BATCH = 1000;
export const MAX_BATCH_BYTES = 5 * 1024 * 1024;

export interface WireEvent {
  event_key?: string;
  event_type?: string;
  severity?: string;
  occurred_at?: string;
  device_id?: string;
  hostname?: string;
  user_name?: string;
  module?: string;
  process?: Record<string, any> | null;
  network?: Record<string, any> | null;
  file?: Record<string, any> | null;
  registry?: Record<string, any> | null;
  rule?: Record<string, any> | null;
  /** Schema 2.4.0: the device of a device_* event. */
  device?: Record<string, any> | null;
  response_status?: string;
  command_id?: string;
  /** Decision 10: a response_action the agent took by itself (command_id `auto-<id>`). */
  automatic?: boolean;
  raw_event?: Record<string, unknown> | null;
}

function isObj(v: unknown): v is Record<string, any> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function parseTime(v: unknown): Date | null {
  if (typeof v !== 'string' || v === '') return null;
  // RFC 3339 only; Date.parse alone would accept "12/08/2026".
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(v)) return null;
  const t = Date.parse(v);
  if (Number.isNaN(t)) return null;
  // Go's zero time marshals as 0001-01-01T00:00:00Z and means "not set".
  if (t <= Date.parse('0001-01-01T00:00:00Z')) return null;
  return new Date(t);
}

const VOLUME_RE = /^[A-Z]:$/;
const PROTECTOR_ID_RE = /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/;
/** Go events.recoveryPasswordRe: eight groups of six digits, dashes optional. */
export const RECOVERY_PASSWORD_RE = /[0-9]{6}(?:-?[0-9]{6}){7}/;

/** Go events.holdsRecoveryPassword: any string (or key) in v shaped like a recovery password. */
export function holdsRecoveryPassword(v: unknown, depth: number): boolean {
  if (depth > 8) return true;
  if (typeof v === 'string') return RECOVERY_PASSWORD_RE.test(v);
  if (Array.isArray(v)) return v.some((x) => holdsRecoveryPassword(x, depth + 1));
  if (isObj(v)) return Object.entries(v).some(([k, x]) => RECOVERY_PASSWORD_RE.test(k) || holdsRecoveryPassword(x, depth + 1));
  return false;
}

/**
 * Validate one event. `deviceId` is the authenticated device: a device may
 * only report about itself, so a mismatched device_id is a rejection.
 */
export function validateEvent(e: unknown, deviceId: string): string[] {
  if (!isObj(e)) return ['event must be an object'];
  const errs: string[] = [];
  if (!str(e.event_key)) errs.push('event_key is required');
  if (!KNOWN.has(str(e.event_type))) errs.push(`unknown event_type "${str(e.event_type)}"`);
  if (!SEVERITIES.has(str(e.severity))) errs.push(`invalid severity "${str(e.severity)}"`);
  if (!parseTime(e.occurred_at)) errs.push('occurred_at is required');
  if (!str(e.device_id)) errs.push('device_id is required');
  else if (e.device_id !== deviceId) errs.push('device_id does not match the authenticated device');
  if (!str(e.module)) errs.push('module is required');

  for (const key of ['process', 'network', 'file', 'registry', 'rule', 'device', 'raw_event']) {
    if (e[key] !== undefined && e[key] !== null && !isObj(e[key])) errs.push(`${key} must be an object`);
  }
  const file = isObj(e.file) ? e.file : null;
  const proc = isObj(e.process) ? e.process : null;
  const net = isObj(e.network) ? e.network : null;
  const reg = isObj(e.registry) ? e.registry : null;
  const rule = isObj(e.rule) ? e.rule : null;
  const dev = isObj(e.device) ? e.device : null;

  if (file && str(file.file_hash) && !SHA256_RE.test(file.file_hash)) errs.push('file_hash must be lowercase hex SHA-256');
  if (proc && str(proc.process_sha256) && !SHA256_RE.test(proc.process_sha256)) errs.push('process_sha256 must be lowercase hex SHA-256');
  if (rule && str(rule.mitre_technique) && !TECHNIQUE_RE.test(rule.mitre_technique)) errs.push('mitre_technique must look like T1059 or T1059.001');
  if (e.event_type === 'response_action' && !str(e.command_id)) errs.push('response_action events must carry command_id');
  if (String(e.event_type).startsWith('assist_session_') && (!str(e.command_id) || String(e.command_id).startsWith('auto-'))) {
    errs.push(`${e.event_type} events must carry the START_ASSIST_SESSION command_id`);
  }
  errs.push(...validateAutomatic(e));
  if (e.response_status !== undefined && e.response_status !== '' && !RESPONSE_STATUSES.has(str(e.response_status))) {
    errs.push(`invalid response_status "${str(e.response_status)}"`);
  }

  switch (e.event_type) {
    case 'process_start': case 'process_exit': case 'image_load':
      if (!proc) errs.push(`${e.event_type} requires process`);
      break;
    case 'file_create': case 'file_modify': case 'file_delete': case 'file_rename': case 'fim_change': case 'dlp_match': case 'app_control_event':
      if (!file || !str(file.file_path)) errs.push(`${e.event_type} requires file.file_path`);
      break;
    case 'network_connect': case 'network_listen': case 'dns_query': case 'access_connection': case 'web_block': case 'firewall_block':
      if (!net) errs.push(`${e.event_type} requires network`);
      break;
    case 'registry_set': case 'registry_delete':
      if (!reg || !str(reg.registry_key)) errs.push(`${e.event_type} requires registry.registry_key`);
      break;
    case 'device_blocked': case 'device_disconnect':
      if (!dev) errs.push(`${e.event_type} requires device`);
      break;
    case 'config_change': case 'config_drift':
      if (!rule || !str(rule.rule_id)) errs.push(`${e.event_type} requires rule.rule_id`);
      break;
    case 'bitlocker_status': case 'bitlocker_escrow': {
      const raw = isObj(e.raw_event) ? e.raw_event : {};
      if (!VOLUME_RE.test(str(raw.volume))) errs.push(`${e.event_type} requires raw_event.volume (a drive letter such as C:)`);
      if (e.event_type === 'bitlocker_escrow') {
        if (str(raw.protector_id) && !PROTECTOR_ID_RE.test(raw.protector_id)) errs.push('bitlocker_escrow raw_event.protector_id must be a {GUID}');
        if (!str(e.command_id)) errs.push('bitlocker_escrow requires command_id');
      }
      if (holdsRecoveryPassword(raw, 0)) errs.push(`${e.event_type} raw_event holds a value shaped like a BitLocker recovery password`);
      break;
    }
    default:
      break;
  }
  if (dev) {
    if (str(dev.vendor_id) && !USB_ID_RE.test(dev.vendor_id)) errs.push('device.vendor_id must be four lowercase hex digits');
    if (str(dev.product_id) && !USB_ID_RE.test(dev.product_id)) errs.push('device.product_id must be four lowercase hex digits');
    if (!CLASSES.has(str(dev.device_class))) errs.push(`invalid device.device_class "${str(dev.device_class)}"`);
    if (!BUSES.has(str(dev.bus))) errs.push(`invalid device.bus "${str(dev.bus)}"`);
  }

  // Server-only bounds (the agent has no reason to exceed them).
  for (const [k, v] of Object.entries(e)) {
    if (typeof v === 'string' && v.length > MAX_TEXT) errs.push(`${k} is too long`);
  }
  if (isObj(e.raw_event) && Buffer.byteLength(JSON.stringify(e.raw_event)) > MAX_RAW_BYTES) {
    errs.push('raw_event is too large');
  }
  return errs;
}

function ip(v: unknown): string | null {
  return typeof v === 'string' && isIP(v) ? v : null;
}

function port(v: unknown): number | null {
  const n = typeof v === 'string' ? Number(v) : v;
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}

function text(v: unknown): string | null {
  return typeof v === 'string' && v !== '' ? v : null;
}

/**
 * Map a VALIDATED event to a `security_event` row (snake_case column names).
 * Nothing is invented: absent values stay NULL, and the parts of the agent
 * event that have no column (pid, parent, signer, domain, sizes…) are kept in
 * `metadata.agent` so nothing is lost in translation.
 */
export function toSecurityEventRow(
  e: WireEvent, ctx: { tenantId: string; schemaVersion: string; agentVersion: string },
): Record<string, unknown> {
  const proc = e.process ?? {};
  const net = e.network ?? {};
  const file = e.file ?? {};
  const reg = e.registry ?? {};
  const rule = e.rule ?? {};
  return {
    tenant_id: ctx.tenantId,
    event_key: e.event_key,
    source: AGENT_EVENT_SOURCE,
    source_event_id: null,
    source_rule_id: text(rule.rule_id),
    event_type: e.event_type,
    severity: e.severity,
    occurred_at: parseTime(e.occurred_at),
    device_id: e.device_id,
    hostname: text(e.hostname),
    user_name: text(e.user_name),
    source_ip: ip(net.source_ip),
    destination_ip: ip(net.destination_ip),
    source_port: port(net.source_port),
    destination_port: port(net.destination_port),
    process_name: text(proc.process_name),
    process_path: text(proc.process_path),
    command_line: text(proc.command_line),
    file_path: text(file.file_path),
    file_hash: text(file.file_hash) ?? text(proc.process_sha256),
    rule_id: text(rule.rule_id),
    rule_description: text(rule.rule_description),
    mitre_technique: text(rule.mitre_technique),
    mitre_tactic: text(rule.mitre_tactic),
    registry_key: text(reg.registry_key),
    registry_value: text(reg.registry_value),
    response_status: text(e.response_status),
    raw_event: e.raw_event ?? null,
    metadata: {
      agent: {
        module: e.module,
        command_id: text(e.command_id),
        automatic: e.automatic === true ? true : undefined,
        schema_version: ctx.schemaVersion,
        agent_version: ctx.agentVersion,
        process: e.process ?? undefined,
        network: e.network ?? undefined,
        file: e.file ?? undefined,
        registry: e.registry ?? undefined,
        device: e.device ?? undefined,
      },
    },
  };
}

// ── Asset-inventory history ─────────────────────────────────────────────────

/**
 * Event types that are asset-inventory HISTORY, not security telemetry.
 * They go to `change_event` (D5 change intelligence: prior and current state)
 * and never to `security_event`, so nothing that reads security_event as
 * detections, alerts or correlation evidence ever sees a package upgrade.
 */
export const INVENTORY_HISTORY_TYPES: ReadonlySet<string> = new Set(['inventory_change']);

export function isInventoryHistory(eventType: unknown): boolean {
  return typeof eventType === 'string' && INVENTORY_HISTORY_TYPES.has(eventType);
}

/**
 * `inventory_snapshot` (decision 14): one part of a full software inventory
 * for CVE matching. Neither telemetry nor history: the parts go to the
 * vuln-intel inventory store (vuln_inventory_part), never to security_event.
 */
export function isInventorySnapshot(eventType: unknown): boolean {
  return eventType === 'inventory_snapshot';
}

/**
 * `experience_sample` and `experience_probe` (decision 14, batch D1;
 * docs/agent/EXPERIENCE.md): device-experience aggregates. Not security
 * telemetry: they go to the experience rollup tables, never to
 * security_event, so no detection or hunt ever sees them.
 */
export function isExperience(eventType: unknown): boolean {
  return eventType === 'experience_sample' || eventType === 'experience_probe';
}

/**
 * `container_inventory` (decision 15): one part of a container-image
 * inventory (COLLECT_CONTAINER_IMAGES). Not telemetry: the parts go to the
 * vuln-mgmt container store, never to security_event.
 */
export function isContainerInventory(eventType: unknown): boolean {
  return eventType === 'container_inventory';
}

const INVENTORY_CHANGES = new Set(['added', 'removed', 'changed', 'truncated']);

/**
 * Map a VALIDATED `inventory_change` event to a `change_event` row
 * (snake_case columns). By convention (docs/agent/CONTRACTS.md) raw_event
 * carries `table`, `change` (added | removed | changed | truncated) and `key`,
 * plus `before` / `after` rows and `changed_fields`. Unknown or missing values
 * are recorded as such, never guessed.
 *
 * `authorized_change_ref` stays NULL: the agent cannot know whether a change
 * was ticketed, and NULL is what the change model reads as "no ticket".
 */
export function toChangeEventRow(
  e: WireEvent, ctx: { tenantId: string; schemaVersion: string; agentVersion: string },
): Record<string, unknown> {
  const raw = (e.raw_event ?? {}) as Record<string, any>;
  const table = typeof raw.table === 'string' && raw.table ? raw.table.slice(0, 128) : 'unknown';
  const change = typeof raw.change === 'string' && INVENTORY_CHANGES.has(raw.change) ? raw.change : 'unknown';
  const key = typeof raw.key === 'string' ? raw.key.slice(0, 1024) : '';
  const obj = (v: unknown) => (isObj(v) ? v : null);
  return {
    tenant_id: ctx.tenantId,
    change_key: e.event_key,
    subject_type: 'endpoint',
    subject_id: e.device_id,
    change_type: `inventory.${change}`,
    field_name: key ? `${table}:${key}` : table,
    prior_state: obj(raw.before),
    current_state: {
      ...(obj(raw.after) ?? {}),
      _agent: {
        table, change, key,
        changed_fields: Array.isArray(raw.changed_fields) ? raw.changed_fields.slice(0, 256) : undefined,
        severity: e.severity, module: e.module, hostname: text(e.hostname),
        schema_version: ctx.schemaVersion, agent_version: ctx.agentVersion,
      },
    },
    first_observed_at: parseTime(e.occurred_at),
    actor: null,
    source: AGENT_EVENT_SOURCE,
  };
}
