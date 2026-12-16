/**
 * Telemetry profiles (decision 15): typed, bounded documents that choose
 * which telemetry event types and filters the agent collects. A profile is
 * exactly the agent's `telemetry` policy section (CONTRACTS.md "telemetry"),
 * validated here as the agent validates it, with unknown keys refused.
 * No query, expression, script or path glob can be expressed. Dependency-free.
 */
import { createHash } from 'crypto';
import { lengthPrefixed } from '../agent-control/wire/canonical';
import { checkKind } from '../agent-control/wire/catalogue';

export const TELEMETRY_EVENT_TYPES = [
  'process_start', 'process_exit', 'image_load',
  'file_create', 'file_modify', 'file_delete', 'file_rename', 'fim_change',
  'network_connect', 'network_listen', 'dns_query',
  'registry_set', 'registry_delete',
  'logon', 'logoff',
] as const;
export const DEFAULT_EVENT_TYPES = ['process_start', 'process_exit', 'network_connect', 'network_listen', 'dns_query',
  'file_create', 'file_delete', 'file_rename', 'fim_change', 'logon', 'logoff'];
export const TELEMETRY_PROFILE_SIGNING_DOMAIN = 'securityiq-telemetry-profile-v1';

const TOP_KEYS = ['enabled', 'event_types', 'exclude_process_names', 'hash_processes', 'poll_interval_seconds', 'fim', 'rate_limit'];
const FIM_KEYS = ['paths', 'interval_seconds', 'max_files', 'hash_max_bytes'];
const RATE_KEYS = ['events_per_second', 'burst', 'per_type_per_second'];
const PROCESS_NAME_RE = /^[^/\\\u0000-\u001f]{1,255}$/;

function isObj(v: unknown): v is Record<string, any> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function intIn(v: unknown, min: number, max: number): boolean {
  return typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
}
function unknownKeys(o: Record<string, unknown>, allowed: string[], where: string): string[] {
  return Object.keys(o).filter((k) => !allowed.includes(k)).map((k) => `${where}${k}: unknown key`);
}

/** Validate a profile document. Returns errors; empty means valid. */
export function validateTelemetryProfile(doc: unknown): string[] {
  if (!isObj(doc)) return ['document must be an object (the telemetry policy section)'];
  const errs = unknownKeys(doc, TOP_KEYS, '');
  if (doc.enabled !== undefined && typeof doc.enabled !== 'boolean') errs.push('enabled: must be true or false');
  if (!Array.isArray(doc.event_types) || !doc.event_types.length) {
    errs.push('event_types: a non-empty list of telemetry event types is required');
  } else {
    const seen = new Set<string>();
    for (const t of doc.event_types) {
      if (!(TELEMETRY_EVENT_TYPES as readonly string[]).includes(t)) errs.push(`event_types: "${String(t).slice(0, 40)}" is not a telemetry event type`);
      if (seen.has(t)) errs.push(`event_types: "${t}" listed twice`);
      seen.add(t);
    }
  }
  if (doc.exclude_process_names !== undefined) {
    if (!Array.isArray(doc.exclude_process_names) || doc.exclude_process_names.length > 256) {
      errs.push('exclude_process_names: at most 256 names');
    } else {
      for (const n of doc.exclude_process_names) {
        if (typeof n !== 'string' || !PROCESS_NAME_RE.test(n) || /[*?[\]]/.test(n)) {
          errs.push(`exclude_process_names: "${String(n).slice(0, 40)}" must be a bare executable name (no path, no wildcard)`);
        }
      }
    }
  }
  if (doc.hash_processes !== undefined && typeof doc.hash_processes !== 'boolean') errs.push('hash_processes: must be true or false');
  if (doc.poll_interval_seconds !== undefined && !intIn(doc.poll_interval_seconds, 1, 300)) errs.push('poll_interval_seconds: 1-300');
  if (doc.fim !== undefined) {
    if (!isObj(doc.fim)) errs.push('fim: must be an object');
    else {
      errs.push(...unknownKeys(doc.fim, FIM_KEYS, 'fim.'));
      const paths = doc.fim.paths;
      if (paths !== undefined) {
        if (!Array.isArray(paths) || paths.length > 256) errs.push('fim.paths: at most 256 paths');
        else for (const p of paths) {
          if (typeof p !== 'string' || /[*?[\]]/.test(p)) { errs.push(`fim.paths: "${String(p).slice(0, 60)}" must be an absolute path without wildcards`); continue; }
          const e = checkKind('local_abs_path', p);
          if (e) errs.push(`fim.paths: "${p.slice(0, 60)}": ${e}`);
        }
      }
      if (doc.fim.interval_seconds !== undefined && !intIn(doc.fim.interval_seconds, 10, 86400)) errs.push('fim.interval_seconds: 10-86400');
      if (doc.fim.max_files !== undefined && !intIn(doc.fim.max_files, 1, 200000)) errs.push('fim.max_files: 1-200000');
      if (doc.fim.hash_max_bytes !== undefined && !intIn(doc.fim.hash_max_bytes, 0, 1 << 30)) errs.push('fim.hash_max_bytes: 0-1073741824');
      if (Array.isArray(paths) && paths.length && Array.isArray(doc.event_types) && !doc.event_types.includes('fim_change')) {
        errs.push('fim.paths are set but fim_change is not in event_types: FIM would not run');
      }
    }
  }
  if (doc.rate_limit !== undefined) {
    if (!isObj(doc.rate_limit)) errs.push('rate_limit: must be an object');
    else {
      errs.push(...unknownKeys(doc.rate_limit, RATE_KEYS, 'rate_limit.'));
      if (doc.rate_limit.events_per_second !== undefined && !intIn(doc.rate_limit.events_per_second, 1, 5000)) errs.push('rate_limit.events_per_second: 1-5000');
      if (doc.rate_limit.burst !== undefined && !intIn(doc.rate_limit.burst, 1, 50000)) errs.push('rate_limit.burst: 1-50000');
      const per = doc.rate_limit.per_type_per_second;
      if (per !== undefined) {
        if (!isObj(per)) errs.push('rate_limit.per_type_per_second: must be an object of event type to 1-5000');
        else for (const [k, v] of Object.entries(per)) {
          if (!(TELEMETRY_EVENT_TYPES as readonly string[]).includes(k)) errs.push(`rate_limit.per_type_per_second: "${k.slice(0, 40)}" is not a telemetry event type`);
          if (!intIn(v, 1, 5000)) errs.push(`rate_limit.per_type_per_second.${k.slice(0, 40)}: 1-5000`);
        }
      }
    }
  }
  return errs;
}

/** JSON with object keys sorted (arrays keep their order): one text per document. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (isObj(v)) return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

export function profileSha256(doc: unknown): string {
  return createHash('sha256').update(canonicalJson(doc), 'utf8').digest('hex');
}

export function sectionSha256(text: string | null | undefined): string | null {
  if (typeof text !== 'string') return null;
  try { return profileSha256(JSON.parse(text)); } catch { return null; }
}

/** What the server signs for a profile version: domain, tenant, version, SHA-256. */
export function profileSigningBytes(tenantId: string, version: number, sha256: string): Buffer {
  return lengthPrefixed([TELEMETRY_PROFILE_SIGNING_DOMAIN, tenantId, String(version), sha256]);
}

export type ProfileDeviceState = 'in_sync' | 'pending' | 'drift' | 'error' | 'unknown' | 'no_profile';

/**
 * A device's state against the policy it should run.
 * - error: the agent refused the telemetry section (policy_errors.telemetry)
 * - unknown: the agent has not reported an applied policy version
 * - in_sync: the telemetry section of the applied policy equals the target's
 * - pending: the agent runs an older policy version than its target
 * - drift: the agent applied a policy whose telemetry differs from its target at the same or a newer version
 */
export function profileDeviceState(i: {
  targetVersion: string | null; targetSha: string | null; appliedVersion: string | null; appliedSha: string | null;
  telemetryError: string | null;
}): ProfileDeviceState {
  if (!i.targetVersion) return 'no_profile';
  if (i.telemetryError) return 'error';
  if (!i.appliedVersion) return 'unknown';
  if (i.appliedSha !== null && i.appliedSha === i.targetSha) return 'in_sync';
  if (BigInt(i.appliedVersion) < BigInt(i.targetVersion)) return 'pending';
  return 'drift';
}
