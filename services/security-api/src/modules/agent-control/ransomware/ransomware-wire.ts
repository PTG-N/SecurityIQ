/**
 * Pure rules for the ransomware guard views (decision 17, SME EPP-04;
 * docs/agent/BITLOCKER-RANSOMWARE.md 3). Mirror of the Go `ransomguard`
 * policy checks (internal/modules/ransomguard/config.go) so the server
 * refuses what the agent would refuse. Dependency-free.
 */
import { localAbs } from '../wire/pathsafe';

export class RansomwareInputError extends Error {}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

export const RANSOMGUARD_RULES = ['ransomguard.mass_encryption', 'ransomguard.shadow_copy_deletion', 'ransomguard.canary'] as const;

const KEYS = ['enabled', 'mode', 'window', 'min_files', 'entropy_threshold', 'max_samples_per_tree', 'shadow_copy', 'quarantine_binary',
  'isolate', 'allow_processes', 'allow_shadow_delete', 'linux_watch_roots'];

function seconds(v: string): number | null {
  const m = /^([0-9]{1,3})s$/.exec(v) ?? /^([0-9]{1,2})m$/.exec(v);
  if (!m) return null;
  return v.endsWith('m') ? Number(m[1]) * 60 : Number(m[1]);
}

/** Validates the `ransomguard` section as the agent does; returns errors. */
export function validateRansomguardPolicy(p: unknown): string[] {
  if (!isObj(p)) return ['policy must be an object'];
  const errs: string[] = [];
  for (const k of Object.keys(p)) if (!KEYS.includes(k)) errs.push(`unknown key ${k}`);
  if (p.enabled !== undefined && typeof p.enabled !== 'boolean') errs.push('enabled must be a boolean');
  if (p.mode !== undefined && p.mode !== 'detect' && p.mode !== 'protect') errs.push('mode must be detect or protect');
  if (p.window !== undefined) {
    const s = typeof p.window === 'string' ? seconds(p.window) : null;
    if (s === null || s < 2 || s > 120) errs.push('window must be 2s-120s (e.g. "10s")');
  }
  if (p.min_files !== undefined && (!Number.isInteger(p.min_files) || p.min_files < 3 || p.min_files > 500)) errs.push('min_files must be 3-500');
  if (p.entropy_threshold !== undefined && (typeof p.entropy_threshold !== 'number' || p.entropy_threshold < 6 || p.entropy_threshold > 7.99)) {
    errs.push('entropy_threshold must be 6.0-7.99');
  }
  if (p.max_samples_per_tree !== undefined && (!Number.isInteger(p.max_samples_per_tree) || p.max_samples_per_tree < 0 || p.max_samples_per_tree > 256)) {
    errs.push('max_samples_per_tree must be 0-256');
  }
  for (const k of ['shadow_copy', 'quarantine_binary']) if (p[k] !== undefined && typeof p[k] !== 'boolean') errs.push(`${k} must be a boolean`);
  if (p.isolate !== undefined && !['off', 'recommend', 'auto'].includes(p.isolate)) errs.push('isolate must be off, recommend or auto');
  for (const [k, max] of [['allow_processes', 256], ['allow_shadow_delete', 64], ['linux_watch_roots', 32]] as const) {
    if (p[k] === undefined) continue;
    if (!Array.isArray(p[k]) || p[k].length > max) { errs.push(`${k}: at most ${max} paths`); continue; }
    for (const x of p[k]) {
      if (typeof x !== 'string' || localAbs(x) !== null) errs.push(`${k}: "${String(x)}" is not an absolute local path`);
    }
  }
  return errs;
}

export interface DetectionRow {
  event_key: string; occurred_at: string | Date; device_id: string; hostname: string | null; severity: string; rule_id: string;
  rule_description: string | null; response_status: string | null; process_name: string | null; process_path: string | null; raw_event: any;
}

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);

export function shapeDetection(r: DetectionRow) {
  const raw = isObj(r.raw_event) ? r.raw_event : {};
  return {
    event_key: r.event_key, occurred_at: r.occurred_at, device_id: r.device_id, hostname: r.hostname, severity: r.severity, rule: r.rule_id,
    description: r.rule_description, stopped: r.response_status === 'blocked', action: typeof raw.action === 'string' ? raw.action : null,
    mode: raw.mode ?? null, refusal: typeof raw.refusal === 'string' ? raw.refusal : null,
    process: { name: r.process_name, path: r.process_path, pid: isObj(raw.tree_root) ? num(raw.tree_root.pid) : null },
    suspicious_files: num(raw.suspicious_files), files_changed_before_stop: num(raw.files_changed_before_stop),
    detect_ms: num(raw.detect_ms), stop_ms: num(raw.stop_ms), extensions: Array.isArray(raw.extensions) ? raw.extensions.slice(0, 5) : [],
    sample: Array.isArray(raw.sample) ? raw.sample.slice(0, 10) : [], pattern: raw.pattern ?? null,
    killed: Array.isArray(raw.killed) ? raw.killed.slice(0, 50) : [], quarantine: isObj(raw.quarantine) ? raw.quarantine : null,
    isolation: raw.isolation ?? null, recommended_action: isObj(raw.recommended_action) ? raw.recommended_action : null,
  };
}

/** Measured stop times and files changed, for the SME "[to agree]" targets. */
export function measurements(ds: ReturnType<typeof shapeDetection>[]) {
  const stops = ds.filter((d) => d.stopped && d.stop_ms !== null).map((d) => d.stop_ms as number).sort((a, b) => a - b);
  const files = ds.filter((d) => d.stopped && d.files_changed_before_stop !== null).map((d) => d.files_changed_before_stop as number).sort((a, b) => a - b);
  const pct = (xs: number[], q: number) => (xs.length ? xs[Math.min(xs.length - 1, Math.floor(q * (xs.length - 1) + 0.5))] : null);
  return {
    stops: stops.length,
    stop_ms: { median: pct(stops, 0.5), p95: pct(stops, 0.95), max: stops.length ? stops[stops.length - 1] : null },
    files_seen_before_stop: { median: pct(files, 0.5), max: files.length ? files[files.length - 1] : null },
  };
}

/** Mode and thresholds from the module's health detail ("protect mode; 10 files in 10s; isolate recommend"). */
export function guardHealth(h: unknown) {
  const o = isObj(h) ? h : {};
  const detail = typeof o.detail === 'string' ? o.detail : '';
  const m = /^(detect|protect) mode/.exec(detail);
  return { state: typeof o.state === 'string' ? o.state : 'unknown', detail, mode: m ? m[1] : null };
}
