/**
 * Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md): the pure rules of
 * the server-side guardrails, update rings and uninstall tokens. No I/O;
 * every function is covered by guard-core.spec.ts. Hard limits are compiled
 * in: a setting outside them is refused, never clamped.
 */
import { createHash, createHmac, pbkdf2Sync } from 'crypto';
import { lengthPrefixed } from '../agent-control/wire/canonical';

export const FEATURES = ['process_block', 'quarantine', 'isolation', 'firewall', 'device_control', 'dlp_block',
  'config_enforce', 'web_filter', 'software_changes',
  // Decision 17: App Control enforce mode (off = the policy runs in audit mode).
  'app_control',
  // Decision 17: the ransomware guard's automatic stop, quarantine and isolation (off = detect only).
  'ransomware_guard'] as const;
export type Feature = typeof FEATURES[number];

/** All but isolation (Go guard.SafeModeFeatures). */
export const SAFE_MODE_FEATURES: Feature[] = FEATURES.filter((f) => f !== 'isolation');

/** Mirrors Go guard.commandFeature. */
export const COMMAND_FEATURE: Record<string, Feature> = {
  TERMINATE_PROCESS: 'process_block', BLOCK_PROCESS: 'process_block', BLOCK_HASH: 'process_block',
  QUARANTINE_FILE: 'quarantine', ISOLATE_ENDPOINT: 'isolation', APPLY_FIREWALL_POLICY: 'firewall',
  APPLY_DEVICE_CONTROL: 'device_control', APPLY_DLP_POLICY: 'dlp_block', APPLY_CONFIG_BASELINE: 'config_enforce',
  APPLY_DNS_FILTER: 'web_filter', INSTALL_SOFTWARE: 'software_changes', UNINSTALL_SOFTWARE: 'software_changes',
  INSTALL_PATCHES: 'software_changes',
  // Gated only with params.mode enforce (enforceOnly).
  APPLY_APP_CONTROL_POLICY: 'app_control',
  // Decision 17: turning BitLocker on is configuration enforcement.
  ENABLE_BITLOCKER: 'config_enforce',
};

/**
 * Mirrors Go guard.enforceOnly (decision 17): APPLY_APP_CONTROL_POLICY in
 * audit mode blocks nothing, so kill switches, safe mode and protected
 * devices do not refuse it.
 */
export function enforceOnly(type: string, params: Record<string, string>): boolean {
  return type === 'APPLY_APP_CONTROL_POLICY' && params.mode !== 'enforce';
}

/** Refused on a protected device without a two-person override (C.2). */
export const PROTECTED_TYPES = ['ISOLATE_ENDPOINT', 'QUARANTINE_FILE', 'BLOCK_HASH', 'BLOCK_PROCESS', 'TERMINATE_PROCESS', 'APPLY_FIREWALL_POLICY',
  // Decision 17: enforce mode only (enforceOnly).
  'APPLY_APP_CONTROL_POLICY'];

/** Rate limited (C.3). */
export const DESTRUCTIVE_TYPES = ['TERMINATE_PROCESS', 'BLOCK_PROCESS', 'BLOCK_HASH', 'QUARANTINE_FILE', 'ISOLATE_ENDPOINT',
  'UNINSTALL_SOFTWARE', 'APPLY_FIREWALL_POLICY', 'APPLY_DEVICE_CONTROL', 'APPLY_DLP_POLICY', 'APPLY_CONFIG_BASELINE', 'ROLLBACK_AGENT_UPDATE'];

/** Blast radius (C.3): destructive plus these. */
export const DEVICE_CHANGING_TYPES = [...DESTRUCTIVE_TYPES, 'INSTALL_SOFTWARE', 'INSTALL_PATCHES', 'APPLY_DNS_FILTER', 'SET_SAFE_MODE'];

/** The guard's own actor: automatic rollbacks and offline-code verifiers. */
export const SYSTEM_ACTOR = 'system:agent-guard';

export const DEFAULT_PROTECTED_TAGS = ['domain-controller', 'securityiq-server', 'critical-infrastructure'];

export interface GuardSettings {
  blast_radius: { max_devices: number; max_fleet_percent: number; window_minutes: number };
  rate_limits: { per_tenant_per_hour: number; per_operator_per_hour: number; per_device_per_hour: number };
  protected_tags: string[];
  circuit_breaker: { enabled: boolean; max_enforcements_per_minute: number; max_crashes: number; crash_window: string; budget_window: string };
  uninstall_protection: boolean;
  silence_alert_minutes: number;
  token_validity_minutes: number;
}

/** Hard limits: settings outside them are refused. */
export const HARD_LIMITS = {
  blast_max_devices: 500, blast_max_fleet_percent: 50, blast_window_minutes: [5, 1440] as const,
  /** Refused even with a blast-radius approval. */
  hard_cap_devices_per_window: 2000, hard_cap_fleet_percent: 50,
  per_tenant_per_hour: 2000, per_operator_per_hour: 500, per_device_per_hour: 100,
  silence_alert_minutes: [5, 1440] as const, token_validity_minutes: [15, 1440] as const,
  max_enforcements_per_minute: [5, 1000] as const, max_crashes: [1, 20] as const,
  wave_size: [1, 500] as const, wave_interval_minutes: [5, 1440] as const,
};

export const DEFAULT_SETTINGS: GuardSettings = {
  blast_radius: { max_devices: 10, max_fleet_percent: 10, window_minutes: 60 },
  rate_limits: { per_tenant_per_hour: 300, per_operator_per_hour: 100, per_device_per_hour: 60 },
  protected_tags: DEFAULT_PROTECTED_TAGS,
  circuit_breaker: { enabled: true, max_enforcements_per_minute: 60, max_crashes: 3, crash_window: '1h', budget_window: '5m' },
  uninstall_protection: true,
  silence_alert_minutes: 15,
  token_validity_minutes: 240,
};

const DURATION_RE = /^([1-9][0-9]{0,4})(m|h)$/;

function durationMinutes(v: string): number | null {
  const m = DURATION_RE.exec(v);
  if (!m) return null;
  return Number(m[1]) * (m[2] === 'h' ? 60 : 1);
}

const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);
const TAG_RE = /^[a-z0-9][a-z0-9._:-]{0,63}$/;

/** Merge a partial update over current settings; an error string when any value is outside the hard limits. */
export function validateSettings(current: GuardSettings, input: unknown): GuardSettings | string {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return 'settings must be an object';
  const i = input as Record<string, any>;
  const known = new Set(Object.keys(DEFAULT_SETTINGS));
  for (const k of Object.keys(i)) if (!known.has(k)) return `unknown setting ${k}`;
  const out: GuardSettings = JSON.parse(JSON.stringify(current));
  const range = (name: string, v: unknown, lo: number, hi: number): string | null =>
    (isInt(v) && v >= lo && v <= hi ? null : `${name} must be an integer ${lo}-${hi} (hard limit)`);
  if (i.blast_radius !== undefined) {
    const b = { ...out.blast_radius, ...(i.blast_radius ?? {}) };
    const e = range('blast_radius.max_devices', b.max_devices, 1, HARD_LIMITS.blast_max_devices)
      ?? range('blast_radius.max_fleet_percent', b.max_fleet_percent, 1, HARD_LIMITS.blast_max_fleet_percent)
      ?? range('blast_radius.window_minutes', b.window_minutes, ...HARD_LIMITS.blast_window_minutes);
    if (e) return e;
    out.blast_radius = { max_devices: b.max_devices, max_fleet_percent: b.max_fleet_percent, window_minutes: b.window_minutes };
  }
  if (i.rate_limits !== undefined) {
    const r = { ...out.rate_limits, ...(i.rate_limits ?? {}) };
    const e = range('rate_limits.per_tenant_per_hour', r.per_tenant_per_hour, 1, HARD_LIMITS.per_tenant_per_hour)
      ?? range('rate_limits.per_operator_per_hour', r.per_operator_per_hour, 1, HARD_LIMITS.per_operator_per_hour)
      ?? range('rate_limits.per_device_per_hour', r.per_device_per_hour, 1, HARD_LIMITS.per_device_per_hour);
    if (e) return e;
    out.rate_limits = { per_tenant_per_hour: r.per_tenant_per_hour, per_operator_per_hour: r.per_operator_per_hour, per_device_per_hour: r.per_device_per_hour };
  }
  if (i.protected_tags !== undefined) {
    if (!Array.isArray(i.protected_tags) || i.protected_tags.length > 64 || !i.protected_tags.every((t: unknown) => typeof t === 'string' && TAG_RE.test(t))) {
      return 'protected_tags must be up to 64 tags of [a-z0-9._:-]';
    }
    out.protected_tags = [...new Set(i.protected_tags as string[])];
  }
  if (i.circuit_breaker !== undefined) {
    const c = { ...out.circuit_breaker, ...(i.circuit_breaker ?? {}) };
    if (typeof c.enabled !== 'boolean') return 'circuit_breaker.enabled must be true or false';
    const e = range('circuit_breaker.max_enforcements_per_minute', c.max_enforcements_per_minute, ...HARD_LIMITS.max_enforcements_per_minute)
      ?? range('circuit_breaker.max_crashes', c.max_crashes, ...HARD_LIMITS.max_crashes);
    if (e) return e;
    const cw = durationMinutes(String(c.crash_window));
    const bw = durationMinutes(String(c.budget_window));
    if (cw === null || cw < 10 || cw > 1440) return 'circuit_breaker.crash_window must be 10m-24h (e.g. "1h")';
    if (bw === null || bw < 1 || bw > 60) return 'circuit_breaker.budget_window must be 1m-60m (e.g. "5m")';
    out.circuit_breaker = { enabled: c.enabled, max_enforcements_per_minute: c.max_enforcements_per_minute, max_crashes: c.max_crashes,
      crash_window: c.crash_window, budget_window: c.budget_window };
  }
  if (i.uninstall_protection !== undefined) {
    if (typeof i.uninstall_protection !== 'boolean') return 'uninstall_protection must be true or false';
    out.uninstall_protection = i.uninstall_protection;
  }
  if (i.silence_alert_minutes !== undefined) {
    const e = range('silence_alert_minutes', i.silence_alert_minutes, ...HARD_LIMITS.silence_alert_minutes);
    if (e) return e;
    out.silence_alert_minutes = i.silence_alert_minutes;
  }
  if (i.token_validity_minutes !== undefined) {
    const e = range('token_validity_minutes', i.token_validity_minutes, ...HARD_LIMITS.token_validity_minutes);
    if (e) return e;
    out.token_validity_minutes = i.token_validity_minutes;
  }
  return out;
}

export function settingsFromRow(raw: unknown): GuardSettings {
  const base: GuardSettings = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));
  if (!raw || typeof raw !== 'object') return base;
  const v = validateSettings(base, raw);
  return typeof v === 'string' ? base : v;
}

// ── Blast radius, waves, rate limits ─────────────────────────────────────

export interface BlastInput {
  /** Distinct devices that got this type in the window, without this device. */
  devicesInWindow: number;
  /** Whether this device already got this type in the window. */
  deviceAlreadyCounted: boolean;
  activeFleet: number;
  settings: GuardSettings['blast_radius'];
  approval?: { max_devices: number; wave_size: number; wave_interval_minutes: number; devicesInWave: number; waveStartedAt?: Date | null } | null;
  now?: Date;
}

export type BlastDecision =
  | { ok: true; rule: 'within_limits' | 'approved_wave' }
  | { ok: false; rule: 'hard_cap' | 'needs_approval' | 'approval_exhausted' | 'wave_full'; detail: string; next_wave_at?: string };

export function decideBlastRadius(b: BlastInput): BlastDecision {
  const after = b.devicesInWindow + (b.deviceAlreadyCounted ? 0 : 1);
  const pct = b.activeFleet > 0 ? (after / b.activeFleet) * 100 : 100;
  if (after > HARD_LIMITS.hard_cap_devices_per_window || (b.activeFleet >= 10 && pct > HARD_LIMITS.hard_cap_fleet_percent)) {
    return { ok: false, rule: 'hard_cap', detail: `${after} devices (${pct.toFixed(1)}% of ${b.activeFleet}) in ${b.settings.window_minutes} min is beyond the hard cap `
      + `(${HARD_LIMITS.hard_cap_devices_per_window} devices, ${HARD_LIMITS.hard_cap_fleet_percent}% of the fleet); refused even with approval` };
  }
  // A small fleet: the percentage limit applies from 10 devices on, so one
  // device of a two-device pilot is not "50% of the fleet".
  const overPct = b.activeFleet >= 10 && pct > b.settings.max_fleet_percent;
  if (after <= b.settings.max_devices && !overPct) return { ok: true, rule: 'within_limits' };
  if (b.deviceAlreadyCounted) return { ok: true, rule: 'within_limits' };
  if (!b.approval) {
    return { ok: false, rule: 'needs_approval', detail: `${after} devices (${pct.toFixed(1)}% of ${b.activeFleet}) in ${b.settings.window_minutes} min is above `
      + `${b.settings.max_devices} devices / ${b.settings.max_fleet_percent}%: request a blast-radius approval (two people), then it goes out in waves` };
  }
  if (after > b.approval.max_devices) {
    return { ok: false, rule: 'approval_exhausted', detail: `the blast-radius approval covers ${b.approval.max_devices} devices; this would be ${after}` };
  }
  if (b.approval.devicesInWave >= b.approval.wave_size) {
    const start = b.approval.waveStartedAt ?? b.now ?? new Date();
    const next = new Date(start.getTime() + b.approval.wave_interval_minutes * 60_000);
    return { ok: false, rule: 'wave_full', detail: `this wave already has ${b.approval.wave_size} devices; the next wave opens at ${next.toISOString()}`,
      next_wave_at: next.toISOString() };
  }
  return { ok: true, rule: 'approved_wave' };
}

export interface RateInput { tenant: number; operator: number; device: number; limits: GuardSettings['rate_limits'] }

export function decideRate(r: RateInput): { ok: true } | { ok: false; rule: string; detail: string } {
  if (r.tenant >= r.limits.per_tenant_per_hour) return { ok: false, rule: 'rate_limit_tenant', detail: `${r.tenant} destructive commands in the last hour for this tenant (limit ${r.limits.per_tenant_per_hour})` };
  if (r.operator >= r.limits.per_operator_per_hour) return { ok: false, rule: 'rate_limit_operator', detail: `${r.operator} destructive commands in the last hour by this operator (limit ${r.limits.per_operator_per_hour})` };
  if (r.device >= r.limits.per_device_per_hour) return { ok: false, rule: 'rate_limit_device', detail: `${r.device} destructive commands in the last hour to this device (limit ${r.limits.per_device_per_hour})` };
  return { ok: true };
}

/** Protected process (case-insensitive) or path (prefix, `/` or `\`). */
export function matchesProtected(type: string, params: Record<string, string>, processes: string[], paths: string[]): string | null {
  if ((type === 'TERMINATE_PROCESS' || type === 'BLOCK_PROCESS') && params.processName) {
    const n = params.processName.toLowerCase();
    if (processes.some((p) => p.toLowerCase() === n)) return `${params.processName} is a protected process`;
  }
  if (type === 'QUARANTINE_FILE' && params.path) {
    const norm = (s: string) => s.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    const p = norm(params.path);
    for (const pre of paths) {
      const q = norm(pre);
      if (q && (p === q || p.startsWith(q + '/'))) return `${params.path} is under the protected path ${pre}`;
    }
  }
  return null;
}

// ── Update rings ──────────────────────────────────────────────────────────

export interface Ring { name: string; percent: number }
export const DEFAULT_RINGS: Ring[] = [{ name: 'pilot', percent: 5 }, { name: 'early', percent: 25 }, { name: 'broad', percent: 100 }];

export interface RolloutThresholds { max_crash_rate: number; max_cpu_over_share: number; max_silent_share: number }
export const DEFAULT_THRESHOLDS: RolloutThresholds = { max_crash_rate: 0.5, max_cpu_over_share: 0.2, max_silent_share: 0.2 };

export function validateRings(v: unknown): Ring[] | string {
  if (v === undefined) return DEFAULT_RINGS;
  if (!Array.isArray(v) || v.length < 1 || v.length > 5) return 'rings must be 1-5 rings';
  let last = 0;
  const out: Ring[] = [];
  for (const r of v) {
    if (!r || typeof r.name !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(r.name) || !isInt(r.percent) || r.percent <= last || r.percent > 100) {
      return 'each ring needs a name and a cumulative percent above the previous ring, at most 100';
    }
    last = r.percent;
    out.push({ name: r.name, percent: r.percent });
  }
  if (last !== 100) return 'the last ring must reach 100%';
  return out;
}

export function validateThresholds(v: unknown): RolloutThresholds | string {
  const t = { ...DEFAULT_THRESHOLDS, ...((v && typeof v === 'object') ? v as object : {}) } as Record<string, unknown>;
  for (const [k, lo, hi] of [['max_crash_rate', 0, 10], ['max_cpu_over_share', 0, 1], ['max_silent_share', 0, 1]] as const) {
    const n = t[k];
    if (typeof n !== 'number' || !Number.isFinite(n) || n < lo || n > hi) return `${k} must be a number ${lo}-${hi}`;
  }
  return { max_crash_rate: t.max_crash_rate as number, max_cpu_over_share: t.max_cpu_over_share as number, max_silent_share: t.max_silent_share as number };
}

/** Stable bucket 0..9999 of a device in a rollout. */
export function ringBucket(rolloutId: string, deviceId: string): number {
  return createHash('sha256').update(`${rolloutId}|${deviceId}`).digest().readUInt32BE(0) % 10000;
}

/** Is the device inside the open rings (0..currentRing)? */
export function inOpenRing(rings: Ring[], currentRing: number, rolloutId: string, deviceId: string, forcedPilot = false): boolean {
  if (forcedPilot) return true;
  const ring = rings[Math.min(Math.max(currentRing, 0), rings.length - 1)];
  return ringBucket(rolloutId, deviceId) < ring.percent * 100;
}

export interface RingHealth { devices: number; crashes: number; hours: number; cpu_over: number; silent: number }

export function evaluateHealth(h: RingHealth, t: RolloutThresholds): { healthy: boolean; breaches: string[]; crash_rate: number; cpu_over_share: number; silent_share: number } {
  const crashRate = h.devices > 0 ? h.crashes / (h.devices * Math.max(h.hours, 1)) : 0;
  const cpuShare = h.devices > 0 ? h.cpu_over / h.devices : 0;
  const silentShare = h.devices > 0 ? h.silent / h.devices : 0;
  const breaches: string[] = [];
  if (crashRate > t.max_crash_rate) breaches.push(`crash rate ${crashRate.toFixed(2)} per device-hour > ${t.max_crash_rate}`);
  if (cpuShare > t.max_cpu_over_share) breaches.push(`${(cpuShare * 100).toFixed(0)}% of devices over the CPU budget > ${(t.max_cpu_over_share * 100).toFixed(0)}%`);
  if (silentShare > t.max_silent_share) breaches.push(`${(silentShare * 100).toFixed(0)}% of devices lost their heartbeat > ${(t.max_silent_share * 100).toFixed(0)}%`);
  return { healthy: breaches.length === 0, breaches, crash_rate: crashRate, cpu_over_share: cpuShare, silent_share: silentShare };
}

/** Compare dotted numeric versions (the agent's rule). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// ── Uninstall tokens and offline codes (mirrors Go internal/guard) ────────

export const TOKEN_DOMAIN = 'securityiq-uninstall-token-v1';
export const TOKEN_PREFIX = 'siq-ut1.';
export const OFFLINE_KEY_DOMAIN = 'securityiq-offline-code-key-v1';
export const OFFLINE_SALT_PREFIX = 'siq-offline-v1|';
export const OFFLINE_ITERATIONS = 100000;

export function tokenSigningBytes(id: string, deviceId: string, tenantId: string, purpose: string, notBefore: number, notAfter: number): Buffer {
  return lengthPrefixed([TOKEN_DOMAIN, id, deviceId, tenantId, purpose, String(notBefore), String(notAfter)]);
}

export function formatToken(payload: Buffer, sig: Buffer): string {
  return TOKEN_PREFIX + payload.toString('base64url') + '.' + sig.toString('base64url');
}

/** The bytes the command key signs to derive a tenant's offline-code key (Ed25519: deterministic). */
export function offlineKeyBytes(tenantId: string): Buffer {
  return lengthPrefixed([OFFLINE_KEY_DOMAIN, tenantId]);
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The offline code of a device and generation: base32 of an HMAC, 20 characters in groups of five. */
export function offlineCode(tenantKey: Buffer, deviceId: string, generation: number): string {
  const mac = createHmac('sha256', tenantKey).update(`siq-offline-v1|${deviceId}|g${generation}`).digest();
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of mac) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 20) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    if (out.length >= 20) break;
  }
  return out.match(/.{5}/g)!.join('-');
}

export function normalizeCode(code: string): string {
  return code.trim().replace(/[-\s]/g, '').toUpperCase();
}

/** hex PBKDF2-HMAC-SHA256 (Go guard.OfflineCodeVerifier). */
export function offlineCodeVerifier(code: string, deviceId: string, generation: string): string {
  return pbkdf2Sync(normalizeCode(code), `${OFFLINE_SALT_PREFIX}${deviceId}|${generation}`, OFFLINE_ITERATIONS, 32, 'sha256').toString('hex');
}
