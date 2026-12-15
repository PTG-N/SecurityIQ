/**
 * Device control (decision 14, batch F1; docs/agent/DEVICE-CONTROL.md):
 * the `devicecontrol` policy section, validated exactly as the agent's
 * parseConfig (agent/securityiq-agent/internal/modules/devicecontrol/config.go)
 * so the console can never publish a section the agent refuses, the
 * composition of the base policy with a device group's override, and the
 * reconcile decision (which command a device needs).
 *
 * Dependency-free (plain TS + node:crypto).
 */
import { createHash } from 'node:crypto';

export const DC_ACTIONS = ['allow', 'audit', 'read_only', 'block'] as const;
export const DC_REMOVABLE = ['mass_storage', 'mtp', 'cd_dvd', 'bluetooth', 'other'] as const;
export const DC_EXPLICIT = ['printer', 'audio', 'video', 'smart_card', 'network'] as const;
export const DC_PROTECTED = ['hid', 'hub'] as const;
export const DC_CLASSES = [...DC_REMOVABLE, ...DC_EXPLICIT, ...DC_PROTECTED] as const;
const READ_ONLY_CLASSES = new Set(['mass_storage', 'cd_dvd']);

/** Every key of the section, in the order the composed section is written. */
export const DC_KEYS = ['enabled', 'mode', 'default_action', 'classes', 'allow_list', 'encrypted_models', 'notify_text',
  'max_exception_hours', 'poll_interval_seconds', 'linux_strict'] as const;

const DEVICE_RE = /^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$/;
const VIDPID_RE = /^[0-9a-f]{4}:[0-9a-f]{4}$/;
export const MAX_LIST = 2000;
export const MAX_NOTIFY = 500;
export const MAX_EXCEPTION_HOURS = 168;
export const DEFAULT_EXCEPTION_HOURS = 24;
/** The agent's own hard cap on an exception, whatever the policy says. */
export const AGENT_EXCEPTION_CAP_SECONDS = 7 * 24 * 3600;
export const GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export type DcAction = (typeof DC_ACTIONS)[number];

export interface DeviceControlPolicy {
  enabled?: boolean;
  mode?: 'enforce' | 'audit';
  default_action?: 'allow' | 'audit' | 'block';
  classes?: Record<string, DcAction>;
  allow_list?: Array<{ id: string; note?: string }>;
  encrypted_models?: Array<{ id: string; name?: string }>;
  notify_text?: string;
  max_exception_hours?: number;
  poll_interval_seconds?: number;
  linux_strict?: boolean;
}

export class DeviceControlInputError extends Error {}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const runes = (s: string) => Array.from(s).length;

/**
 * Validate a (base, override or composed) section like the agent does.
 * Unknown keys are refused: a typo in a blocking policy must not silently
 * allow or block. Returns the error list (empty = valid).
 */
export function validateDeviceControlPolicy(p: unknown): string[] {
  if (!isObj(p)) return ['the devicecontrol policy must be an object'];
  const errs: string[] = [];
  for (const k of Object.keys(p)) if (!(DC_KEYS as readonly string[]).includes(k)) errs.push(`unknown key "${k}"`);
  if (p.enabled !== undefined && typeof p.enabled !== 'boolean') errs.push('enabled must be true or false');
  if (p.linux_strict !== undefined && typeof p.linux_strict !== 'boolean') errs.push('linux_strict must be true or false');
  if (p.mode !== undefined && p.mode !== 'enforce' && p.mode !== 'audit') errs.push('mode must be enforce or audit');
  if (p.default_action !== undefined) {
    if (p.default_action === 'read_only') errs.push('default_action read_only is not allowed (set it per class)');
    else if (!['allow', 'audit', 'block'].includes(p.default_action)) errs.push('default_action must be allow, audit or block');
  }
  if (p.classes !== undefined) {
    if (!isObj(p.classes)) errs.push('classes must be an object');
    else {
      for (const [cls, act] of Object.entries(p.classes)) {
        if (!(DC_CLASSES as readonly string[]).includes(cls)) { errs.push(`unknown class "${cls}"`); continue; }
        if (!(DC_ACTIONS as readonly string[]).includes(act as string)) { errs.push(`classes.${cls}: action must be allow, audit, read_only or block`); continue; }
        if ((DC_PROTECTED as readonly string[]).includes(cls) && act !== 'allow' && act !== 'audit') {
          errs.push(`classes.${cls} may not be ${act}: keyboards, mice and hubs are never blocked`);
        }
        if (act === 'read_only' && !READ_ONLY_CLASSES.has(cls)) errs.push(`classes.${cls}: read_only exists only for mass_storage and cd_dvd`);
      }
    }
  }
  const list = (key: 'allow_list' | 'encrypted_models', re: RegExp, textKey: 'note' | 'name') => {
    const v = p[key];
    if (v === undefined) return;
    if (!Array.isArray(v)) { errs.push(`${key} must be a list`); return; }
    if (v.length > MAX_LIST) errs.push(`${key}: at most ${MAX_LIST} entries`);
    v.forEach((e, i) => {
      if (!isObj(e)) { errs.push(`${key}[${i}] must be an object`); return; }
      for (const k of Object.keys(e)) if (k !== 'id' && k !== textKey) errs.push(`${key}[${i}]: unknown key "${k}"`);
      if (typeof e.id !== 'string' || !re.test(e.id)) {
        errs.push(`${key}[${i}].id must be ${key === 'allow_list' ? 'vvvv:pppp or vvvv:pppp:serial' : 'vvvv:pppp'} (lowercase hex ids)`);
      }
      if (e[textKey] !== undefined && (typeof e[textKey] !== 'string' || runes(e[textKey]) > 200)) errs.push(`${key}[${i}].${textKey}: at most 200 characters`);
    });
  };
  list('allow_list', DEVICE_RE, 'note');
  list('encrypted_models', VIDPID_RE, 'name');
  if (p.notify_text !== undefined && (typeof p.notify_text !== 'string' || runes(p.notify_text) > MAX_NOTIFY || p.notify_text.includes('\u0000'))) {
    errs.push(`notify_text: text of at most ${MAX_NOTIFY} characters`);
  }
  const int = (key: string, lo: number, hi: number) => {
    const v = p[key];
    if (v === undefined || v === 0) return;
    if (!Number.isInteger(v) || v < lo || v > hi) errs.push(`${key} must be a whole number ${lo}-${hi}`);
  };
  int('max_exception_hours', 1, MAX_EXCEPTION_HOURS);
  int('poll_interval_seconds', 1, 60);
  return errs;
}

function dedupeById<T extends { id: string }>(items: T[]): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const i of items) if (!seen.has(i.id)) { seen.add(i.id); out.push(i); }
  return out;
}

/**
 * The effective section for a device group: the override's scalar keys
 * replace the base's, `classes` entries overlay the base's, and the allow
 * list and encrypted models are the union (base first). Keys are written in
 * DC_KEYS order so the text (and its SHA-256) is stable.
 */
export function composeDeviceControl(base: DeviceControlPolicy | null, override: DeviceControlPolicy | null): DeviceControlPolicy {
  const b = base ?? {};
  const o = override ?? {};
  const merged: Record<string, unknown> = {};
  for (const k of DC_KEYS) {
    if (k === 'classes') {
      const c = { ...(b.classes ?? {}), ...(o.classes ?? {}) };
      if (Object.keys(c).length) merged.classes = Object.fromEntries(Object.keys(c).sort().map((x) => [x, c[x]]));
    } else if (k === 'allow_list' || k === 'encrypted_models') {
      const l = dedupeById([...((b[k] as any[]) ?? []), ...((o[k] as any[]) ?? [])]);
      if (l.length) merged[k] = l.map((e) => (k === 'allow_list'
        ? (e.note ? { id: e.id, note: e.note } : { id: e.id })
        : (e.name ? { id: e.id, name: e.name } : { id: e.id })));
    } else if ((o as any)[k] !== undefined) merged[k] = (o as any)[k];
    else if ((b as any)[k] !== undefined) merged[k] = (b as any)[k];
  }
  return merged as DeviceControlPolicy;
}

/** The exact section text published, and its SHA-256 (what APPLY_DEVICE_CONTROL names). */
export function sectionText(p: DeviceControlPolicy): string {
  return JSON.stringify(p);
}

export function sectionSha256(text: string): string {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

/** Parse and validate operator input (object or JSON text); throws DeviceControlInputError. */
export function parsePolicyInput(input: unknown): DeviceControlPolicy {
  let v = input;
  if (typeof input === 'string') {
    try { v = JSON.parse(input); } catch { throw new DeviceControlInputError('policy is not valid JSON'); }
  }
  const errs = validateDeviceControlPolicy(v);
  if (errs.length) throw new DeviceControlInputError(errs.slice(0, 10).join('; '));
  return v as DeviceControlPolicy;
}

export function parseScope(v: unknown): string {
  if (v === undefined || v === null || v === '') return '';
  if (typeof v !== 'string' || !GROUP_RE.test(v)) throw new DeviceControlInputError('device_group must be a group name ([A-Za-z0-9._-], at most 64)');
  return v;
}

/** How long a requested exception may last under a composed section (hours). */
export function maxExceptionHours(section: DeviceControlPolicy | null): number {
  const h = section?.max_exception_hours;
  return Number.isInteger(h) && (h as number) >= 1 && (h as number) <= MAX_EXCEPTION_HOURS ? (h as number) : DEFAULT_EXCEPTION_HOURS;
}

/**
 * Server check for ALLOW_DEVICE_TEMPORARILY before signing: expiresAt in the
 * future, within the policy's max_exception_hours and the agent's 7-day cap.
 */
export function checkExceptionExpiry(expiresAt: unknown, nowMs: number, maxHours: number): string | null {
  const n = typeof expiresAt === 'string' && /^\d{10}$/.test(expiresAt) ? Number(expiresAt) : NaN;
  if (!Number.isFinite(n)) return 'expiresAt must be Unix seconds';
  const now = Math.floor(nowMs / 1000);
  if (n <= now + 30) return 'the exception would already have expired';
  if (n - now > Math.min(maxHours * 3600, AGENT_EXCEPTION_CAP_SECONDS) + 60) {
    return `an exception may last at most ${Math.min(maxHours, AGENT_EXCEPTION_CAP_SECONDS / 3600)} hours under this device's policy`;
  }
  return null;
}

export type ReconcileStep =
  | { issue: 'APPLY_DEVICE_CONTROL'; sha: string }
  | { issue: 'REMOVE_DEVICE_CONTROL' }
  | { issue: null; why: string };

const OPEN = new Set(['queued', 'delivered', 'accepted']);
/** Do not re-issue for the same hash more often than this after a failure. */
export const RECONCILE_RETRY_MS = 30 * 60_000;

/**
 * Which command a device needs so that its enforced state follows its
 * target policy's section (DEVICE-CONTROL.md section 3). `last` is the
 * device's newest APPLY_ or REMOVE_DEVICE_CONTROL command.
 */
export function reconcileStep(
  targetSha: string | null,
  last: { type: string; params: Record<string, unknown> | null; status: string; issued_at: Date | string } | null,
  nowMs: number,
  opts: { lastApplySha?: string | null; force?: boolean } = {},
): ReconcileStep {
  const recent = last ? nowMs - new Date(last.issued_at).getTime() < RECONCILE_RETRY_MS : false;
  // Break glass stays in force: after a REMOVE, the same section is not
  // re-applied by the sweep; a newly published section, or an explicit
  // re-apply from the console (force), applies again.
  if (targetSha && !opts.force && last?.type === 'REMOVE_DEVICE_CONTROL' && opts.lastApplySha === targetSha) {
    return { issue: null, why: 'removed (break glass) after this section was applied; re-apply from the console' };
  }
  if (targetSha) {
    if (last?.type === 'APPLY_DEVICE_CONTROL' && last.params?.policySha256 === targetSha) {
      if (OPEN.has(last.status) || last.status === 'succeeded') return { issue: null, why: 'in force' };
      if (recent) return { issue: null, why: `last attempt ${last.status}; retried after 30 minutes` };
    }
    return { issue: 'APPLY_DEVICE_CONTROL', sha: targetSha };
  }
  if (!last || last.type === 'REMOVE_DEVICE_CONTROL') {
    if (last && !OPEN.has(last.status) && last.status !== 'succeeded' && !recent) return { issue: 'REMOVE_DEVICE_CONTROL' };
    return { issue: null, why: 'nothing enforced' };
  }
  return { issue: 'REMOVE_DEVICE_CONTROL' };
}
