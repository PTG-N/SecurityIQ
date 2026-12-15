/**
 * Configuration enforcement (decision 14, batch F3; docs/agent/CONFIG-ENFORCEMENT.md):
 * the server's copy of the agent's remediation catalogue, baseline input
 * validation, per-platform canonical items, digests, the dispatch plan and
 * the per-device compliance view. Pure and dependency-free (node:crypto
 * only), so specs cover it without a database.
 *
 * `config-wire.spec.ts` checks CONFIG_CATALOGUE against the catalogue table
 * of docs/agent/CONTRACTS.md, which the agent's TestCatalogueDocumented
 * checks against internal/modules/config/catalogue.go.
 */
import { createHash } from 'node:crypto';
import { ConfigItem, HIGH_IMPACT_REMEDIATIONS, formatConfigItems } from '../wire/catalogue';

export type ConfigPlatform = 'windows' | 'linux' | 'darwin';
export type ConfigMode = ConfigItem['mode'];

export interface ConfigParamSpec { name: string; min: number; max: number; default: number }
export interface ConfigRemediation {
  id: string;
  check_id: string;
  platform: ConfigPlatform;
  impact: 'low' | 'high';
  report_only?: boolean;
  title: string;
  params: ConfigParamSpec[];
}

const P = (name: string, min: number, max: number, d: number): ConfigParamSpec => ({ name, min, max, default: d });
const SYSCTL: Array<[string, string, string]> = [
  ['send_redirects', 'SR', 'net.ipv4.conf.all.send_redirects = 0'], ['accept_redirects', 'AR', 'net.ipv4.conf.all.accept_redirects = 0'],
  ['accept_source_route', 'SRR', 'net.ipv4.conf.all.accept_source_route = 0'], ['tcp_syncookies', 'SYN', 'net.ipv4.tcp_syncookies = 1'],
  ['icmp_echo_ignore_broadcasts', 'ICMPB', 'net.ipv4.icmp_echo_ignore_broadcasts = 1'], ['log_martians', 'MART', 'net.ipv4.conf.all.log_martians = 1'],
  ['kptr_restrict', 'KPTR', 'kernel.kptr_restrict = 1'], ['dmesg_restrict', 'DMESG', 'kernel.dmesg_restrict = 1'],
  ['randomize_va_space', 'ASLR', 'kernel.randomize_va_space = 2'], ['protected_hardlinks', 'HLINK', 'fs.protected_hardlinks = 1'],
  ['protected_symlinks', 'SLINK', 'fs.protected_symlinks = 1'],
];

export const CONFIG_CATALOGUE: ConfigRemediation[] = [
  { id: 'win.firewall.profiles', check_id: 'EP-FW-002', platform: 'windows', impact: 'low', title: 'Firewall on for the Domain, Private and Public profiles', params: [] },
  { id: 'win.smb1.disabled', check_id: 'EP-CFG-W-SMB1', platform: 'windows', impact: 'low', title: 'SMBv1 server disabled', params: [] },
  { id: 'win.lsa.protection', check_id: 'EP-CFG-W-LSA', platform: 'windows', impact: 'high', title: 'LSA protection (RunAsPPL)', params: [] },
  { id: 'win.screen_lock.timeout', check_id: 'EP-CFG-W-LOCK', platform: 'windows', impact: 'low', title: 'Machine inactivity limit', params: [P('seconds', 60, 900, 600)] },
  { id: 'win.defender.realtime', check_id: 'EP-CFG-W-DEFENDER', platform: 'windows', impact: 'low', title: 'Defender real-time protection not disabled by policy', params: [] },
  { id: 'win.rdp.nla', check_id: 'EP-CFG-W-RDPNLA', platform: 'windows', impact: 'high', title: 'Remote Desktop requires NLA', params: [] },
  { id: 'win.guest.disabled', check_id: 'EP-CFG-W-GUEST', platform: 'windows', impact: 'low', title: 'Built-in Guest account disabled', params: [] },
  { id: 'win.account_policy.password', check_id: 'EP-CFG-W-PWD', platform: 'windows', impact: 'low', title: 'Local password policy',
    params: [P('min_length', 8, 14, 12), P('history', 0, 24, 10), P('max_age_days', 0, 365, 0)] },
  { id: 'win.account_policy.lockout', check_id: 'EP-CFG-W-LOCKOUT', platform: 'windows', impact: 'high', title: 'Local account lockout policy',
    params: [P('threshold', 5, 50, 10), P('duration_minutes', 15, 1440, 15), P('window_minutes', 15, 1440, 15)] },
  { id: 'win.audit_policy.baseline', check_id: 'EP-CFG-W-AUDIT', platform: 'windows', impact: 'low', title: 'Audit policy subcategories (success and failure)', params: [] },
  { id: 'win.bitlocker.status', check_id: 'EP-ENC-001-WIN', platform: 'windows', impact: 'low', report_only: true, title: 'BitLocker protection status (report only)', params: [] },
  { id: 'linux.sshd.permit_root_login', check_id: 'EP-CFG-L-SSHROOT', platform: 'linux', impact: 'high', title: 'sshd: PermitRootLogin no', params: [] },
  { id: 'linux.sshd.password_auth', check_id: 'EP-CFG-L-SSHPWD', platform: 'linux', impact: 'high', title: 'sshd: PasswordAuthentication no', params: [] },
  { id: 'linux.unattended_upgrades', check_id: 'EP-CFG-L-AUTOUPD', platform: 'linux', impact: 'low', title: 'Automatic security updates', params: [] },
  { id: 'linux.auditd.enabled', check_id: 'EP-CFG-L-AUDITD', platform: 'linux', impact: 'low', title: 'auditd enabled and running', params: [] },
  ...SYSCTL.map(([n, c, v]): ConfigRemediation => ({ id: `linux.sysctl.${n}`, check_id: `EP-CFG-L-SYSCTL-${c}`, platform: 'linux', impact: 'low', title: v, params: [] })),
  { id: 'mac.firewall.enabled', check_id: 'EP-FW-002', platform: 'darwin', impact: 'low', title: 'Application firewall on', params: [] },
  { id: 'mac.gatekeeper.enabled', check_id: 'EP-CFG-M-GATEKEEPER', platform: 'darwin', impact: 'low', title: 'Gatekeeper on', params: [] },
  { id: 'mac.auto_updates', check_id: 'EP-CFG-M-AUTOUPD', platform: 'darwin', impact: 'low', title: 'Automatic macOS updates', params: [] },
  { id: 'mac.screen_lock', check_id: 'EP-LOCK-006', platform: 'darwin', impact: 'low', report_only: true, title: 'Screen lock (report only: needs a configuration profile)', params: [] },
];

const BY_ID = new Map(CONFIG_CATALOGUE.map((r) => [r.id, r]));
export const lookupRemediation = (id: string): ConfigRemediation | undefined => BY_ID.get(id);

export class ConfigInputError extends Error {}

export const KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MODES: ConfigMode[] = ['audit', 'enforce_once', 'enforce_continuous'];
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Server-side bounds, the agent's (catalogue.go resolve + Validate). */
export function validateItem(raw: unknown): ConfigItem {
  if (!isObj(raw)) throw new ConfigInputError('each item must be an object {id, mode, params}');
  const rem = lookupRemediation(String(raw.id ?? ''));
  if (!rem) throw new ConfigInputError(`unknown remediation '${String(raw.id ?? '').slice(0, 64)}'`);
  const mode = String(raw.mode ?? '') as ConfigMode;
  if (!MODES.includes(mode)) throw new ConfigInputError(`${rem.id}: mode must be audit, enforce_once or enforce_continuous`);
  if (rem.report_only && mode !== 'audit') throw new ConfigInputError(`${rem.id} is report-only; mode must be audit`);
  const given = raw.params === undefined || raw.params === null ? {} : raw.params;
  if (!isObj(given)) throw new ConfigInputError(`${rem.id}: params must be an object`);
  const params: Record<string, number> = {};
  for (const ps of rem.params) {
    const v = given[ps.name] === undefined || given[ps.name] === '' ? ps.default : Number(given[ps.name]);
    if (!Number.isInteger(v) || v < ps.min || v > ps.max) throw new ConfigInputError(`${rem.id}: ${ps.name} must be an integer ${ps.min}-${ps.max}`);
    params[ps.name] = v;
  }
  for (const k of Object.keys(given)) {
    if (!rem.params.some((ps) => ps.name === k)) throw new ConfigInputError(`${rem.id}: undeclared parameter '${k.slice(0, 32)}'`);
  }
  if (rem.id === 'win.account_policy.lockout' && params.window_minutes > params.duration_minutes) {
    throw new ConfigInputError(`${rem.id}: window_minutes may not exceed duration_minutes`);
  }
  if (rem.id === 'win.account_policy.password' && params.max_age_days > 0 && params.max_age_days < 30) {
    throw new ConfigInputError(`${rem.id}: max_age_days must be 0 (never) or 30-365`);
  }
  return { id: rem.id, mode, params };
}

export interface BaselineInput { baseline_key: string; name: string; description: string; items: ConfigItem[] }

export function parseBaselineInput(body: unknown): BaselineInput {
  if (!isObj(body)) throw new ConfigInputError('body must be an object');
  const key = String(body.baseline_key ?? '');
  if (!KEY_RE.test(key)) throw new ConfigInputError('baseline_key must match [a-z0-9][a-z0-9._-]{0,63}');
  const name = String(body.name ?? key).trim().slice(0, 200) || key;
  const description = String(body.description ?? '').slice(0, 2000);
  if (!Array.isArray(body.items) || body.items.length === 0) throw new ConfigInputError('items must be a non-empty list');
  if (body.items.length > 64 * 3) throw new ConfigInputError('too many items');
  const items = body.items.map(validateItem);
  const seen = new Set<string>();
  for (const i of items) {
    if (seen.has(i.id)) throw new ConfigInputError(`${i.id} appears twice`);
    seen.add(i.id);
  }
  for (const p of ['windows', 'linux', 'darwin'] as ConfigPlatform[]) {
    const s = itemsFor(items, p);
    if (s.length > 64) throw new ConfigInputError(`more than 64 ${p} items`);
    if (Buffer.byteLength(formatConfigItems(s)) > 4096) throw new ConfigInputError(`${p} items exceed 4096 bytes`);
  }
  return { baseline_key: key, name, description, items };
}

/** The items of one platform, sorted (what the device's command carries). */
export function itemsFor(items: ConfigItem[], platform: string): ConfigItem[] {
  return items.filter((i) => lookupRemediation(i.id)?.platform === platform)
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/** SHA-256 over the canonical items of every platform. */
export function baselineDigest(items: ConfigItem[]): string {
  const all = (['darwin', 'linux', 'windows'] as const).map((p) => `${p}:${formatConfigItems(itemsFor(items, p))}`).join('\n');
  return createHash('sha256').update(all).digest('hex');
}

export const hasHighImpact = (items: ConfigItem[]) => items.some((i) => i.mode !== 'audit' && HIGH_IMPACT_REMEDIATIONS.includes(i.id));

/** Default large-rollout threshold (CONFIG_ROLLOUT_APPROVAL_THRESHOLD). */
export const DEFAULT_ROLLOUT_THRESHOLD = 25;

export function rolloutThreshold(env: Record<string, string | undefined>): number {
  const n = Number(env.CONFIG_ROLLOUT_APPROVAL_THRESHOLD ?? DEFAULT_ROLLOUT_THRESHOLD);
  return Number.isInteger(n) && n >= 1 && n <= 100000 ? n : DEFAULT_ROLLOUT_THRESHOLD;
}

export interface AssignmentState {
  device_count: number;
  approved_digest: string | null;
  digest: string;
  threshold: number;
}

/** A large rollout needs a second person's approval of THIS digest. */
export function assignmentApproval(a: AssignmentState): 'not_required' | 'approved' | 'pending_approval' {
  if (a.device_count <= a.threshold) return 'not_required';
  return a.approved_digest === a.digest ? 'approved' : 'pending_approval';
}

// ── dispatch plan ─────────────────────────────────────────────────────────

export interface CommandRow { id: string; items: string; status: string; issued_at: string | Date }
export interface DriftRow { occurred_at: string | Date; remediation_id: string; mode: string; reapplied: boolean }

export type Plan =
  | { action: 'none'; reason: string }
  | { action: 'issue'; items: string; reason: string }
  | { action: 'needs_approval'; items: string; reason: string };

const OPEN = ['queued', 'delivered', 'accepted'];
const ms = (d: string | Date) => new Date(d).getTime();
export const REDISPATCH_MS = 15 * 60_000;

/**
 * What to send one device (CONFIG-ENFORCEMENT.md 6.3). `commands` are its
 * APPLY_CONFIG_BASELINE rows, newest first; `drifts` its config_drift
 * events with reapplied=false, newest first.
 */
export function planDevice(desired: ConfigItem[], commands: CommandRow[], drifts: DriftRow[], now = Date.now()): Plan {
  if (!desired.length) return { action: 'none', reason: 'no items for this platform' };
  const items = formatConfigItems(desired);
  const same = commands.filter((c) => c.items === items);
  const open = same.find((c) => OPEN.includes(c.status));
  if (open) return { action: 'none', reason: `command ${open.id} is ${open.status}` };
  const last = same[0];
  const high = hasHighImpact(desired);
  const issue = (reason: string): Plan => (high ? { action: 'needs_approval', items, reason } : { action: 'issue', items, reason });
  if (!last) return issue('baseline not yet sent to this device');
  const age = now - ms(last.issued_at);
  if (last.status !== 'succeeded') {
    return age > REDISPATCH_MS ? issue(`last command ${last.status}; retrying`) : { action: 'none', reason: `last command ${last.status} ${Math.round(age / 1000)}s ago` };
  }
  const continuous = new Set(desired.filter((i) => i.mode === 'enforce_continuous').map((i) => i.id));
  const unhandled = drifts.find((d) => !d.reapplied && continuous.has(d.remediation_id) && ms(d.occurred_at) > ms(last.issued_at));
  if (unhandled && age > REDISPATCH_MS) return issue(`drift on ${unhandled.remediation_id} was not re-applied by the agent`);
  return { action: 'none', reason: 'baseline in force' };
}

// ── compliance ────────────────────────────────────────────────────────────

export interface ChangeRow {
  occurred_at: string | Date; remediation_id: string; outcome: string; post_check: string | null; reason: string | null; trigger: string | null;
}
export interface DriftEventRow extends DriftRow { outcome: string | null; reason: string | null }

export type ItemStatus = 'compliant' | 'drifted' | 'failed' | 'audit_fail' | 'not_applicable' | 'unsupported' | 'pending';

/**
 * One item's status on one device. Compliant ONLY when the agent's
 * post-check passed (outcome applied/compliant/audit_pass with post_check
 * "pass") and no later drift is unresolved: never on "command sent".
 */
export function itemStatus(change: ChangeRow | undefined, drift: DriftEventRow | undefined): ItemStatus {
  if (!change) return 'pending';
  const later = drift && ms(drift.occurred_at) > ms(change.occurred_at);
  if (later && !(drift!.reapplied && drift!.outcome === 'applied')) return 'drifted';
  switch (change.outcome) {
    case 'applied': case 'compliant': case 'audit_pass':
      return change.post_check === 'pass' ? 'compliant' : 'failed';
    case 'audit_fail': return 'audit_fail';
    case 'not_applicable': return 'not_applicable';
    case 'unsupported': return 'unsupported';
    case 'reverted': case 'nothing_to_revert': return 'pending';
    default: return 'failed';
  }
}

export function compliancePercent(statuses: ItemStatus[]): number | null {
  const counted = statuses.filter((s) => s !== 'not_applicable' && s !== 'unsupported');
  if (!counted.length) return null;
  return Math.round((100 * counted.filter((s) => s === 'compliant').length) / counted.length);
}
