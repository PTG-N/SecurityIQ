/**
 * Host firewall policy (decision 14, batch F2; docs/agent/HOST-FIREWALL.md):
 * the server's copy of the agent's `firewall` section rules
 * (agent/securityiq-agent/internal/modules/firewall/config.go), so the
 * editor refuses what the agent would refuse, before anything is signed.
 *
 * Dependency-free (plain TS).
 */
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { checkLocalAbsPath } from '../wire/pathsafe';

export class FirewallInputError extends Error {}

export const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const MAX_GROUPS = 64;
export const MAX_RULES = 512;
const MAX_PORTS = 32;
const MAX_ADDRS = 256;
const MAX_NAME = 128;
const MAX_PATH = 1024;
const MAX_PUBLISHER = 256;
const MAX_SECTION_BYTES = 256 * 1024;

const TOP_KEYS = ['enabled', 'mode', 'default_inbound', 'rollback_window', 'unreachable_grace', 'log_blocked',
  'log_rate_per_second', 'groups', 'rules'];
const GROUP_KEYS = ['id', 'name', 'enabled', 'rules'];
const RULE_KEYS = ['id', 'name', 'enabled', 'direction', 'action', 'protocol', 'local_ports', 'remote_ports',
  'remote_addresses', 'application', 'profiles'];
const APP_KEYS = ['path', 'publisher'];

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function fail(msg: string): never {
  throw new FirewallInputError(msg);
}

function onlyKeys(o: Record<string, unknown>, allowed: string[], where: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(`${where}: unknown key "${k}"`);
}

/** Printable text (no control characters), at most `max` code points. */
function printable(v: unknown, max: number, where: string): string {
  if (v === undefined) return '';
  if (typeof v !== 'string') fail(`${where} must be text`);
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)) fail(`${where} must be printable text`);
  if (Array.from(v).length > max) fail(`${where} is longer than ${max} characters`);
  return v;
}

/** Go time.ParseDuration for the forms an operator writes ("90s", "5m", "1h30m"). */
export function parseDuration(s: string): number | null {
  if (!/^(\d+(\.\d+)?(ms|s|m|h))+$/.test(s)) return null;
  const unit: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 };
  let total = 0;
  for (const m of s.matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)) total += Number(m[1]) * unit[m[2]];
  return total;
}

function ports(v: unknown, where: string, proto: string): void {
  if (v === undefined) return;
  if (!Array.isArray(v)) fail(`${where} must be a list`);
  if (v.length > MAX_PORTS) fail(`${where}: at most ${MAX_PORTS} entries`);
  if (v.length && proto !== 'tcp' && proto !== 'udp') fail(`${where}: ports need protocol tcp or udp`);
  for (const p of v) {
    const s = typeof p === 'number' ? String(p) : typeof p === 'string' ? p.trim() : '';
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(s);
    const a = m ? Number(m[1]) : 0;
    const b = m && m[2] !== undefined ? Number(m[2]) : a;
    if (!m || a < 1 || b > 65535 || b < a) fail(`${where}: port "${String(p)}": want 1-65535 or an a-b range`);
  }
}

function addresses(v: unknown, where: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) fail(`${where} must be a list`);
  if (v.length > MAX_ADDRS) fail(`${where}: at most ${MAX_ADDRS} remote addresses`);
  const out: string[] = [];
  for (const a of v) {
    if (typeof a !== 'string') fail(`${where}: addresses are text`);
    const [ip, bits, extra] = a.split('/');
    const fam = isIP(ip);
    const max = fam === 4 ? 32 : 128;
    if (!fam || extra !== undefined || ip.includes('%') || (bits !== undefined && !/^\d{1,3}$/.test(bits)) || Number(bits ?? max) > max) {
      fail(`${where}: "${a}": want an IP address or CIDR block`);
    }
    if (bits !== undefined && Number(bits) === 0) fail(`${where}: "${a}" covers every address; leave remote_addresses empty for any`);
    out.push(a);
  }
  return out;
}

function rule(r: unknown, where: string, ids: Set<string>): void {
  if (!isObj(r)) fail(`${where} must be an object`);
  onlyKeys(r, RULE_KEYS, where);
  const id = r.id;
  if (typeof id !== 'string' || !ID_RE.test(id)) fail(`${where}: id must match [a-z0-9][a-z0-9._-]{0,63}`);
  if (id === 'default_inbound') fail(`rule "${id}": id is reserved`);
  if (ids.has(id)) fail(`rule "${id}": duplicate id`);
  ids.add(id);
  const w = `rule "${id}"`;
  printable(r.name, MAX_NAME, `${w} name`);
  if (r.enabled !== undefined && typeof r.enabled !== 'boolean') fail(`${w}: enabled must be true or false`);
  if (r.direction !== 'inbound' && r.direction !== 'outbound') fail(`${w}: direction must be inbound or outbound`);
  if (r.action !== 'allow' && r.action !== 'block') fail(`${w}: action must be allow or block`);
  const proto = r.protocol === undefined || r.protocol === '' ? 'any' : r.protocol;
  if (!['any', 'tcp', 'udp', 'icmp', 'icmpv6'].includes(proto as string)) fail(`${w}: protocol must be any, tcp, udp, icmp or icmpv6`);
  ports(r.local_ports, `${w} local_ports`, proto as string);
  ports(r.remote_ports, `${w} remote_ports`, proto as string);
  const addrs = addresses(r.remote_addresses, w);
  if (addrs.length && (proto === 'icmp' || proto === 'icmpv6')) {
    const want = proto === 'icmp' ? 4 : 6;
    if (!addrs.some((a) => isIP(a.split('/')[0]) === want)) fail(`${w}: ${proto} needs at least one address of its family`);
  }
  if (r.application !== undefined) {
    const a = r.application;
    if (!isObj(a)) fail(`${w}: application must be an object`);
    onlyKeys(a, APP_KEYS, `${w} application`);
    if (!a.path && !a.publisher) fail(`${w}: application needs path or publisher`);
    if (a.path !== undefined && a.path !== '') {
      const path = printable(a.path, MAX_PATH, `${w} application.path`);
      const why = checkLocalAbsPath(path);
      if (why) fail(`${w}: application.path: ${why}`);
    }
    if (a.publisher !== undefined && a.publisher !== '') {
      const pub = printable(a.publisher, MAX_PUBLISHER, `${w} application.publisher`);
      if (pub.trim() !== pub) fail(`${w}: application.publisher must not have outer spaces`);
    }
  }
  if (r.profiles !== undefined) {
    if (!Array.isArray(r.profiles)) fail(`${w}: profiles must be a list`);
    for (const p of r.profiles) if (!['domain', 'private', 'public'].includes(p as string)) fail(`${w}: profiles: "${String(p)}" is not domain, private or public`);
  }
}

export interface FirewallSummary {
  enabled: boolean;
  mode: 'enforce' | 'audit';
  default_inbound: 'allow' | 'block';
  groups: number;
  rules: number;
}

/**
 * Validate a `firewall` section document exactly as the agent's
 * parsePolicy does (keys, values, limits). Throws FirewallInputError.
 */
export function validateFirewallDocument(doc: unknown): FirewallSummary {
  if (!isObj(doc)) fail('the firewall policy must be a JSON object');
  onlyKeys(doc, TOP_KEYS, 'firewall policy');
  if (doc.enabled !== undefined && typeof doc.enabled !== 'boolean') fail('enabled must be true or false');
  const mode = doc.mode === undefined || doc.mode === '' ? 'audit' : doc.mode;
  if (mode !== 'enforce' && mode !== 'audit') fail('mode must be enforce or audit');
  const def = doc.default_inbound === undefined || doc.default_inbound === '' ? 'allow' : doc.default_inbound;
  if (def !== 'allow' && def !== 'block') fail('default_inbound must be allow or block');
  const dur = (v: unknown, key: string, defMs: number, lo: number, hi: number): number => {
    if (v === undefined || v === '') return defMs;
    const ms = typeof v === 'string' ? parseDuration(v) : null;
    if (ms === null || ms < lo || ms > hi) fail(`${key} must be a duration from ${lo / 1000}s to ${hi / 1000}s`);
    return ms;
  };
  const window = dur(doc.rollback_window, 'rollback_window', 300_000, 60_000, 3_600_000);
  const grace = dur(doc.unreachable_grace, 'unreachable_grace', 90_000, 30_000, 600_000);
  if (grace >= window) fail('unreachable_grace must be shorter than rollback_window');
  if (doc.log_blocked !== undefined && typeof doc.log_blocked !== 'boolean') fail('log_blocked must be true or false');
  if (doc.log_rate_per_second !== undefined) {
    const n = doc.log_rate_per_second;
    if (typeof n !== 'number' || !Number.isInteger(n) || ((n < 1 || n > 100) && n !== 0)) fail('log_rate_per_second must be 1-100');
  }
  const groups = doc.groups ?? [];
  const rules = doc.rules ?? [];
  if (!Array.isArray(groups) || !Array.isArray(rules)) fail('groups and rules must be lists');
  if (groups.length > MAX_GROUPS) fail(`at most ${MAX_GROUPS} groups`);
  const ids = new Set<string>();
  const groupIds = new Set<string>();
  let total = 0;
  for (const g of groups) {
    if (!isObj(g)) fail('a group must be an object');
    onlyKeys(g, GROUP_KEYS, 'group');
    if (typeof g.id !== 'string' || !ID_RE.test(g.id) || groupIds.has(g.id)) fail(`group id "${String(g.id)}": want a unique [a-z0-9][a-z0-9._-]{0,63}`);
    groupIds.add(g.id);
    printable(g.name, MAX_NAME, `group "${g.id}" name`);
    if (g.enabled !== undefined && typeof g.enabled !== 'boolean') fail(`group "${g.id}": enabled must be true or false`);
    const gr = g.rules ?? [];
    if (!Array.isArray(gr)) fail(`group "${g.id}": rules must be a list`);
    for (const r of gr) {
      if (++total > MAX_RULES) fail(`at most ${MAX_RULES} rules`);
      rule(r, `group "${g.id}" rule`, ids);
    }
  }
  for (const r of rules) {
    if (++total > MAX_RULES) fail(`at most ${MAX_RULES} rules`);
    rule(r, 'rule', ids);
  }
  return { enabled: doc.enabled === true, mode: mode as 'enforce' | 'audit', default_inbound: def as 'allow' | 'block', groups: groups.length, rules: total };
}

/**
 * The exact section text signed into the agent policy, and its SHA-256 (the
 * agent's policy hash and APPLY_FIREWALL_POLICY's policySha256).
 */
export function sectionText(doc: unknown): { text: string; sha256: string } {
  const text = JSON.stringify(doc);
  if (Buffer.byteLength(text, 'utf8') > MAX_SECTION_BYTES) fail(`the firewall policy is larger than ${MAX_SECTION_BYTES} bytes`);
  return { text, sha256: sha256Hex(text) };
}

export function sha256Hex(text: string): string {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

export interface PolicyInput {
  policy_key: string;
  name: string;
  description: string;
  document: Record<string, unknown>;
}

export function parsePolicyInput(body: unknown): PolicyInput {
  if (!isObj(body)) fail('body must be an object');
  const key = body.policy_key;
  if (typeof key !== 'string' || !ID_RE.test(key)) fail('policy_key must match [a-z0-9][a-z0-9._-]{0,63}');
  const name = printable(body.name ?? key, 200, 'name') || key;
  const description = printable(body.description ?? '', 2000, 'description');
  let document = body.document;
  if (typeof document === 'string') {
    try { document = JSON.parse(document); } catch { fail('document is not valid JSON'); }
  }
  validateFirewallDocument(document);
  return { policy_key: key, name, description, document: document as Record<string, unknown> };
}

/** Rollouts reaching more than this many devices need a second person. */
export const SINGLE_PERSON_MAX_DEVICES = 1;

export type RolloutStatus = 'pending_approval' | 'rejected' | 'dispatched';

/** Per-device firewall state from the latest firewall_status event and the expected hash. */
export function deviceFirewallState(row: {
  last_state?: string | null; applied_sha256?: string | null; expected_sha256?: string | null; expected_action?: string | null;
  drift?: string | null;
}): 'in_sync' | 'pending' | 'drift' | 'rolled_back' | 'failed' | 'refused' | 'removed' | 'not_applied' {
  const s = row.last_state ?? '';
  if (s === 'drift' || row.drift) return 'drift';
  if (s === 'rolled_back') return 'rolled_back';
  if (s === 'failed') return 'failed';
  if (s === 'refused') return 'refused';
  if (row.expected_action === 'remove') return s === 'removed' || !s ? 'in_sync' : 'pending';
  if (!row.expected_sha256) return s === 'applied' ? 'in_sync' : (s === 'removed' ? 'removed' : 'not_applied');
  if (s === 'applied' && row.applied_sha256 === row.expected_sha256) return 'in_sync';
  return 'pending';
}
