/**
 * Perimeter and data protection (decision 15, docs/agent/scope/netdata.md):
 * dependency-free validation and composition. Everything here is typed,
 * bounded data that ends up in a signed agent policy section; nothing is
 * executed.
 */
import { isIP } from 'node:net';
import { createHash } from 'node:crypto';
import { FirewallInputError, validateFirewallDocument } from '../agent-control/firewall/firewall-wire';

export class PerimeterInputError extends Error {}
const fail = (m: string): never => { throw new PerimeterInputError(m); };
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

export const KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const LABEL_RE = /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const CATEGORY_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const MAX_HOST_RULES = 100000;
export const MAX_FW_RULES = 512;

export type Surface = 'web' | 'dns';
export type HostRuleKind = 'domain' | 'url' | 'category';

export interface HostRuleInput {
  rule_key: string; kind: HostRuleKind; value: string; action: 'allow' | 'block'; enabled: boolean; note: string;
}

/** Lower-case, no trailing dot; a leading "*." means the same as the bare domain (it covers subdomains). */
export function normDomain(raw: unknown): string {
  if (typeof raw !== 'string') return fail('domain must be text');
  const d = (raw as string).trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
  if (!d || d.length > 253 || !d.includes('.') || !d.split('.').every((l) => LABEL_RE.test(l)) || isIP(d)) {
    fail(`"${raw}" is not a domain name`);
  }
  return d;
}

/**
 * A URL rule is enforced on its host: without TLS interception (decision 14)
 * neither the device nor the gateway sees the path, so a URL with a path,
 * query or credentials is refused rather than over-blocking the host.
 */
export function urlHost(raw: unknown): string {
  if (typeof raw !== 'string' || raw.length > 2048) return fail('url must be text of at most 2048 characters');
  let u: URL;
  try { u = new URL(raw as string); } catch { return fail(`"${raw}" is not a URL`); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') fail('url must be http:// or https://');
  if (u.username || u.password) fail('url must not carry credentials');
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) {
    fail('URL paths and queries cannot be enforced without TLS interception (decision 14: none); give the host only, e.g. https://files.example.com/');
  }
  return normDomain(u.hostname);
}

export function parseHostRule(surface: Surface, body: unknown, keyFromPath?: string): HostRuleInput {
  if (!isObj(body)) fail('body must be an object');
  const b = body as Record<string, any>;
  const key = keyFromPath ?? b.rule_key ?? b.id;
  if (typeof key !== 'string' || !KEY_RE.test(key)) fail('rule_key must match [a-z0-9][a-z0-9._-]{0,63}');
  const kinds: HostRuleKind[] = surface === 'web' ? ['domain', 'url', 'category'] : ['domain', 'category'];
  const kind = (b.kind ?? 'domain') as HostRuleKind;
  if (!kinds.includes(kind)) fail(`kind must be ${kinds.join(', ')}`);
  if (b.action !== 'allow' && b.action !== 'block') fail('action must be allow or block');
  let value: string;
  if (kind === 'domain') value = normDomain(b.value ?? b.domain);
  else if (kind === 'url') value = urlHost(b.value ?? b.url);
  else {
    value = String(b.value ?? b.category ?? '').trim();
    if (!CATEGORY_RE.test(value)) fail('category must match [a-z0-9][a-z0-9_-]{0,63}');
    if (b.action === 'allow') fail('a category can only be blocked; allow a domain instead');
  }
  const note = typeof b.note === 'string' ? b.note.trim().slice(0, 500) : '';
  return { rule_key: key as string, kind, value, action: b.action, enabled: b.enabled !== false, note };
}

export interface HostRuleRow { rule_key: string; surface: Surface; kind: HostRuleKind; value: string; action: 'allow' | 'block'; enabled: boolean }

/** The webfilter lists the enabled rules of both surfaces compile into (one list on the device serves DNS and SNI). */
export function compileWebfilterLists(rows: HostRuleRow[]) {
  const block = new Set<string>();
  const allow = new Set<string>();
  const cats = new Set<string>();
  for (const r of rows) {
    if (!r.enabled) continue;
    if (r.kind === 'category') { if (r.action === 'block') cats.add(r.value); continue; }
    (r.action === 'allow' ? allow : block).add(r.value);
  }
  return { block_domains: [...block].sort(), allow_domains: [...allow].sort(), blocked_categories: [...cats].sort() };
}

const UPSTREAM_RE = /^(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/;

/**
 * Merge the compiled lists into the group's current `webfilter` section;
 * every other key is kept. The agent refuses an enabled section without
 * upstreams, so this does too (fail closed: never guess resolvers).
 */
export function mergeWebfilterSection(current: unknown, lists: ReturnType<typeof compileWebfilterLists>, upstreams?: unknown) {
  let base: Record<string, unknown> = {};
  if (typeof current === 'string' && current.trim()) {
    try { base = JSON.parse(current); } catch { fail('the current webfilter section is not JSON'); }
  } else if (isObj(current)) base = { ...current };
  if (upstreams !== undefined) {
    if (!Array.isArray(upstreams) || upstreams.length < 1 || upstreams.length > 8) fail('upstreams: 1-8 IP addresses with an optional :port');
    for (const u of upstreams as unknown[]) {
      const m = typeof u === 'string' ? UPSTREAM_RE.exec(u.trim()) : null;
      const host = m ? m[1].replace(/^\[|\]$/g, '') : '';
      if (!m || !isIP(host) || (m[2] && (Number(m[2]) < 1 || Number(m[2]) > 65535))) fail(`upstreams: "${String(u)}" is not an IP address with an optional :port`);
    }
    base.upstreams = (upstreams as string[]).map((u) => u.trim());
  }
  base.enabled = true;
  if (!Array.isArray(base.upstreams) || base.upstreams.length === 0) {
    fail('the group has no webfilter upstreams yet: give upstreams (the resolvers the filter forwards to)');
  }
  base.block_domains = lists.block_domains;
  base.allow_domains = lists.allow_domains;
  base.blocked_categories = lists.blocked_categories;
  return base;
}

/**
 * The effective block list as a DNS response-policy zone (RPZ). Blocks are
 * `CNAME .` (NXDOMAIN), allows `CNAME rpz-passthru.`; each name also covers
 * its subdomains, as on the agent. Categories are not expanded.
 */
export function rpzZone(rows: HostRuleRow[], serial: number, origin = 'rpz.securityiq.local'): string {
  const lists = compileWebfilterLists(rows);
  const lines = [
    `; SecurityIQ effective DNS block list (decision 15). Generated ${new Date(serial * 1000).toISOString()}.`,
    '; The SecurityIQ agent enforces these on the device; this zone is an export for other resolvers.',
    `$ORIGIN ${origin}.`,
    '$TTL 60',
    `@ IN SOA localhost. hostmaster.localhost. ${serial} 3600 600 86400 60`,
    '@ IN NS localhost.',
  ];
  for (const d of lists.allow_domains) lines.push(`${d} CNAME rpz-passthru.`, `*.${d} CNAME rpz-passthru.`);
  for (const d of lists.block_domains) {
    if (lists.allow_domains.includes(d)) continue;
    lines.push(`${d} CNAME .`, `*.${d} CNAME .`);
  }
  for (const c of lists.blocked_categories) lines.push(`; category ${c}: blocked on the agent from the signed category list, not expanded here`);
  return `${lines.join('\n')}\n`;
}

// ── ACL decision (mirrors accesspolicy.Decide and the webfilter lists) ─────

export interface AclRequest { host: string; port: number; device_id?: string; user?: string; device_group?: string }

export function parseAclRequest(body: unknown): AclRequest {
  if (!isObj(body)) fail('body must be an object');
  const b = body as Record<string, any>;
  let host = typeof b.host === 'string' ? b.host.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '') : '';
  if (!host && typeof b.url === 'string') {
    try { const u = new URL(b.url); host = u.hostname.replace(/^\[|\]$/g, ''); if (!b.port) b.port = u.port || (u.protocol === 'http:' ? 80 : 443); } catch { /* below */ }
  }
  if (!host || host.length > 253 || (!isIP(host) && !host.split('.').every((l: string) => LABEL_RE.test(l)))) fail('host must be a host name or IP address');
  const port = b.port === undefined ? 443 : Number(b.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail('port must be 1-65535');
  const out: AclRequest = { host, port };
  if (b.device_id !== undefined) {
    if (typeof b.device_id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(b.device_id)) fail('device_id is not a device id');
    out.device_id = b.device_id;
  }
  if (b.user !== undefined) {
    if (typeof b.user !== 'string' || !/^[^\s\x00-\x1f]{1,256}$/.test(b.user)) fail('user is not a user name');
    out.user = b.user;
  }
  if (b.device_group !== undefined) {
    if (typeof b.device_group !== 'string' || !KEY_RE.test(b.device_group)) fail('device_group is not a group');
    out.device_group = b.device_group;
  }
  return out;
}

/** Does `host` fall under `domain` (equal or a subdomain)? */
export function underDomain(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`);
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [net, bitsS] = cidr.split('/');
  const fam = isIP(ip);
  if (!fam || fam !== isIP(net)) return false;
  const toBig = (a: string): bigint => {
    if (fam === 4) return a.split('.').reduce((n, o) => (n << 8n) + BigInt(Number(o)), 0n);
    const parts = a.split('::');
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
    const full = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
    return full.reduce((n, h) => (n << 16n) + BigInt(parseInt(h || '0', 16)), 0n);
  };
  const width = fam === 4 ? 32 : 128;
  const bits = bitsS === undefined ? width : Number(bitsS);
  const shift = BigInt(width - bits);
  return (toBig(ip) >> shift) === (toBig(net) >> shift);
}

/** accesspolicy Matcher.Matches: names match names, IPs match IPs and CIDRs. */
export function appMatches(app: { hosts: string[]; ports: string[] }, host: string, port: number): boolean {
  const portOk = app.ports.some((p) => {
    const [a, b] = String(p).split('-').map(Number);
    return port >= a && port <= (b ?? a);
  });
  if (!portOk) return false;
  const ip = isIP(host) !== 0;
  return app.hosts.some((h0) => {
    const h = h0.trim().toLowerCase().replace(/\.$/, '');
    const pIsIP = h.includes('/') || isIP(h.replace(/^\[|\]$/g, '')) !== 0;
    if (ip !== pIsIP) return false;
    if (ip) return ipInCidr(host, h.replace(/^\[|\]$/g, ''));
    if (h.startsWith('*.')) return host.endsWith(h.slice(1)) && host.length > h.length - 1;
    return host === h;
  });
}

export interface AclApp { app_key: string; name: string; hosts: string[]; ports: string[]; gateways: string[] }
export interface AclRule {
  rule_key: string; app_key: string; priority: number; action: string; device_groups: string[]; users: string[];
  require: { max_state_age_seconds?: number; healthy_agent?: boolean; posture_pass?: boolean } | null;
}
export interface AclDevice {
  device_id: string; group: string; users: string[]; isolated: boolean; state_at: number; agent_healthy: boolean;
  posture_critical_failures: number; posture_at: number;
}

export interface AclDecision {
  decision: 'allow' | 'deny'; reason: string; source: 'web_rule' | 'access_policy' | 'none';
  rule_id?: string; app_id?: string; matched_domain?: string; evaluated_at: string; note?: string;
}

const short = (u: string) => u.replace(/^.*\\/, '').replace(/@.*$/, '');
const fold = (list: string[], v: string) => !!v && list.some((x) => x.toLowerCase() === v.toLowerCase());

/**
 * The decision a SecurityIQ gateway or the device's filter would take:
 * 1. web rules (allow wins over block, as on the agent; categories are not
 *    evaluated here because the category list is a signed artefact on the
 *    devices);
 * 2. the private-access catalogue and rules exactly as accesspolicy.Decide
 *    (first failing check wins, no matching rule is a deny).
 * A host that is no private app and no web rule blocks is allowed (direct).
 */
export function decideAcl(req: AclRequest, webRows: HostRuleRow[], apps: AclApp[], rules: AclRule[], dev: AclDevice | null, now: Date): AclDecision {
  const at = now.toISOString();
  if (!isIP(req.host)) {
    const lists = compileWebfilterLists(webRows);
    const allow = lists.allow_domains.find((d) => underDomain(req.host, d));
    const block = lists.block_domains.find((d) => underDomain(req.host, d));
    if (block && !allow) {
      const r = webRows.find((x) => x.enabled && x.kind !== 'category' && x.action === 'block' && x.value === block);
      return { decision: 'deny', reason: 'block_list', source: 'web_rule', rule_id: r?.rule_key, matched_domain: block, evaluated_at: at };
    }
  }
  const app = apps.find((a) => appMatches(a, req.host, req.port));
  if (!app) {
    return { decision: 'allow', reason: 'not_an_app', source: 'none', evaluated_at: at,
      note: 'Not a private app and not blocked by a web rule: the device connects directly (category lists are applied on the device).' };
  }
  const base = { source: 'access_policy' as const, app_id: app.app_key, evaluated_at: at };
  const subject: AclDevice | null = dev ?? (req.device_group || req.user
    ? { device_id: '', group: req.device_group ?? '', users: req.user ? [req.user] : [], isolated: false, state_at: 0, agent_healthy: false,
        posture_critical_failures: 0, posture_at: 0 }
    : null);
  if (!subject) return { ...base, decision: 'deny', reason: 'unknown_device' };
  if (dev && req.device_group) subject.group = req.device_group;
  if (req.user) subject.users = [req.user];
  return { ...base, ...decideRules(app.app_key, rules, subject, now) };
}

/** accesspolicy.Decide after the app is found: isolation, then rules by priority. */
export function decideRules(appKey: string, rules: AclRule[], subject: AclDevice, now: Date): { decision: 'allow' | 'deny'; reason: string; rule_id?: string } {
  if (subject.isolated) return { decision: 'deny', reason: 'device_isolated' };
  const own = rules.filter((r) => r.app_key === appKey)
    .sort((a, b) => a.priority - b.priority || (a.rule_key < b.rule_key ? -1 : 1));
  const nowS = Math.floor(now.getTime() / 1000);
  for (const r of own) {
    if (r.device_groups?.length && !fold(r.device_groups, subject.group)) continue;
    if (r.users?.length && !subject.users.some((u) => fold(r.users, u) || fold(r.users, short(u)))) continue;
    if (r.action === 'deny') return { decision: 'deny', reason: 'rule_deny', rule_id: r.rule_key };
    const req2 = r.require ?? {};
    const maxAge = req2.max_state_age_seconds && req2.max_state_age_seconds > 0 ? req2.max_state_age_seconds : 300;
    if (subject.state_at <= 0 || nowS - subject.state_at > maxAge) return { decision: 'deny', reason: 'posture_stale', rule_id: r.rule_key };
    if (req2.healthy_agent && !subject.agent_healthy) return { decision: 'deny', reason: 'agent_unhealthy', rule_id: r.rule_key };
    if (req2.posture_pass) {
      if (subject.posture_at <= 0 || nowS - subject.posture_at > 7 * 86400) return { decision: 'deny', reason: 'posture_stale', rule_id: r.rule_key };
      if (subject.posture_critical_failures > 0) return { decision: 'deny', reason: 'posture_failed', rule_id: r.rule_key };
    }
    return { decision: 'allow', reason: 'allowed', rule_id: r.rule_key };
  }
  return { decision: 'deny', reason: 'no_matching_rule' };
}

// ── Network security: host-firewall rules ──────────────────────────────────

const FW_RULE_KEYS = ['rule_key', 'id', 'name', 'position', 'direction', 'action', 'protocol', 'local_ports', 'remote_ports',
  'remote_addresses', 'enabled', 'note'];

export interface FwRuleInput {
  rule_key: string; name: string; position: number; direction: 'inbound' | 'outbound'; action: 'allow' | 'block';
  protocol: string; local_ports: string[]; remote_ports: string[]; remote_addresses: string[]; enabled: boolean; note: string;
}

/** Validate one rule with the host-firewall validator (the agent's own rules and limits). */
export function parseFwRule(body: unknown, keyFromPath?: string): FwRuleInput {
  if (!isObj(body)) fail('body must be an object');
  const b = body as Record<string, any>;
  for (const k of Object.keys(b)) if (!FW_RULE_KEYS.includes(k)) fail(`unknown key "${k}" (programs and scripts cannot be expressed)`);
  const key = keyFromPath ?? b.rule_key ?? b.id;
  if (typeof key !== 'string' || !KEY_RE.test(key) || key === 'default_inbound') fail('rule_key must match [a-z0-9][a-z0-9._-]{0,63} (default_inbound is reserved)');
  const position = b.position === undefined ? 1000 : Number(b.position);
  if (!Number.isInteger(position) || position < 0 || position > 100000) fail('position must be an integer 0-100000');
  const strs = (v: unknown) => (v === undefined ? [] : Array.isArray(v) ? v.map((x) => String(x).trim()) : fail('ports and addresses are lists'));
  const r: FwRuleInput = {
    rule_key: key as string, name: typeof b.name === 'string' ? b.name.trim() : '', position,
    direction: b.direction, action: b.action, protocol: b.protocol ?? 'any',
    local_ports: strs(b.local_ports) as string[], remote_ports: strs(b.remote_ports) as string[],
    remote_addresses: strs(b.remote_addresses) as string[], enabled: b.enabled !== false,
    note: typeof b.note === 'string' ? b.note.trim().slice(0, 500) : '',
  };
  try {
    validateFirewallDocument({ rules: [sectionRule(r)] });
  } catch (e) {
    if (e instanceof FirewallInputError) fail(e.message);
    throw e;
  }
  return r;
}

export function sectionRule(r: FwRuleInput): Record<string, unknown> {
  const out: Record<string, unknown> = { id: r.rule_key, direction: r.direction, action: r.action };
  if (r.name) out.name = r.name;
  if (r.enabled === false) out.enabled = false;
  if (r.protocol && r.protocol !== 'any') out.protocol = r.protocol;
  if (r.local_ports?.length) out.local_ports = r.local_ports;
  if (r.remote_ports?.length) out.remote_ports = r.remote_ports;
  if (r.remote_addresses?.length) out.remote_addresses = r.remote_addresses;
  return out;
}

export interface ComposeOptions { mode: 'audit' | 'enforce'; default_inbound: 'allow' | 'block' }

export function parseComposeOptions(q: Record<string, unknown>): ComposeOptions {
  const mode = q.mode === undefined || q.mode === '' ? 'audit' : q.mode;
  if (mode !== 'audit' && mode !== 'enforce') fail('mode must be audit or enforce');
  const def = q.default_inbound === undefined || q.default_inbound === '' ? 'allow' : q.default_inbound;
  if (def !== 'allow' && def !== 'block') fail('default_inbound must be allow or block');
  return { mode, default_inbound: def } as ComposeOptions;
}

/** The `firewall` section the ordered rules compose (validated as the agent validates it). */
export function composeFirewall(rows: FwRuleInput[], opts: ComposeOptions) {
  if (rows.length > MAX_FW_RULES) fail(`at most ${MAX_FW_RULES} rules`);
  const ordered = [...rows].sort((a, b) => a.position - b.position || (a.rule_key < b.rule_key ? -1 : 1));
  const document = { enabled: true, mode: opts.mode, default_inbound: opts.default_inbound, rules: ordered.map(sectionRule) };
  let summary;
  try { summary = validateFirewallDocument(document); } catch (e) {
    if (e instanceof FirewallInputError) fail(e.message);
    throw e;
  }
  const text = JSON.stringify(document);
  return { document, text, sha256: createHash('sha256').update(text).digest('hex'), summary };
}

// ── DLP settings and section ───────────────────────────────────────────────

export interface DlpSettings {
  enabled: boolean; watched_folders: string[]; extensions: string[]; max_file_bytes: number; max_files_per_minute: number;
  removable_enabled: boolean; removable_action: 'audit' | 'block';
}

export const DEFAULT_DLP_SETTINGS: DlpSettings = {
  enabled: false, watched_folders: [], extensions: [], max_file_bytes: 10 << 20, max_files_per_minute: 120,
  removable_enabled: true, removable_action: 'audit',
};

/** pathsafe.LocalAbs (CONTRACTS.md "Path safety for policy paths"). */
export function checkLocalAbs(p: string): string | null {
  if (!p || p.length > 1024) return 'must be 1-1024 characters';
  if (/[\x00-\x1f]/.test(p)) return 'control characters';
  const slashed = p.replace(/\\/g, '/');
  if (slashed.startsWith('//') || /^\/(\?\?|GLOBAL\?\?)\//i.test(slashed)) return 'network, device and namespace paths are refused';
  if (!(slashed.startsWith('/') || /^[A-Za-z]:\//.test(slashed))) return 'must be absolute';
  if (slashed.split('/').includes('..')) return '".." is refused';
  return null;
}

export function parseDlpSettings(body: unknown, current: DlpSettings = DEFAULT_DLP_SETTINGS): DlpSettings {
  if (!isObj(body)) fail('body must be an object');
  const b = body as Record<string, any>;
  const out = { ...current };
  if (b.enabled !== undefined) { if (typeof b.enabled !== 'boolean') fail('enabled must be true or false'); out.enabled = b.enabled; }
  if (b.watched_folders !== undefined) {
    if (!Array.isArray(b.watched_folders) || b.watched_folders.length > 32) fail('watched_folders: at most 32');
    out.watched_folders = b.watched_folders.map((p: unknown) => {
      const s = typeof p === 'string' ? p.trim() : '';
      const why = checkLocalAbs(s);
      if (why) fail(`watched_folders: "${String(p)}" ${why}`);
      return s;
    });
  }
  if (b.extensions !== undefined) {
    if (!Array.isArray(b.extensions) || b.extensions.length > 64) fail('extensions: at most 64');
    out.extensions = b.extensions.map((e: unknown) => {
      const s = typeof e === 'string' ? e.trim().toLowerCase().replace(/^\./, '') : '';
      if (!/^[a-z0-9]{1,10}$/.test(s)) fail(`extensions: "${String(e)}" is not an extension`);
      return s;
    });
  }
  if (b.max_file_bytes !== undefined) {
    const n = Number(b.max_file_bytes);
    if (!Number.isInteger(n) || n < 1024 || n > 50 << 20) fail('max_file_bytes must be 1024-52428800');
    out.max_file_bytes = n;
  }
  if (b.max_files_per_minute !== undefined) {
    const n = Number(b.max_files_per_minute);
    if (!Number.isInteger(n) || n < 1 || n > 1200) fail('max_files_per_minute must be 1-1200');
    out.max_files_per_minute = n;
  }
  const rm = isObj(b.removable_media) ? b.removable_media : b;
  if (rm.removable_enabled !== undefined || (isObj(b.removable_media) && rm.enabled !== undefined)) {
    const v = isObj(b.removable_media) ? rm.enabled : rm.removable_enabled;
    if (typeof v !== 'boolean') fail('removable_media.enabled must be true or false');
    out.removable_enabled = v;
  }
  const act = isObj(b.removable_media) ? rm.action : b.removable_action;
  if (act !== undefined) {
    if (act !== 'audit' && act !== 'block') fail('removable_media.action must be audit or block');
    out.removable_action = act;
  }
  return out;
}

/** The agent `dlp` section (CONTRACTS.md "### `dlp`"). */
export function composeDlpSection(s: DlpSettings, detectors: Record<string, unknown>[]) {
  const section: Record<string, unknown> = {
    enabled: s.enabled, detectors, watched_folders: s.watched_folders,
    max_file_bytes: s.max_file_bytes, max_files_per_minute: s.max_files_per_minute,
    removable_media: { enabled: s.removable_enabled, action: s.removable_action },
  };
  if (s.extensions.length) section.extensions = s.extensions;
  const text = JSON.stringify(section);
  return { section, text, sha256: createHash('sha256').update(text).digest('hex') };
}

// ── netdetect section (CONTRACTS.md "### `netdetect`") ─────────────────────

const ND_KEYS: Record<string, string[] | null> = {
  enabled: null, cooldown: null, ignore_destinations: null,
  port_scan: ['enabled', 'window', 'distinct_ports', 'distinct_hosts'],
  beaconing: ['enabled', 'min_connections', 'max_jitter_pct', 'min_interval', 'max_interval'],
  indicators: ['ips', 'domains'],
  unusual_ports: ['enabled', 'ports'],
};

function durationSeconds(v: unknown, what: string, lo: number, hi: number): number {
  const m = typeof v === 'string' ? /^(\d+)(s|m|h)$/.exec(v) : null;
  if (!m) fail(`${what} must be a duration like "60s", "10m" or "1h"`);
  const s = Number(m![1]) * (m![2] === 's' ? 1 : m![2] === 'm' ? 60 : 3600);
  if (s < lo || s > hi) fail(`${what} must be ${lo}s-${hi}s`);
  return s;
}

function ipOrCidr(v: unknown, what: string): string {
  const s = typeof v === 'string' ? v.trim() : '';
  const [ip, bits, extra] = s.split('/');
  const fam = isIP(ip);
  if (!fam || extra !== undefined || ip.includes('%') || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) === 0 || Number(bits) > (fam === 4 ? 32 : 128)))) {
    fail(`${what}: "${String(v)}" is not an IP address or CIDR block (/0 refused)`);
  }
  return s;
}

/**
 * Validate a `netdetect` section as the agent does (unknown keys refused,
 * same bounds); returns it unchanged so its text is what the agent reads.
 */
export function validateNetdetectSection(doc: unknown): Record<string, unknown> {
  if (!isObj(doc)) fail('the netdetect section must be an object');
  const d = doc as Record<string, any>;
  for (const [k, v] of Object.entries(d)) {
    if (!(k in ND_KEYS)) fail(`netdetect: unknown key "${k}"`);
    const sub = ND_KEYS[k];
    if (sub) {
      if (!isObj(v)) fail(`netdetect.${k} must be an object`);
      for (const kk of Object.keys(v)) if (!sub.includes(kk)) fail(`netdetect.${k}: unknown key "${kk}"`);
    }
  }
  const bool = (v: unknown, w: string) => { if (v !== undefined && typeof v !== 'boolean') fail(`${w} must be true or false`); };
  const int = (v: unknown, w: string, lo: number, hi: number) => {
    if (v !== undefined && (!Number.isInteger(v) || (v as number) < lo || (v as number) > hi)) fail(`${w} must be ${lo}-${hi}`);
  };
  bool(d.enabled, 'enabled');
  if (d.cooldown !== undefined) durationSeconds(d.cooldown, 'cooldown', 60, 86400);
  const ps = d.port_scan ?? {};
  bool(ps.enabled, 'port_scan.enabled');
  if (ps.window !== undefined) durationSeconds(ps.window, 'port_scan.window', 10, 600);
  int(ps.distinct_ports, 'port_scan.distinct_ports', 5, 1000);
  int(ps.distinct_hosts, 'port_scan.distinct_hosts', 5, 1000);
  const b = d.beaconing ?? {};
  bool(b.enabled, 'beaconing.enabled');
  int(b.min_connections, 'beaconing.min_connections', 4, 64);
  int(b.max_jitter_pct, 'beaconing.max_jitter_pct', 1, 50);
  const lo = b.min_interval !== undefined ? durationSeconds(b.min_interval, 'beaconing.min_interval', 1, 3600) : 10;
  const hi = b.max_interval !== undefined ? durationSeconds(b.max_interval, 'beaconing.max_interval', 1, 86400) : 3600;
  if (hi < lo) fail('beaconing.max_interval must be at least min_interval');
  const ind = d.indicators ?? {};
  if (ind.ips !== undefined) {
    if (!Array.isArray(ind.ips) || ind.ips.length > 10000) fail('indicators.ips: at most 10000');
    ind.ips.forEach((x: unknown) => ipOrCidr(x, 'indicators.ips'));
  }
  if (ind.domains !== undefined) {
    if (!Array.isArray(ind.domains) || ind.domains.length > 10000) fail('indicators.domains: at most 10000');
    ind.domains.forEach((x: unknown) => normDomain(x));
  }
  const up = d.unusual_ports ?? {};
  bool(up.enabled, 'unusual_ports.enabled');
  if (up.ports !== undefined) {
    if (!Array.isArray(up.ports) || up.ports.length > 64) fail('unusual_ports.ports: at most 64');
    up.ports.forEach((p: unknown) => int(p, 'unusual_ports.ports', 1, 65535));
  }
  if (d.ignore_destinations !== undefined) {
    if (!Array.isArray(d.ignore_destinations) || d.ignore_destinations.length > 256) fail('ignore_destinations: at most 256');
    d.ignore_destinations.forEach((x: unknown) => ipOrCidr(x, 'ignore_destinations'));
  }
  return d;
}
