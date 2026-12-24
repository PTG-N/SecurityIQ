/**
 * Private access (decision 14, docs/agent/ZTNA-SWG-DESIGN.md): the
 * dependency-free rules for the app catalogue, access rules, gateways, the
 * command-key-signed access policy document a gateway receives, and the
 * agent `access` policy section generated from the catalogue.
 *
 * The Go side is agent/securityiq-agent/internal/accesspolicy; the signing
 * bytes are pinned by the same golden vector in both
 * (TestSigningBytesGolden, access-wire.spec.ts).
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { lengthPrefixed } from '../wire/canonical';

export const ACCESS_POLICY_SIGNING_DOMAIN = 'securityiq-access-policy-v1';
export const ACCESS_POLICY_FORMAT = 'securityiq.access-policy/v1';
/**
 * v2 (lane idp, docs/agent/IDENTITY.md 8.4): IdP rules and user access
 * tickets. Sent only when an enabled rule needs it, so a v1-only gateway
 * refuses the document instead of ignoring the IdP fields.
 */
export const ACCESS_POLICY_FORMAT_V2 = 'securityiq.access-policy/v2';
/** A document lives 15 minutes; the gateway refuses every connection after that (fail closed). */
export const ACCESS_POLICY_TTL_SECONDS = 15 * 60;
/** How often the gateway should poll. */
export const ACCESS_POLL_SECONDS = 10;
/** The device group gateways enrol into (their enrolment tokens name it). */
export const GATEWAY_DEVICE_GROUP = 'access-gateways';
/** One-time registration code lifetime. */
export const REGISTRATION_TTL_HOURS = 24;
/** Go accesspolicy.MaxDocumentBytes. */
export const MAX_DOCUMENT_BYTES = 6 * 1024 * 1024;

export const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const LABEL_RE = /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/;
const GROUP_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const USER_RE = /^[^\s\x00-\x1f]{1,256}$/;

/** The signed fields (Go accesspolicy.SigningBytes). */
export function accessPolicySigningBytes(gatewayId: string, version: string, issuedAt: number, expiresAt: number, document: Buffer): Buffer {
  return lengthPrefixed([
    ACCESS_POLICY_SIGNING_DOMAIN, gatewayId, version, String(issuedAt), String(expiresAt),
    createHash('sha256').update(document).digest('hex'),
  ]);
}

/** Golden vector, also pinned in Go (internal/accesspolicy TestSigningBytesGolden). */
export const GOLDEN_ACCESS_POLICY = {
  gatewayId: 'gw-1', version: '7', issuedAt: 1765195200, expiresAt: 1765196100,
  document: Buffer.from('{"format":"securityiq.access-policy/v1"}'),
};
export const GOLDEN_ACCESS_POLICY_BYTES = '27:securityiq-access-policy-v1\n4:gw-1\n1:7\n10:1765195200\n10:1765196100\n'
  + '64:596c00dbeb920d96c5e310f6af80b4773e15483c46666b52609f29bf2c19c9dd\n';

export class AccessInputError extends Error {}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

function hostName(h: string): boolean {
  if (!h || h.length > 253) return false;
  return h.split('.').every((l) => LABEL_RE.test(l));
}

/** Mirrors Go parseHostPattern: name, *.suffix (2+ labels), IP, or CIDR (not /0). */
export function checkHostPattern(raw: unknown): string | null {
  if (typeof raw !== 'string') return 'must be a string';
  const s = raw.trim().toLowerCase().replace(/\.$/, '');
  if (s.includes('/')) {
    const [ip, bits] = s.split('/');
    const v = isIP(ip);
    const n = Number(bits);
    if (!v || !/^\d{1,3}$/.test(bits) || n === 0 || n > (v === 4 ? 32 : 128)) return `"${raw}" is not a CIDR block (and /0 is refused)`;
    return null;
  }
  if (isIP(s.replace(/^\[|\]$/g, ''))) return null;
  if (s.startsWith('*.')) {
    const rest = s.slice(2);
    return hostName(rest) && rest.includes('.') ? null : `"${raw}": a wildcard needs at least two labels after *.`;
  }
  return hostName(s) ? null : `"${raw}" is not a host name, IP address, CIDR block or *.suffix`;
}

/** Mirrors Go PortSpec.Parse: 1-65535 or a-b. */
export function checkPort(raw: unknown): string | null {
  const s = typeof raw === 'number' ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(s);
  if (!m) return `port "${String(raw)}" must be 1-65535 or a range a-b`;
  const a = Number(m[1]);
  const b = m[2] === undefined ? a : Number(m[2]);
  if (a < 1 || b > 65535 || b < a) return `port "${s}" must be 1-65535 or a range a-b with a <= b`;
  return null;
}

function stringList(v: unknown, what: string, max: number, check: (s: string) => string | null): string[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > max) throw new AccessInputError(`${what} must be a list of at most ${max}`);
  return v.map((x) => {
    const s = typeof x === 'number' ? String(x) : x;
    if (typeof s !== 'string') throw new AccessInputError(`${what}: every entry must be a string`);
    const err = check(s);
    if (err) throw new AccessInputError(`${what}: ${err}`);
    return s.trim();
  });
}

export interface AppInput {
  app_key: string; name: string; hosts: string[]; ports: string[]; gateways: string[]; enabled: boolean;
  /** gateway (direct mode) or broker (zero-trust access without VPN, ZTA-BROKER.md). */
  route: 'gateway' | 'broker';
}

export function parseAppInput(body: unknown): AppInput {
  if (!isObj(body)) throw new AccessInputError('body must be an object');
  const key = body.app_key ?? body.id;
  if (typeof key !== 'string' || !ID_RE.test(key)) throw new AccessInputError(`app_key must match ${ID_RE}`);
  const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 200) : key;
  const hosts = stringList(body.hosts, 'hosts', 64, checkHostPattern);
  const ports = stringList(body.ports, 'ports', 64, checkPort);
  if (!hosts.length) throw new AccessInputError('hosts: at least one');
  if (!ports.length) throw new AccessInputError('ports: at least one');
  const gateways = stringList(body.gateways, 'gateways', 16, (g) => (ID_RE.test(g) ? null : `"${g}" is not a gateway id`));
  const route = body.route === undefined || body.route === null || body.route === '' ? 'gateway' : body.route;
  if (route !== 'gateway' && route !== 'broker') throw new AccessInputError('route must be gateway or broker');
  if (route === 'broker' && gateways.length) throw new AccessInputError('an app routed through the broker names no gateways');
  return { app_key: key, name, hosts, ports, gateways, enabled: body.enabled !== false, route };
}

export interface RuleRequire {
  max_state_age_seconds?: number; healthy_agent?: boolean; posture_pass?: boolean;
  /** v2: a live access ticket for the device (any IdP user). */
  idp_user?: boolean;
  /** v2: the ticket's sign-in passed MFA. */
  mfa?: boolean;
  /** v2: the latest posture report is at most this old. */
  max_posture_age_seconds?: number;
}
export interface RuleInput {
  rule_key: string; app_key: string; priority: number; action: 'allow' | 'deny';
  device_groups: string[]; users: string[]; require: RuleRequire; enabled: boolean;
  /** v2: IdP user names / object ids, and IdP role or group values. */
  idp_users: string[]; idp_groups: string[];
}

/** Go accesspolicy.Rule.NeedsV2. */
export function ruleNeedsV2(r: { idp_users?: string[] | null; idp_groups?: string[] | null; require?: RuleRequire | null }): boolean {
  const q = r.require ?? {};
  return !!(r.idp_users?.length || r.idp_groups?.length || q.idp_user || q.mfa || q.max_posture_age_seconds);
}

export function parseRuleInput(body: unknown): RuleInput {
  if (!isObj(body)) throw new AccessInputError('body must be an object');
  const key = body.rule_key ?? body.id;
  if (typeof key !== 'string' || !ID_RE.test(key)) throw new AccessInputError(`rule_key must match ${ID_RE}`);
  if (typeof body.app_key !== 'string' || !ID_RE.test(body.app_key)) throw new AccessInputError('app_key is required');
  if (body.action !== 'allow' && body.action !== 'deny') throw new AccessInputError('action must be allow or deny');
  const priority = body.priority === undefined ? 100 : Number(body.priority);
  if (!Number.isInteger(priority) || priority < 0 || priority > 100000) throw new AccessInputError('priority must be an integer 0-100000');
  const device_groups = stringList(body.device_groups, 'device_groups', 64, (g) => (GROUP_RE.test(g) ? null : `"${g}" is not a device group`));
  const users = stringList(body.users, 'users', 256, (u) => (USER_RE.test(u) ? null : `"${u}" is not a user name`));
  const r = isObj(body.require) ? body.require : {};
  const require: RuleRequire = {};
  if (r.max_state_age_seconds !== undefined) {
    const n = Number(r.max_state_age_seconds);
    if (!Number.isInteger(n) || n < 30 || n > 86400) throw new AccessInputError('require.max_state_age_seconds must be 30-86400');
    require.max_state_age_seconds = n;
  }
  if (r.healthy_agent === true) require.healthy_agent = true;
  if (r.posture_pass === true) require.posture_pass = true;
  if (r.idp_user === true) require.idp_user = true;
  if (r.mfa === true) require.mfa = true;
  if (r.max_posture_age_seconds !== undefined) {
    const n = Number(r.max_posture_age_seconds);
    if (!Number.isInteger(n) || n < 30 || n > 604800) throw new AccessInputError('require.max_posture_age_seconds must be 30-604800');
    require.max_posture_age_seconds = n;
  }
  const idp_users = stringList(body.idp_users, 'idp_users', 256, (u) => (USER_RE.test(u) ? null : `"${u}" is not a user name`));
  const idp_groups = stringList(body.idp_groups, 'idp_groups', 64, (g) => (USER_RE.test(g) ? null : `"${g}" is not a group or role value`));
  return {
    rule_key: key, app_key: body.app_key, priority, action: body.action, device_groups, users, require, enabled: body.enabled !== false,
    idp_users, idp_groups,
  };
}

export interface GatewayInput { gateway_key: string; name: string; address: string; server_name: string }

/** host:port, host a name or an IP literal (IPv6 in brackets). */
export function checkAddress(a: unknown): string | null {
  if (typeof a !== 'string') return 'must be host:port';
  const m = /^(\[[0-9a-fA-F:.]+\]|[^:\s[\]]+):(\d{1,5})$/.exec(a.trim());
  if (!m) return `"${a}" must be host:port`;
  const host = m[1].replace(/^\[|\]$/g, '');
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return `"${a}": bad port`;
  if (!isIP(host) && !hostName(host.toLowerCase())) return `"${a}": bad host`;
  return null;
}

export function parseGatewayInput(body: unknown): GatewayInput {
  if (!isObj(body)) throw new AccessInputError('body must be an object');
  const key = body.gateway_key ?? body.id;
  if (typeof key !== 'string' || !ID_RE.test(key)) throw new AccessInputError(`gateway_key must match ${ID_RE}`);
  const addrErr = checkAddress(body.address);
  if (addrErr) throw new AccessInputError(`address ${addrErr}`);
  const address = String(body.address).trim();
  const defaultName = address.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  const server = typeof body.server_name === 'string' && body.server_name.trim() ? body.server_name.trim().toLowerCase() : defaultName;
  if (!isIP(server) && !hostName(server)) throw new AccessInputError('server_name must be a DNS name or IP address');
  const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 200) : key;
  return { gateway_key: key, name, address, server_name: server };
}

// ── Registration code ──────────────────────────────────────────────────────

export function newRegistrationCode(): { code: string; hash: string } {
  const code = `siqgw_${randomBytes(24).toString('base64url')}`;
  return { code, hash: hashRegistrationCode(code) };
}

export function hashRegistrationCode(code: string): string {
  return createHash('sha256').update(`securityiq-gateway-registration-v1\n${code}`).digest('hex');
}

export function registrationCodeMatches(code: unknown, hash: string | null | undefined): boolean {
  if (typeof code !== 'string' || !hash || code.length > 256) return false;
  const a = Buffer.from(hashRegistrationCode(code), 'hex');
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}

// ── Document ───────────────────────────────────────────────────────────────

export interface AppRow { app_key: string; name: string; hosts: string[]; ports: string[]; gateways: string[]; route?: string | null }
export interface RuleRow {
  rule_key: string; app_key: string; priority: number; action: string; device_groups: string[]; users: string[];
  require: RuleRequire | null; idp_users?: string[] | null; idp_groups?: string[] | null;
}

/** A live access ticket (lane idp): access_user_ticket row. */
export interface TicketRow {
  device_id: string; ticket_sha256: string; user_name: string; subject: string | null; idp_groups: string[] | null;
  mfa: boolean; cert_sha256: string; expires_at: number | string | Date;
}

export function ticketEntry(t: TicketRow) {
  const exp = t.expires_at instanceof Date ? Math.floor(t.expires_at.getTime() / 1000) : num(t.expires_at);
  return {
    sha256: t.ticket_sha256, user: t.user_name, ...(t.subject ? { subject: t.subject } : {}),
    ...(t.idp_groups?.length ? { groups: t.idp_groups.slice(0, 256) } : {}),
    mfa: t.mfa === true, cert_sha256: t.cert_sha256, expires_at: exp,
  };
}
export interface DeviceStateRow {
  device_id: string; device_group: string | null; certs: string[] | null; isolated: boolean | null;
  state_at: number | string | null; module_health: Array<{ state?: string }> | null;
  critical_failures: number | string | null; posture_at: number | string | null; users: unknown;
}

const num = (v: unknown): number => {
  const n = typeof v === 'string' ? Number(v) : typeof v === 'number' ? v : 0;
  return Number.isFinite(n) ? Math.trunc(n) : 0;
};

/** Logged-in users from the latest posture snapshot rows (user / username / User). */
export function usersFromRows(rows: unknown): string[] {
  if (!Array.isArray(rows)) return [];
  const out = new Set<string>();
  for (const r of rows.slice(0, 64)) {
    if (!isObj(r)) continue;
    const u = r.user ?? r.username ?? r.User;
    const d = r.domain ?? r.Domain;
    if (typeof u === 'string' && u && USER_RE.test(u)) out.add(typeof d === 'string' && d ? `${d}\\${u}` : u);
  }
  return [...out].slice(0, 16);
}

/** An agent is healthy when it heartbeats (state_at set) and no module reports `failed`. */
export function agentHealthy(r: DeviceStateRow): boolean {
  if (!r.state_at) return false;
  return !(r.module_health ?? []).some((m) => m?.state === 'failed');
}

export function deviceState(r: DeviceStateRow) {
  return {
    device_id: r.device_id,
    group: r.device_group ?? '',
    users: usersFromRows(r.users),
    cert_sha256: (r.certs ?? []).filter((c) => typeof c === 'string' && /^[0-9a-f]{64}$/.test(c)),
    isolated: r.isolated === true,
    state_at: num(r.state_at),
    agent_healthy: agentHealthy(r),
    posture_critical_failures: num(r.critical_failures),
    posture_at: num(r.posture_at),
  };
}

export interface BuiltDocument { document: Buffer; version: string; issuedAt: number; expiresAt: number }

/**
 * Build one gateway's document. `held` is the version the gateway reports
 * (never go backwards: version = max(now in ms, held + 1)). Apps bound to
 * other gateways are still listed (the gateway answers wrong_gateway).
 */
export function buildAccessDocument(
  gatewayKey: string, apps: AppRow[], rules: RuleRow[], devices: DeviceStateRow[], now: Date, held?: string | null,
  tickets: TicketRow[] = [],
): BuiltDocument {
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = issuedAt + ACCESS_POLICY_TTL_SECONDS;
  let v = BigInt(now.getTime());
  if (typeof held === 'string' && /^\d{1,20}$/.test(held) && BigInt(held) >= v) v = BigInt(held) + 1n;
  const version = v.toString();
  const appKeys = new Set(apps.map((a) => a.app_key));
  const live = rules.filter((r) => appKeys.has(r.app_key));
  const v2 = live.some(ruleNeedsV2);
  const nowSec = issuedAt;
  const byDevice = new Map<string, ReturnType<typeof ticketEntry>[]>();
  if (v2) {
    for (const t of tickets) {
      const e = ticketEntry(t);
      if (!/^[0-9a-f]{64}$/.test(e.sha256) || e.expires_at <= nowSec) continue;
      const list = byDevice.get(t.device_id) ?? [];
      if (list.length < 16) list.push(e);
      byDevice.set(t.device_id, list);
    }
  }
  const doc = {
    format: v2 ? ACCESS_POLICY_FORMAT_V2 : ACCESS_POLICY_FORMAT, gateway_id: gatewayKey, version, issued_at: issuedAt, expires_at: expiresAt,
    apps: apps.map((a) => ({ id: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports, ...(a.gateways?.length ? { gateways: a.gateways } : {}) })),
    rules: live.map((r) => ({
      id: r.rule_key, app_id: r.app_key, priority: r.priority, action: r.action,
      ...(r.device_groups?.length ? { device_groups: r.device_groups } : {}),
      ...(r.users?.length ? { users: r.users } : {}),
      ...(v2 && r.idp_users?.length ? { idp_users: r.idp_users } : {}),
      ...(v2 && r.idp_groups?.length ? { idp_groups: r.idp_groups } : {}),
      require: r.require ?? {},
    })),
    devices: devices.map((d) => {
      const st = deviceState(d);
      const ut = byDevice.get(d.device_id);
      return ut?.length ? { ...st, user_tickets: ut } : st;
    }),
  };
  const document = Buffer.from(JSON.stringify(doc), 'utf8');
  if (document.length > MAX_DOCUMENT_BYTES) throw new AccessInputError(`access policy document exceeds ${MAX_DOCUMENT_BYTES} bytes`);
  return { document, version, issuedAt, expiresAt };
}

// ── Agent `access` policy section ──────────────────────────────────────────

export interface GatewayRow {
  gateway_key: string; address: string; server_name: string; certificate_pem: string | null; enabled: boolean; device_id: string | null;
}

const LOOPBACK_LISTEN_RE = /^(127\.0\.0\.1|\[::1\]):\d{1,5}$/;
const PAC_TERM_RE = /^(DIRECT|(PROXY|SOCKS|SOCKS5) (127\.0\.0\.1|\[::1\]|localhost):\d{1,5})$/;

export interface SectionOptions { http_listen?: string; socks_listen?: string; pac_default?: string; forwards?: unknown }

/**
 * The agent `access` section (CONTRACTS.md) from the catalogue: every
 * registered, enabled gateway with its pinned certificate, every enabled
 * app (restricted to registered gateways). Options are checked as the
 * agent would (loopback listeners, PAC terms).
 */
export function agentAccessSection(gateways: GatewayRow[], apps: AppRow[], opts: SectionOptions = {},
  brokers: Array<{ id: string; kind: string; address: string; server_name: string; certificate_pem: string | null }> = []): Record<string, unknown> {
  const gws = gateways.filter((g) => g.enabled && g.device_id && g.certificate_pem);
  const known = new Set(gws.map((g) => g.gateway_key));
  const brokerIds = brokers.map((b) => b.id).filter((id) => !known.has(id));
  const direct = apps.filter((a) => (a.route ?? 'gateway') !== 'broker');
  const viaBroker = apps.filter((a) => a.route === 'broker');
  const section: Record<string, unknown> = {
    enabled: true,
    gateways: [
      ...gws.map((g) => ({ id: g.gateway_key, address: g.address, server_name: g.server_name, certificate_pem: g.certificate_pem })),
      // Decision 17 item 6: access brokers are gateway entries of kind broker.
      ...brokers.filter((b) => brokerIds.includes(b.id)),
    ],
    // The agent refuses apps without any gateway, so none are sent then.
    apps: [
      ...(gws.length === 0 ? [] : direct.flatMap((a) => {
        const bound = (a.gateways ?? []).filter((g) => known.has(g));
        if ((a.gateways ?? []).length > 0 && bound.length === 0) return []; // bound only to unregistered gateways
        // Unbound apps name the gateways explicitly once brokers are listed, so they are never tried at a broker.
        const via = bound.length ? bound : brokerIds.length ? [...known] : [];
        return [{ id: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports, ...(via.length ? { gateways: via } : {}) }];
      })),
      ...(brokerIds.length === 0 ? [] : viaBroker.map((a) => ({ id: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports, gateways: brokerIds }))),
    ],
  };
  for (const k of ['http_listen', 'socks_listen'] as const) {
    if (opts[k] !== undefined) {
      if (typeof opts[k] !== 'string' || !LOOPBACK_LISTEN_RE.test(opts[k] as string)) throw new AccessInputError(`${k} must be a loopback address:port`);
      section[k] = opts[k];
    }
  }
  if (opts.pac_default !== undefined) {
    if (typeof opts.pac_default !== 'string' || !opts.pac_default.split(';').every((t) => PAC_TERM_RE.test(t.trim()))) {
      throw new AccessInputError('pac_default: DIRECT or PROXY/SOCKS on a loopback address, ;-separated');
    }
    section.pac_default = opts.pac_default;
  }
  if (opts.forwards !== undefined) {
    if (!Array.isArray(opts.forwards) || opts.forwards.length > 64) throw new AccessInputError('forwards: at most 64');
    section.forwards = opts.forwards.map((f) => {
      if (!isObj(f) || typeof f.listen !== 'string' || !LOOPBACK_LISTEN_RE.test(f.listen) || typeof f.app !== 'string'
        || !ID_RE.test(f.app) || checkAddress(f.target)) {
        throw new AccessInputError('forwards: each needs listen (loopback), app and target host:port');
      }
      return { listen: f.listen, app: f.app, target: f.target };
    });
  }
  return section;
}
