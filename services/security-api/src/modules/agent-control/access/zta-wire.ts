/**
 * Zero-trust access without VPN (decision 17 item 6, docs/agent/ZTA-BROKER.md):
 * the dependency-free rules for access brokers, app connectors, the signed
 * broker document and the signed connector configuration.
 *
 * The Go side is agent/securityiq-agent/internal/ztawire; the signing bytes
 * are pinned by the same golden vectors in both (ztawire_test.go,
 * zta-wire.spec.ts).
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { lengthPrefixed } from '../wire/canonical';
import {
  ACCESS_POLICY_TTL_SECONDS, AccessInputError, AppRow, DeviceStateRow, ID_RE, MAX_DOCUMENT_BYTES, RuleRow, TicketRow, checkAddress,
  deviceState, ticketEntry,
} from './access-wire';

export const BROKER_SIGNING_DOMAIN = 'securityiq-access-broker-v1';
export const CONNECTOR_SIGNING_DOMAIN = 'securityiq-access-connector-v1';
export const BROKER_FORMAT = 'securityiq.access-broker/v1';
export const CONNECTOR_FORMAT = 'securityiq.access-connector/v1';
/** Device groups the services enrol into (their enrolment tokens name them). */
export const BROKER_DEVICE_GROUP = 'access-brokers';
export const CONNECTOR_DEVICE_GROUP = 'access-connectors';
/** Connector configuration poll interval. */
export const CONNECTOR_POLL_SECONDS = 10;
/** withdraw_within_seconds bounds (Go ztawire.MinWithdraw / MaxWithdraw). */
export const WITHDRAW_DEFAULT = 60;
export const WITHDRAW_MIN = 10;
export const WITHDRAW_MAX = 900;
/** A broker or connector is online when it polled within this many seconds. */
export const ONLINE_SECONDS = 60;
export const ROUTES = ['gateway', 'broker'] as const;
export type Route = (typeof ROUTES)[number];

const LABEL_RE = /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/;
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const hostName = (h: string) => !!h && h.length <= 253 && h.split('.').every((l) => LABEL_RE.test(l));

/** `<len>:<field>\n` of domain, id, version, issued_at, expires_at, SHA-256(document). */
export function ztaSigningBytes(domain: string, id: string, version: string, issuedAt: number, expiresAt: number, document: Buffer): Buffer {
  return lengthPrefixed([domain, id, version, String(issuedAt), String(expiresAt), createHash('sha256').update(document).digest('hex')]);
}

/** Golden vectors, also pinned in Go (internal/ztawire TestSigningBytesGolden). */
export const GOLDEN_BROKER_BYTES = '27:securityiq-access-broker-v1\n5:brk-1\n1:7\n10:1765195200\n10:1765196100\n'
  + '64:9cbfcbd60ab55fc7421b27e26e84ae3dea4bf51b0fd424d3cfb8cb0b92d40386\n';
export const GOLDEN_CONNECTOR_BYTES = '30:securityiq-access-connector-v1\n6:conn-1\n1:7\n10:1765195200\n10:1765196100\n'
  + '64:438371d3343449e730a7df5919016b424632557340862081d79ab809b2488705\n';

// ── Inputs ───────────────────────────────────────────────────────────────

export interface BrokerInput {
  broker_key: string; name: string; address: string; server_name: string; connector_address: string; connector_server_name: string;
  withdraw_within_seconds: number;
}

function serverNameFor(addr: string, given: unknown, what: string): string {
  const def = addr.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  const s = typeof given === 'string' && given.trim() ? given.trim().toLowerCase() : def;
  if (!isIP(s) && !hostName(s)) throw new AccessInputError(`${what} must be a DNS name or IP address`);
  return s;
}

export function parseBrokerInput(body: unknown): BrokerInput {
  if (!isObj(body)) throw new AccessInputError('body must be an object');
  const key = body.broker_key ?? body.id;
  if (typeof key !== 'string' || !ID_RE.test(key)) throw new AccessInputError(`broker_key must match ${ID_RE}`);
  const e1 = checkAddress(body.address);
  if (e1) throw new AccessInputError(`address (devices dial) ${e1}`);
  const address = String(body.address).trim();
  const connAddr = body.connector_address === undefined || body.connector_address === '' ? address : body.connector_address;
  const e2 = checkAddress(connAddr);
  if (e2) throw new AccessInputError(`connector_address ${e2}`);
  const connector_address = String(connAddr).trim();
  const w = body.withdraw_within_seconds === undefined ? WITHDRAW_DEFAULT : Number(body.withdraw_within_seconds);
  if (!Number.isInteger(w) || w < WITHDRAW_MIN || w > WITHDRAW_MAX) {
    throw new AccessInputError(`withdraw_within_seconds must be ${WITHDRAW_MIN}-${WITHDRAW_MAX}`);
  }
  return {
    broker_key: key, name: typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 200) : key,
    address, server_name: serverNameFor(address, body.server_name, 'server_name'),
    connector_address, connector_server_name: serverNameFor(connector_address, body.connector_server_name, 'connector_server_name'),
    withdraw_within_seconds: w,
  };
}

export interface ConnectorInput { connector_key: string; name: string; apps: string[] }

export function parseAppKeys(v: unknown): string[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > 512) throw new AccessInputError('apps must be a list of at most 512 app keys');
  const out = new Set<string>();
  for (const a of v) {
    if (typeof a !== 'string' || !ID_RE.test(a)) throw new AccessInputError(`apps: "${String(a)}" is not an app key`);
    out.add(a);
  }
  return [...out].sort();
}

export function parseConnectorInput(body: unknown): ConnectorInput {
  if (!isObj(body)) throw new AccessInputError('body must be an object');
  const key = body.connector_key ?? body.id;
  if (typeof key !== 'string' || !ID_RE.test(key)) throw new AccessInputError(`connector_key must match ${ID_RE}`);
  return {
    connector_key: key, name: typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 200) : key,
    apps: parseAppKeys(body.apps),
  };
}

export function parseRoute(v: unknown): Route {
  if (v === undefined || v === null || v === '') return 'gateway';
  if (v !== 'gateway' && v !== 'broker') throw new AccessInputError('route must be gateway or broker');
  return v;
}

// ── Registration codes (own hash domain: a gateway code never works for a broker) ──

export function newZtaCode(kind: 'broker' | 'connector'): { code: string; hash: string } {
  const code = `siq${kind === 'broker' ? 'br' : 'cn'}_${randomBytes(24).toString('base64url')}`;
  return { code, hash: hashZtaCode(kind, code) };
}

export function hashZtaCode(kind: 'broker' | 'connector', code: string): string {
  return createHash('sha256').update(`securityiq-${kind}-registration-v1\n${code}`).digest('hex');
}

export function ztaCodeMatches(kind: 'broker' | 'connector', code: unknown, hash: string | null | undefined): boolean {
  if (typeof code !== 'string' || !hash || code.length > 256) return false;
  const a = Buffer.from(hashZtaCode(kind, code), 'hex');
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}

// ── Documents ────────────────────────────────────────────────────────────

export interface BrokerRow {
  broker_key: string; name?: string; address: string; server_name: string; connector_address: string; connector_server_name: string;
  enabled: boolean; device_id: string | null; certificate_pem: string | null; withdraw_within_seconds: number;
}
export interface ConnectorRow {
  connector_key: string; enabled: boolean; device_id: string | null; certs: string[] | null; apps: string[] | null;
}
export interface BrokerAppRow extends AppRow { route?: string | null }

export interface BuiltZtaDocument { document: Buffer; version: string; issuedAt: number; expiresAt: number }

function nextVersion(now: Date, held?: string | null): string {
  let v = BigInt(now.getTime());
  if (typeof held === 'string' && /^\d{1,20}$/.test(held) && BigInt(held) >= v) v = BigInt(held) + 1n;
  return v.toString();
}

/** Seconds between broker polls and re-checks for a withdrawal target (ZTA-BROKER.md 6). */
export function brokerTiming(withdraw: number): { pollAfter: number; recheck: number } {
  const w = Number.isInteger(withdraw) && withdraw >= WITHDRAW_MIN && withdraw <= WITHDRAW_MAX ? withdraw : WITHDRAW_DEFAULT;
  return { pollAfter: Math.max(2, Math.min(10, Math.floor(w / 3))), recheck: Math.max(1, Math.min(5, Math.floor(w / 6))) };
}

/** Connectors that can serve traffic: enabled, registered, with a current certificate. */
export function liveConnectors(rows: ConnectorRow[]): ConnectorRow[] {
  return rows.filter((c) => c.enabled && c.device_id && (c.certs ?? []).some((s) => /^[0-9a-f]{64}$/.test(s)));
}

/**
 * The broker document: apps whose route is `broker` and that at least one
 * live connector serves, their rules (IdP fields always, the broker reads
 * v2), every device with its live tickets, and the connectors.
 */
export function buildBrokerDocument(
  broker: Pick<BrokerRow, 'broker_key' | 'withdraw_within_seconds'>, apps: BrokerAppRow[], rules: RuleRow[], devices: DeviceStateRow[],
  connectors: ConnectorRow[], tickets: TicketRow[], now: Date, held?: string | null,
): BuiltZtaDocument {
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = issuedAt + ACCESS_POLICY_TTL_SECONDS;
  const version = nextVersion(now, held);
  const live = liveConnectors(connectors);
  const served = new Set(live.flatMap((c) => c.apps ?? []));
  const brokerApps = apps.filter((a) => a.route === 'broker' && served.has(a.app_key));
  const keys = new Set(brokerApps.map((a) => a.app_key));
  const byDevice = new Map<string, ReturnType<typeof ticketEntry>[]>();
  for (const t of tickets) {
    const e = ticketEntry(t);
    if (!/^[0-9a-f]{64}$/.test(e.sha256) || e.expires_at <= issuedAt) continue;
    const list = byDevice.get(t.device_id) ?? [];
    if (list.length < 16) list.push(e);
    byDevice.set(t.device_id, list);
  }
  const { recheck } = brokerTiming(broker.withdraw_within_seconds);
  const doc = {
    format: BROKER_FORMAT, broker_id: broker.broker_key, version, issued_at: issuedAt, expires_at: expiresAt,
    apps: brokerApps.map((a) => ({ id: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports })),
    rules: rules.filter((r) => keys.has(r.app_key)).map((r) => ({
      id: r.rule_key, app_id: r.app_key, priority: r.priority, action: r.action,
      ...(r.device_groups?.length ? { device_groups: r.device_groups } : {}),
      ...(r.users?.length ? { users: r.users } : {}),
      ...(r.idp_users?.length ? { idp_users: r.idp_users } : {}),
      ...(r.idp_groups?.length ? { idp_groups: r.idp_groups } : {}),
      require: r.require ?? {},
    })),
    devices: devices.map((d) => {
      const st = deviceState(d);
      const ut = byDevice.get(d.device_id);
      return ut?.length ? { ...st, user_tickets: ut } : st;
    }),
    connectors: live.map((c) => ({
      id: c.connector_key, device_id: c.device_id, cert_sha256: (c.certs ?? []).filter((s) => /^[0-9a-f]{64}$/.test(s)),
      apps: (c.apps ?? []).filter((a) => keys.has(a)),
    })),
    settings: { withdraw_within_seconds: broker.withdraw_within_seconds, recheck_seconds: recheck },
  };
  const document = Buffer.from(JSON.stringify(doc), 'utf8');
  if (document.length > MAX_DOCUMENT_BYTES) throw new AccessInputError(`broker document exceeds ${MAX_DOCUMENT_BYTES} bytes`);
  return { document, version, issuedAt, expiresAt };
}

/** Registered, enabled brokers with a pinned certificate. */
export function liveBrokers(rows: BrokerRow[]): BrokerRow[] {
  return rows.filter((b) => b.enabled && b.device_id && b.certificate_pem);
}

/** A connector's configuration: its mapped apps (route broker) and every live broker's connector endpoint. */
export function buildConnectorDocument(
  connectorKey: string, apps: BrokerAppRow[], mapped: string[], brokers: BrokerRow[], now: Date, held?: string | null,
): BuiltZtaDocument {
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = issuedAt + ACCESS_POLICY_TTL_SECONDS;
  const version = nextVersion(now, held);
  const want = new Set(mapped);
  const doc = {
    format: CONNECTOR_FORMAT, connector_id: connectorKey, version, issued_at: issuedAt, expires_at: expiresAt,
    apps: apps.filter((a) => a.route === 'broker' && want.has(a.app_key)).map((a) => ({ id: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports })),
    brokers: liveBrokers(brokers).slice(0, 16).map((b) => ({
      id: b.broker_key, address: b.connector_address, server_name: b.connector_server_name, certificate_pem: b.certificate_pem,
    })),
  };
  const document = Buffer.from(JSON.stringify(doc), 'utf8');
  return { document, version, issuedAt, expiresAt };
}

/** Agent `access` section entries for brokers (kind broker), from live brokers. */
export function agentBrokerEntries(brokers: BrokerRow[]) {
  return liveBrokers(brokers).slice(0, 8).map((b) => ({
    id: b.broker_key, kind: 'broker', address: b.address, server_name: b.server_name, certificate_pem: b.certificate_pem,
  }));
}

// ── Health ───────────────────────────────────────────────────────────────

export function onlineState(row: { device_id: string | null; enabled: boolean; last_seen_at: string | Date | null; registration_pending?: boolean },
  now = Date.now()): string {
  if (!row.device_id) return row.registration_pending ? 'awaiting_registration' : 'registration_expired';
  if (!row.enabled) return 'disabled';
  return row.last_seen_at && now - new Date(row.last_seen_at).getTime() < ONLINE_SECONDS * 1000 ? 'online' : 'offline';
}

/** Connector health from its last report: online and linked to at least one broker. */
export function connectorState(row: { device_id: string | null; enabled: boolean; last_seen_at: string | Date | null; registration_pending?: boolean;
  last_health?: any }, now = Date.now()): string {
  const s = onlineState(row, now);
  if (s !== 'online') return s;
  const brokers = Array.isArray(row.last_health?.brokers) ? row.last_health.brokers : [];
  if (row.last_health?.config_stale) return 'config_stale';
  return brokers.some((b: any) => Number(b?.links) > 0) ? 'online' : 'no_broker_link';
}

/** Bound the health JSON a connector reports before it is stored. */
export function sanitiseHealth(h: unknown): Record<string, unknown> {
  if (!isObj(h)) return {};
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : 0);
  const str = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : '');
  const stats = isObj(h.stats) ? h.stats : {};
  return {
    config_version: str(h.config_version, 32), config_stale: h.config_stale === true,
    brokers: (Array.isArray(h.brokers) ? h.brokers : []).slice(0, 16).filter(isObj).map((b: any) => ({
      broker_id: str(b.broker_id, 64), state: ['connected', 'connecting', 'backoff'].includes(b.state) ? b.state : 'unknown',
      links: num(b.links), since: str(b.since, 40), last_error: str(b.last_error, 300), connects: num(b.connects),
    })),
    stats: Object.fromEntries(['allowed', 'refused', 'errors', 'revoked', 'active', 'bytes_up', 'bytes_down'].map((k) => [k, num(stats[k])])),
  };
}
