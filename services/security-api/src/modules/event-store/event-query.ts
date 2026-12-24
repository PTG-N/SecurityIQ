/**
 * The typed query over agent events, and the two statement builders
 * (PostgreSQL security_event, ClickHouse siq.events).
 * docs/agent/EVENT-PIPELINE.md section 5 (tenant isolation).
 *
 * Rules every builder follows (tested in event-query.spec.ts):
 *   - the WHERE clause ALWAYS starts with the tenant predicate, and a query
 *     without a valid tenant id throws (fail closed);
 *   - every value is a bound parameter; nothing from the caller is spliced;
 *   - column names come from the fixed lists below, never from the caller;
 *   - every list and string is bounded, every query has a LIMIT.
 *
 * Dependency-free (no Nest, no TypeORM) so it is easy to test exhaustively.
 */

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TYPE_RE = /^[a-z_]{1,40}$/;

export const MAX_LIMIT = 20001;
const MAX_LIST = 10000;
const MAX_DEVICES = 2000;
const MAX_VALUE = 512;
const MAX_TEXT = 256;

/**
 * High-volume raw telemetry: in pipeline mode stored ONLY in ClickHouse.
 * Everything else (detections, response actions, patch, access, web,
 * firewall, device control, config, DLP, assist, agent health) is also kept
 * in PostgreSQL security_event for the product modules that read it.
 */
export const RAW_TELEMETRY_TYPES: ReadonlySet<string> = new Set([
  'process_start', 'process_exit', 'image_load',
  'file_create', 'file_modify', 'file_delete', 'file_rename', 'fim_change',
  'network_connect', 'network_listen', 'dns_query',
  'registry_set', 'registry_delete',
  'logon', 'logoff',
]);

export function isRawTelemetry(eventType: unknown): boolean {
  return typeof eventType === 'string' && RAW_TELEMETRY_TYPES.has(eventType);
}

/**
 * A mapped security_event row that goes to ClickHouse only in pipeline mode.
 * The web filter's logged DNS queries (module webfilter) are product data
 * that the perimeter views read, low volume by design: they stay in
 * PostgreSQL as well.
 */
export function isRawTelemetryRow(row: { event_type?: unknown; metadata?: any }): boolean {
  if (!isRawTelemetry(row.event_type)) return false;
  return row.metadata?.agent?.module !== 'webfilter';
}

export interface EventQuery {
  /** Required. Every statement is scoped to it. */
  tenantId: string;
  deviceIds?: string[];
  types?: string[];
  excludeTypes?: string[];
  severities?: string[];
  /** occurred_at >= since, occurred_at < until. */
  since?: Date;
  until?: Date;
  /** When the store received it: received_at (PostgreSQL) / ingested_at (ClickHouse). After is exclusive. */
  ingestedAfter?: Date;
  ingestedUntil?: Date;
  ids?: string[];
  eventKeys?: string[];
  fileHashes?: string[];
  /** Matches source or destination address. */
  ips?: string[];
  destinationIps?: string[];
  domains?: string[];
  /** A domain or any subdomain of it. */
  domainOrSubdomainOf?: string;
  /** destination address, or the source of a logon (the remote party). */
  remoteIps?: string[];
  processNames?: string[];
  userNames?: string[];
  hostnames?: string[];
  mitreTechniques?: string[];
  /** Only events with a MITRE technique. */
  hasTechnique?: boolean;
  /** Leave out events whose raw_event.outcome is "failure" (failed logons). */
  successOnly?: boolean;
  /** Case-insensitive substring of command line, process path or name, file path, registry key, rule description or type. */
  text?: string;
  /** Case-insensitive substrings (hunting). */
  hostnameContains?: string;
  userContains?: string;
  /** Process name or command line. */
  processContains?: string;
  limit?: number;
  order?: 'asc' | 'desc';
  orderBy?: 'occurred' | 'ingested';
}

/** Fields a caller may count by or list distinct values of. */
export const EVENT_FIELDS = ['event_type', 'device_id', 'module', 'file_hash', 'destination_ip', 'source_ip', 'domain',
  'user_name', 'process_name', 'hostname', 'severity', 'mitre_technique', 'response_status'] as const;
export type EventField = (typeof EVENT_FIELDS)[number];

/** One stored event, the same shape from both stores (security_event column names). */
export interface StoredEvent {
  id: string;
  event_key: string;
  event_type: string;
  severity: string;
  occurred_at: Date;
  received_at: Date;
  device_id: string;
  hostname: string | null;
  user_name: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  process_name: string | null;
  process_path: string | null;
  command_line: string | null;
  file_path: string | null;
  file_hash: string | null;
  rule_id: string | null;
  rule_description: string | null;
  mitre_technique: string | null;
  mitre_tactic: string | null;
  registry_key: string | null;
  registry_value: string | null;
  response_status: string | null;
  module: string | null;
  domain: string | null;
  raw_event: Record<string, any> | null;
  metadata: Record<string, any> | null;
  /** metadata.agent.process / .network, as investigation views read them. */
  process: Record<string, any> | null;
  network: Record<string, any> | null;
}

export class EventQueryError extends Error {}

function list(name: string, v: unknown, max: number, re?: RegExp): string[] | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v)) throw new EventQueryError(`${name} must be a list`);
  if (v.length > max) throw new EventQueryError(`${name}: at most ${max} values`);
  return v.map((x) => {
    if (typeof x !== 'string' || x.length === 0 || x.length > MAX_VALUE || (re && !re.test(x))) {
      throw new EventQueryError(`${name}: invalid value`);
    }
    return x;
  });
}

function date(name: string, v: unknown): Date | undefined {
  if (v === undefined || v === null) return undefined;
  if (!(v instanceof Date) || Number.isNaN(v.getTime())) throw new EventQueryError(`${name} must be a valid date`);
  return v;
}

/** A validated, normalised copy. Throws EventQueryError (fail closed). */
export function normaliseQuery(q: EventQuery, defaultLimit = 200): Required<Pick<EventQuery, 'tenantId' | 'limit' | 'order' | 'orderBy'>> & EventQuery {
  if (!q || typeof q.tenantId !== 'string' || !UUID_RE.test(q.tenantId)) {
    throw new EventQueryError('an event query needs the tenant id');
  }
  const limit = q.limit === undefined ? defaultLimit : Math.floor(Number(q.limit));
  if (!Number.isFinite(limit) || limit < 1 || limit > MAX_LIMIT) throw new EventQueryError(`limit must be 1 to ${MAX_LIMIT}`);
  for (const k of ['text', 'hostnameContains', 'userContains', 'processContains'] as const) {
    const v = q[k];
    if (v !== undefined && (typeof v !== 'string' || v.length === 0 || v.length > MAX_TEXT)) {
      throw new EventQueryError(`${k}: 1 to ${MAX_TEXT} characters`);
    }
  }
  const lower = (a?: string[]) => a?.map((x) => x.toLowerCase());
  return {
    tenantId: q.tenantId.toLowerCase(),
    deviceIds: list('deviceIds', q.deviceIds, MAX_DEVICES, DEVICE_ID_RE),
    types: list('types', q.types, 64, TYPE_RE),
    excludeTypes: list('excludeTypes', q.excludeTypes, 64, TYPE_RE),
    severities: list('severities', q.severities, 8, TYPE_RE),
    since: date('since', q.since),
    until: date('until', q.until),
    ingestedAfter: date('ingestedAfter', q.ingestedAfter),
    ingestedUntil: date('ingestedUntil', q.ingestedUntil),
    ids: lower(list('ids', q.ids, MAX_LIST, UUID_RE)),
    eventKeys: list('eventKeys', q.eventKeys, MAX_LIST),
    fileHashes: lower(list('fileHashes', q.fileHashes, MAX_LIST)),
    ips: list('ips', q.ips, MAX_LIST),
    destinationIps: list('destinationIps', q.destinationIps, MAX_LIST),
    domains: lower(list('domains', q.domains, MAX_LIST)),
    domainOrSubdomainOf: q.domainOrSubdomainOf === undefined ? undefined : lower(list('domainOrSubdomainOf', [q.domainOrSubdomainOf], 1))![0],
    remoteIps: list('remoteIps', q.remoteIps, MAX_LIST),
    processNames: lower(list('processNames', q.processNames, MAX_LIST)),
    userNames: lower(list('userNames', q.userNames, MAX_LIST)),
    hostnames: lower(list('hostnames', q.hostnames, MAX_LIST)),
    mitreTechniques: list('mitreTechniques', q.mitreTechniques, 500),
    hasTechnique: q.hasTechnique === true ? true : undefined,
    successOnly: q.successOnly === true ? true : undefined,
    text: q.text?.toLowerCase(),
    hostnameContains: q.hostnameContains?.toLowerCase(),
    userContains: q.userContains?.toLowerCase(),
    processContains: q.processContains?.toLowerCase(),
    limit,
    order: q.order === 'asc' ? 'asc' : 'desc',
    orderBy: q.orderBy === 'ingested' ? 'ingested' : 'occurred',
  };
}

function fieldOk(f: string): f is EventField {
  return (EVENT_FIELDS as readonly string[]).includes(f);
}

export interface Statement {
  sql: string;
  params: unknown[];
}

// ── PostgreSQL ────────────────────────────────────────────────────────────

const PG_FIELD: Record<EventField, string> = {
  event_type: 'event_type', device_id: 'device_id', module: `(metadata -> 'agent' ->> 'module')`, file_hash: 'file_hash',
  destination_ip: 'host(destination_ip)', source_ip: 'host(source_ip)', domain: `lower(metadata -> 'agent' -> 'network' ->> 'domain')`,
  user_name: 'user_name', process_name: 'process_name', hostname: 'hostname', severity: 'severity', mitre_technique: 'mitre_technique',
  response_status: 'response_status',
};

export const PG_EVENT_COLUMNS = `id, event_key, event_type, severity, occurred_at, received_at, device_id, hostname, user_name,
  host(source_ip) AS source_ip, host(destination_ip) AS destination_ip, source_port, destination_port, process_name, process_path,
  command_line, file_path, file_hash, rule_id, rule_description, mitre_technique, mitre_tactic, registry_key, registry_value,
  response_status, metadata -> 'agent' ->> 'module' AS module, lower(metadata -> 'agent' -> 'network' ->> 'domain') AS domain,
  raw_event, metadata`;

/** WHERE clause for security_event; $1 is always the tenant. */
export function pgWhere(q: ReturnType<typeof normaliseQuery>): Statement {
  const params: unknown[] = [q.tenantId];
  const w: string[] = ['tenant_id = $1', `source = 'AGENT'`];
  const p = (v: unknown) => { params.push(v); return `$${params.length}`; };
  if (q.deviceIds) w.push(`device_id = ANY(${p(q.deviceIds)}::text[])`);
  if (q.types) w.push(`event_type = ANY(${p(q.types)}::text[])`);
  if (q.excludeTypes) w.push(`NOT (event_type = ANY(${p(q.excludeTypes)}::text[]))`);
  if (q.severities) w.push(`severity = ANY(${p(q.severities)}::text[])`);
  if (q.since) w.push(`occurred_at >= ${p(q.since)}`);
  if (q.until) w.push(`occurred_at < ${p(q.until)}`);
  if (q.ingestedAfter) w.push(`received_at > ${p(q.ingestedAfter)}`);
  if (q.ingestedUntil) w.push(`received_at <= ${p(q.ingestedUntil)}`);
  if (q.ids) w.push(`id = ANY(${p(q.ids)}::uuid[])`);
  if (q.eventKeys) w.push(`event_key = ANY(${p(q.eventKeys)}::text[])`);
  if (q.fileHashes) w.push(`lower(file_hash) = ANY(${p(q.fileHashes)}::text[])`);
  if (q.ips) { const s = p(q.ips); w.push(`(host(destination_ip) = ANY(${s}::text[]) OR host(source_ip) = ANY(${s}::text[]))`); }
  if (q.destinationIps) w.push(`host(destination_ip) = ANY(${p(q.destinationIps)}::text[])`);
  if (q.domains) w.push(`lower(metadata -> 'agent' -> 'network' ->> 'domain') = ANY(${p(q.domains)}::text[])`);
  if (q.domainOrSubdomainOf) {
    const d = p(q.domainOrSubdomainOf);
    w.push(`(lower(metadata -> 'agent' -> 'network' ->> 'domain') = ${d} OR right(lower(metadata -> 'agent' -> 'network' ->> 'domain'), length(${d}) + 1) = '.' || ${d})`);
  }
  if (q.remoteIps) {
    const r = p(q.remoteIps);
    w.push(`(host(destination_ip) = ANY(${r}::text[]) OR (event_type = 'logon' AND host(source_ip) = ANY(${r}::text[])))`);
  }
  if (q.processNames) w.push(`lower(process_name) = ANY(${p(q.processNames)}::text[])`);
  if (q.userNames) w.push(`lower(user_name) = ANY(${p(q.userNames)}::text[])`);
  if (q.hostnames) w.push(`lower(hostname) = ANY(${p(q.hostnames)}::text[])`);
  if (q.mitreTechniques) w.push(`mitre_technique = ANY(${p(q.mitreTechniques)}::text[])`);
  if (q.hasTechnique) w.push('mitre_technique IS NOT NULL');
  if (q.successOnly) w.push(`coalesce(raw_event ->> 'outcome', 'success') <> 'failure'`);
  if (q.text) {
    const s = p(q.text);
    w.push(`(strpos(lower(coalesce(command_line, '')), ${s}) > 0 OR strpos(lower(coalesce(process_path, '')), ${s}) > 0
      OR strpos(lower(coalesce(process_name, '')), ${s}) > 0 OR strpos(lower(coalesce(file_path, '')), ${s}) > 0
      OR strpos(lower(coalesce(registry_key, '')), ${s}) > 0 OR strpos(lower(coalesce(rule_description, '')), ${s}) > 0
      OR strpos(event_type, ${s}) > 0)`);
  }
  if (q.hostnameContains) w.push(`strpos(lower(coalesce(hostname, '')), ${p(q.hostnameContains)}) > 0`);
  if (q.userContains) w.push(`strpos(lower(coalesce(user_name, '')), ${p(q.userContains)}) > 0`);
  if (q.processContains) {
    const s = p(q.processContains);
    w.push(`(strpos(lower(coalesce(process_name, '')), ${s}) > 0 OR strpos(lower(coalesce(command_line, '')), ${s}) > 0)`);
  }
  return { sql: w.join(' AND '), params };
}

export function pgFind(query: EventQuery): Statement {
  const q = normaliseQuery(query);
  const { sql, params } = pgWhere(q);
  const col = q.orderBy === 'ingested' ? 'received_at' : 'occurred_at';
  const dir = q.order === 'asc' ? 'ASC' : 'DESC';
  params.push(q.limit);
  return { sql: `SELECT ${PG_EVENT_COLUMNS} FROM security_event WHERE ${sql} ORDER BY ${col} ${dir}, id ${dir} LIMIT $${params.length}`, params };
}

export function pgCount(query: EventQuery): Statement {
  const q = normaliseQuery(query);
  const { sql, params } = pgWhere(q);
  return { sql: `SELECT count(*)::bigint AS n, count(DISTINCT device_id)::bigint AS devices, max(received_at) AS last_received FROM security_event WHERE ${sql}`, params };
}

export function pgCountBy(query: EventQuery, field: string): Statement {
  if (!fieldOk(field)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 1000);
  const { sql, params } = pgWhere(q);
  params.push(q.limit);
  return { sql: `SELECT ${PG_FIELD[field]} AS key, count(*)::bigint AS n, count(DISTINCT device_id)::bigint AS devices
                   FROM security_event WHERE ${sql} GROUP BY 1 ORDER BY n DESC LIMIT $${params.length}`, params };
}

export function pgDistinct(query: EventQuery, field: string): Statement {
  if (!fieldOk(field)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 2000);
  const { sql, params } = pgWhere(q);
  params.push(q.limit);
  return { sql: `SELECT DISTINCT ${PG_FIELD[field]} AS key FROM security_event WHERE ${sql} AND ${PG_FIELD[field]} IS NOT NULL
                   AND ${PG_FIELD[field]} <> '' LIMIT $${params.length}`, params };
}

export function pgPairs(query: EventQuery, a: string, b: string): Statement {
  if (!fieldOk(a) || !fieldOk(b)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 5000);
  const { sql, params } = pgWhere(q);
  params.push(q.limit);
  return { sql: `SELECT ${PG_FIELD[a]} AS a, ${PG_FIELD[b]} AS b, count(*)::bigint AS n, max(occurred_at) AS last_seen,
                        (array_agg(id ORDER BY occurred_at DESC))[1]::text AS last_id
                   FROM security_event WHERE ${sql} AND ${PG_FIELD[a]} IS NOT NULL AND ${PG_FIELD[b]} IS NOT NULL
                  GROUP BY 1, 2 ORDER BY n DESC LIMIT $${params.length}`, params };
}

/** Latest receive time per device. */
export function pgLatestByDevice(query: EventQuery): Statement {
  const q = normaliseQuery(query, 20000);
  const { sql, params } = pgWhere(q);
  params.push(q.limit);
  return { sql: `SELECT device_id AS key, max(received_at) AS last FROM security_event WHERE ${sql} GROUP BY 1 LIMIT $${params.length}`, params };
}

// ── ClickHouse ────────────────────────────────────────────────────────────

const CH_FIELD: Record<EventField, string> = {
  event_type: 'event_type', device_id: 'device_id', module: 'module', file_hash: 'file_hash', destination_ip: 'destination_ip',
  source_ip: 'source_ip', domain: 'domain', user_name: 'user_name', process_name: 'process_name', hostname: 'hostname',
  severity: 'severity', mitre_technique: 'mitre_technique', response_status: 'response_status',
};

export const CH_EVENT_COLUMNS = `toString(id) AS id, event_key, event_type, severity, toUnixTimestamp64Milli(occurred_at) AS occurred_ms,
  toUnixTimestamp64Milli(received_at) AS received_ms, toUnixTimestamp64Milli(ingested_at) AS ingested_ms, device_id, hostname, user_name,
  source_ip, destination_ip, source_port, destination_port, process_name, process_path, command_line, file_path, file_hash, rule_id,
  rule_description, mitre_technique, mitre_tactic, registry_key, registry_value, response_status, module, domain, raw_event, metadata`;

export interface ChStatement {
  sql: string;
  /** Query parameters ({name:Type}); values as ClickHouse text. */
  params: Record<string, string>;
}

/** ClickHouse text form of an Array(String) parameter. */
export function chArray(values: string[]): string {
  return `[${values.map((v) => `'${v.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`).join(',')}]`;
}

/** WHERE clause for siq.events; {tenant:UUID} always comes first. */
export function chWhere(q: ReturnType<typeof normaliseQuery>): ChStatement {
  const params: Record<string, string> = { tenant: q.tenantId };
  const w: string[] = ['tenant_id = {tenant:UUID}'];
  let n = 0;
  const arr = (v: string[]) => { const k = `a${n++}`; params[k] = chArray(v); return `{${k}:Array(String)}`; };
  const ms = (d: Date) => { const k = `t${n++}`; params[k] = String(d.getTime()); return `fromUnixTimestamp64Milli({${k}:Int64}, 'UTC')`; };
  if (q.deviceIds) w.push(`device_id IN ${arr(q.deviceIds)}`);
  if (q.types) w.push(`event_type IN ${arr(q.types)}`);
  if (q.excludeTypes) w.push(`event_type NOT IN ${arr(q.excludeTypes)}`);
  if (q.severities) w.push(`severity IN ${arr(q.severities)}`);
  if (q.since) w.push(`occurred_at >= ${ms(q.since)}`);
  if (q.until) w.push(`occurred_at < ${ms(q.until)}`);
  if (q.ingestedAfter) w.push(`ingested_at > ${ms(q.ingestedAfter)}`);
  if (q.ingestedUntil) w.push(`ingested_at <= ${ms(q.ingestedUntil)}`);
  if (q.ids) w.push(`toString(id) IN ${arr(q.ids)}`);
  if (q.eventKeys) w.push(`event_key IN ${arr(q.eventKeys)}`);
  if (q.fileHashes) w.push(`lower(file_hash) IN ${arr(q.fileHashes)}`);
  if (q.ips) { const a = arr(q.ips); w.push(`(destination_ip IN ${a} OR source_ip IN ${a})`); }
  if (q.destinationIps) w.push(`destination_ip IN ${arr(q.destinationIps)}`);
  if (q.domains) w.push(`domain IN ${arr(q.domains)}`);
  if (q.domainOrSubdomainOf) { params.dom = q.domainOrSubdomainOf; w.push(`(domain = {dom:String} OR endsWith(domain, concat('.', {dom:String})))`); }
  if (q.remoteIps) { const a = arr(q.remoteIps); w.push(`(destination_ip IN ${a} OR (event_type = 'logon' AND source_ip IN ${a}))`); }
  if (q.processNames) w.push(`lower(process_name) IN ${arr(q.processNames)}`);
  if (q.userNames) w.push(`lower(user_name) IN ${arr(q.userNames)}`);
  if (q.hostnames) w.push(`lower(hostname) IN ${arr(q.hostnames)}`);
  if (q.mitreTechniques) w.push(`mitre_technique IN ${arr(q.mitreTechniques)}`);
  if (q.hasTechnique) w.push(`mitre_technique <> ''`);
  if (q.successOnly) w.push(`JSONExtractString(raw_event, 'outcome') != 'failure'`);
  if (q.text) {
    params.text = q.text;
    w.push(`(positionCaseInsensitiveUTF8(command_line, {text:String}) > 0 OR positionCaseInsensitiveUTF8(process_path, {text:String}) > 0
      OR positionCaseInsensitiveUTF8(process_name, {text:String}) > 0 OR positionCaseInsensitiveUTF8(file_path, {text:String}) > 0
      OR positionCaseInsensitiveUTF8(registry_key, {text:String}) > 0 OR positionCaseInsensitiveUTF8(rule_description, {text:String}) > 0
      OR position(event_type, {text:String}) > 0)`);
  }
  if (q.hostnameContains) { params.hostq = q.hostnameContains; w.push('positionCaseInsensitiveUTF8(hostname, {hostq:String}) > 0'); }
  if (q.userContains) { params.userq = q.userContains; w.push('positionCaseInsensitiveUTF8(user_name, {userq:String}) > 0'); }
  if (q.processContains) {
    params.procq = q.processContains;
    w.push('(positionCaseInsensitiveUTF8(process_name, {procq:String}) > 0 OR positionCaseInsensitiveUTF8(command_line, {procq:String}) > 0)');
  }
  return { sql: w.join(' AND '), params };
}

export function chFind(query: EventQuery, db = 'siq'): ChStatement {
  const q = normaliseQuery(query);
  const { sql, params } = chWhere(q);
  const dir = q.order === 'asc' ? 'ASC' : 'DESC';
  const order = q.orderBy === 'ingested' ? `ingested_at ${dir}, ingest_seq ${dir}, ingest_idx ${dir}`
    : `occurred_at ${dir}, ingest_seq ${dir}, ingest_idx ${dir}`;
  params.limit = String(q.limit);
  return { sql: `SELECT ${CH_EVENT_COLUMNS} FROM ${db}.events FINAL WHERE ${sql} ORDER BY ${order} LIMIT {limit:UInt32}`, params };
}

export function chCount(query: EventQuery, db = 'siq'): ChStatement {
  const q = normaliseQuery(query);
  const { sql, params } = chWhere(q);
  return { sql: `SELECT count() AS n, uniqExact(device_id) AS devices, toUnixTimestamp64Milli(max(ingested_at)) AS last_ms
                   FROM ${db}.events FINAL WHERE ${sql}`, params };
}

export function chCountBy(query: EventQuery, field: string, db = 'siq'): ChStatement {
  if (!fieldOk(field)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 1000);
  const { sql, params } = chWhere(q);
  params.limit = String(q.limit);
  return { sql: `SELECT ${CH_FIELD[field]} AS key, count() AS n, uniqExact(device_id) AS devices FROM ${db}.events FINAL
                   WHERE ${sql} GROUP BY key ORDER BY n DESC LIMIT {limit:UInt32}`, params };
}

export function chDistinct(query: EventQuery, field: string, db = 'siq'): ChStatement {
  if (!fieldOk(field)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 2000);
  const { sql, params } = chWhere(q);
  params.limit = String(q.limit);
  return { sql: `SELECT DISTINCT ${CH_FIELD[field]} AS key FROM ${db}.events WHERE ${sql} AND ${CH_FIELD[field]} <> '' LIMIT {limit:UInt32}`, params };
}

export function chPairs(query: EventQuery, a: string, b: string, db = 'siq'): ChStatement {
  if (!fieldOk(a) || !fieldOk(b)) throw new EventQueryError('unknown field');
  const q = normaliseQuery(query, 5000);
  const { sql, params } = chWhere(q);
  params.limit = String(q.limit);
  return { sql: `SELECT ${CH_FIELD[a]} AS a, ${CH_FIELD[b]} AS b, count() AS n, toUnixTimestamp64Milli(max(occurred_at)) AS last_ms,
                        argMax(toString(id), occurred_at) AS last_id
                   FROM ${db}.events FINAL WHERE ${sql} AND ${CH_FIELD[a]} <> '' AND ${CH_FIELD[b]} <> ''
                  GROUP BY a, b ORDER BY n DESC LIMIT {limit:UInt32}`, params };
}

export function chLatestByDevice(query: EventQuery, db = 'siq'): ChStatement {
  const q = normaliseQuery(query, 20000);
  const { sql, params } = chWhere(q);
  params.limit = String(q.limit);
  return { sql: `SELECT device_id AS key, toUnixTimestamp64Milli(max(ingested_at)) AS last_ms FROM ${db}.events WHERE ${sql} GROUP BY key LIMIT {limit:UInt32}`, params };
}

// ── Row mapping ───────────────────────────────────────────────────────────

function obj(v: unknown): Record<string, any> | null {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'string') {
    try {
      const p = JSON.parse(v);
      return p && typeof p === 'object' && !Array.isArray(p) ? p : null;
    } catch {
      return null;
    }
  }
  return typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;
}

const s = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const n = (v: unknown): number | null => (v === null || v === undefined || v === '' ? null : Number(v));

function withAgentParts(e: Omit<StoredEvent, 'process' | 'network'>): StoredEvent {
  const agent = e.metadata?.agent ?? {};
  return { ...e, process: obj(agent.process), network: obj(agent.network) };
}

export function fromPgRow(r: any): StoredEvent {
  return withAgentParts({
    id: r.id, event_key: r.event_key, event_type: r.event_type, severity: r.severity,
    occurred_at: new Date(r.occurred_at), received_at: new Date(r.received_at), device_id: r.device_id,
    hostname: s(r.hostname), user_name: s(r.user_name), source_ip: s(r.source_ip), destination_ip: s(r.destination_ip),
    source_port: n(r.source_port), destination_port: n(r.destination_port), process_name: s(r.process_name), process_path: s(r.process_path),
    command_line: s(r.command_line), file_path: s(r.file_path), file_hash: s(r.file_hash), rule_id: s(r.rule_id),
    rule_description: s(r.rule_description), mitre_technique: s(r.mitre_technique), mitre_tactic: s(r.mitre_tactic),
    registry_key: s(r.registry_key), registry_value: s(r.registry_value), response_status: s(r.response_status),
    module: s(r.module), domain: s(r.domain), raw_event: obj(r.raw_event), metadata: obj(r.metadata),
  });
}

export function fromChRow(r: any): StoredEvent {
  return withAgentParts({
    id: r.id, event_key: r.event_key, event_type: r.event_type, severity: r.severity,
    occurred_at: new Date(Number(r.occurred_ms)), received_at: new Date(Number(r.ingested_ms ?? r.received_ms)), device_id: r.device_id,
    hostname: s(r.hostname), user_name: s(r.user_name), source_ip: s(r.source_ip), destination_ip: s(r.destination_ip),
    source_port: n(r.source_port), destination_port: n(r.destination_port), process_name: s(r.process_name), process_path: s(r.process_path),
    command_line: s(r.command_line), file_path: s(r.file_path), file_hash: s(r.file_hash), rule_id: s(r.rule_id),
    rule_description: s(r.rule_description), mitre_technique: s(r.mitre_technique), mitre_tactic: s(r.mitre_tactic),
    registry_key: s(r.registry_key), registry_value: s(r.registry_value), response_status: s(r.response_status),
    module: s(r.module), domain: s(r.domain), raw_event: obj(r.raw_event), metadata: obj(r.metadata),
  });
}

/** The SecurityEvent entity shape (camelCase), for views that returned entities. */
export function toEntityShape(e: StoredEvent, tenantId: string): Record<string, unknown> {
  return {
    id: e.id, tenantId, eventKey: e.event_key, source: 'AGENT', sourceEventId: null, sourceRuleId: e.rule_id, eventType: e.event_type,
    severity: e.severity, occurredAt: e.occurred_at, receivedAt: e.received_at, deviceId: e.device_id, hostname: e.hostname,
    userName: e.user_name, sourceIp: e.source_ip, destinationIp: e.destination_ip, sourcePort: e.source_port, destinationPort: e.destination_port,
    processName: e.process_name, processPath: e.process_path, commandLine: e.command_line, filePath: e.file_path, fileHash: e.file_hash,
    ruleId: e.rule_id, ruleDescription: e.rule_description, mitreTechnique: e.mitre_technique, mitreTactic: e.mitre_tactic,
    rawEvent: e.raw_event, metadata: e.metadata ?? {}, sourceProduct: 'securityiq-agent', applicationId: null, locationId: null,
    principalId: null, action: null, url: null, policyRef: null, registryKey: e.registry_key, registryValue: e.registry_value,
    responseStatus: e.response_status,
  };
}
