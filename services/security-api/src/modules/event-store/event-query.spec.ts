import {
  EVENT_FIELDS, EventQuery, EventQueryError, chArray, chCount, chCountBy, chDistinct, chFind, chLatestByDevice, chPairs, normaliseQuery,
  pgCount, pgCountBy, pgDistinct, pgFind, pgLatestByDevice, pgPairs, isRawTelemetryRow,
} from './event-query';
import { eventId } from './event-id';

const T = '11111111-1111-4111-8111-111111111111';
const HOSTILE = "x'); DROP TABLE siq.events; --";

/** Every filter set, so every branch of both builders is exercised. */
const FULL: EventQuery = {
  tenantId: T, deviceIds: ['DEV-1'], types: ['process_start'], excludeTypes: ['logoff'], severities: ['high'], since: new Date(1), until: new Date(2),
  ingestedAfter: new Date(3), ingestedUntil: new Date(4), ids: [eventId(T, 'k')], eventKeys: [HOSTILE], fileHashes: [HOSTILE], ips: [HOSTILE],
  destinationIps: [HOSTILE], domains: [HOSTILE], domainOrSubdomainOf: HOSTILE, remoteIps: [HOSTILE], processNames: [HOSTILE], userNames: [HOSTILE],
  hostnames: [HOSTILE], mitreTechniques: [HOSTILE], hasTechnique: true, successOnly: true, text: HOSTILE, hostnameContains: HOSTILE,
  userContains: HOSTILE, processContains: HOSTILE, limit: 10,
};
const KEYS = Object.keys(FULL).filter((k) => !['tenantId', 'limit'].includes(k)) as (keyof EventQuery)[];
/** Each filter alone plus all of them. */
const VARIANTS: EventQuery[] = [{ tenantId: T }, FULL, ...KEYS.map((k) => ({ tenantId: T, [k]: FULL[k] } as EventQuery))];

const pgBuilders = [(q: EventQuery) => pgFind(q), (q: EventQuery) => pgCount(q), (q: EventQuery) => pgCountBy(q, 'device_id'),
  (q: EventQuery) => pgDistinct(q, 'file_hash'), (q: EventQuery) => pgPairs(q, 'user_name', 'device_id'), (q: EventQuery) => pgLatestByDevice(q)];
const chBuilders = [(q: EventQuery) => chFind(q), (q: EventQuery) => chCount(q), (q: EventQuery) => chCountBy(q, 'device_id'),
  (q: EventQuery) => chDistinct(q, 'file_hash'), (q: EventQuery) => chPairs(q, 'user_name', 'device_id'), (q: EventQuery) => chLatestByDevice(q)];

describe('event query builders: tenant scoping', () => {
  it('PostgreSQL: the WHERE always starts with tenant_id = $1 and $1 is the tenant', () => {
    for (const q of VARIANTS) for (const b of pgBuilders) {
      const st = b(q);
      expect(st.sql).toMatch(/WHERE tenant_id = \$1 AND source = 'AGENT'/);
      expect(st.params[0]).toBe(T);
      expect(st.sql).toMatch(/LIMIT \$\d+|count\(\*\)/);
    }
  });

  it('ClickHouse: the WHERE always starts with tenant_id = {tenant:UUID}', () => {
    for (const q of VARIANTS) for (const b of chBuilders) {
      const st = b(q);
      expect(st.sql).toMatch(/WHERE tenant_id = \{tenant:UUID\}( AND|$| GROUP| ORDER| LIMIT)/);
      expect(st.params.tenant).toBe(T);
    }
  });

  it('never splices a value into the statement', () => {
    for (const b of [...pgBuilders, ...chBuilders]) {
      const st: any = b(FULL);
      expect(st.sql).not.toContain('DROP TABLE');
      expect(st.sql).not.toContain(HOSTILE);
    }
  });

  it('refuses a query without a valid tenant (fail closed)', () => {
    for (const tenantId of ['', 'not-a-uuid', undefined as any, null as any, `${T}' OR 1=1`]) {
      for (const b of [...pgBuilders, ...chBuilders]) expect(() => b({ tenantId } as EventQuery)).toThrow(EventQueryError);
    }
  });

  it('bounds limits, lists and strings', () => {
    expect(() => normaliseQuery({ tenantId: T, limit: 0 })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, limit: 1e9 })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, deviceIds: ['bad device id'] })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, types: ['DROP'] })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, fileHashes: new Array(10001).fill('a') })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, text: 'x'.repeat(257) })).toThrow(EventQueryError);
    expect(() => normaliseQuery({ tenantId: T, ids: ['not-a-uuid'] })).toThrow(EventQueryError);
    expect(normaliseQuery({ tenantId: T.toUpperCase() }).tenantId).toBe(T);
  });

  it('only fixed fields can be grouped or listed', () => {
    expect(() => pgCountBy({ tenantId: T }, 'tenant_id' as any)).toThrow(EventQueryError);
    expect(() => chDistinct({ tenantId: T }, '1; DROP TABLE x' as any)).toThrow(EventQueryError);
    expect(() => chPairs({ tenantId: T }, 'device_id', 'raw_event' as any)).toThrow(EventQueryError);
    for (const f of EVENT_FIELDS) { expect(() => chCountBy({ tenantId: T }, f)).not.toThrow(); expect(() => pgCountBy({ tenantId: T }, f)).not.toThrow(); }
  });

  it('escapes ClickHouse array parameters', () => {
    expect(chArray(["a'b", 'c\\d'])).toBe("['a\\'b','c\\\\d']");
  });
});

describe('raw telemetry split', () => {
  it('raw types go to ClickHouse only, except the web filter\'s DNS log', () => {
    expect(isRawTelemetryRow({ event_type: 'process_start', metadata: { agent: { module: 'telemetry' } } })).toBe(true);
    expect(isRawTelemetryRow({ event_type: 'dns_query', metadata: { agent: { module: 'webfilter' } } })).toBe(false);
    expect(isRawTelemetryRow({ event_type: 'detection', metadata: { agent: { module: 'prevent' } } })).toBe(false);
    expect(isRawTelemetryRow({ event_type: 'access_connection' })).toBe(false);
  });
});

describe('event id', () => {
  it('matches the ingest service vector (services/ingest/internal/envelope)', () => {
    expect(eventId('11111111-1111-1111-1111-111111111111', 'evt-0001')).toBe('f81866d6-f462-8ffe-83fd-aa9b68d19fc0');
  });
});
