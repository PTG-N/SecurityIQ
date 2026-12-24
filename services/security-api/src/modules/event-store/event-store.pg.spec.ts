/**
 * PostgreSQL fallback store (AGENT_EVENT_STORE=postgres) against a REAL
 * Postgres with forced RLS: every builder's SQL runs, every filter is
 * accepted by the server, and a tenant never sees another's rows even with
 * identical indicators. Runs only when DATABASE_URL is set (CI: api.yml).
 */
import { randomUUID } from 'crypto';
import { readdirSync } from 'fs';
import { join } from 'path';
import { DataSource, EntityManager } from 'typeorm';
import { bindTenant } from '../agent-control/agent-tenancy';
import { PostgresEventStore } from './event-store';
import { EVENT_FIELDS, EventQuery } from './event-query';
import { eventId } from './event-id';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => /^\d+-.+\.ts$/.test(f)).sort().flatMap((f) => Object.values(require(join(dir, f))) as Function[]);
}

describeDb('PostgreSQL event store (real database, forced RLS)', () => {
  let owner: DataSource;
  let app: DataSource;
  const A = randomUUID();
  const B = randomUUID();
  const store = new PostgresEventStore();
  const inTenant = <T>(t: string, fn: (m: EntityManager) => Promise<T>) => app.transaction(async (m) => { await bindTenant(m, t); return fn(m); });

  const insert = (m: EntityManager, t: string, key: string, type: string, extra: Record<string, unknown> = {}) => {
    const row: Record<string, unknown> = { id: eventId(t, key), tenant_id: t, event_key: key, source: 'AGENT', event_type: type, severity: 'info',
      occurred_at: new Date(Date.now() - 60_000), device_id: 'DEV-SHARED', hostname: 'shared-host', user_name: 'shared-user', source_ip: '10.1.1.1',
      destination_ip: '203.0.113.9', process_name: 'shared.exe', command_line: 'shared.exe --x', file_hash: 'a'.repeat(64), mitre_technique: 'T1059',
      raw_event: { outcome: 'success' }, metadata: { agent: { module: 'telemetry', network: { domain: 'sub.shared.example' } } }, ...extra };
    const cols = Object.keys(row);
    return m.query(`INSERT INTO security_event (${cols.join(', ')}) VALUES (${cols.map((c, i) => (['raw_event', 'metadata'].includes(c) ? `$${i + 1}::jsonb` : `$${i + 1}`)).join(', ')})`,
      cols.map((c) => (['raw_event', 'metadata'].includes(c) ? JSON.stringify(row[c]) : row[c])));
  };

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [t, `es-${t.slice(0, 8)}`, 'event store spec']);
    app = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await app.initialize();
    for (const [t, p] of [[A, 'a'], [B, 'b']] as const) {
      await inTenant(t, async (m) => {
        await insert(m, t, `${p}1`, 'process_start');
        await insert(m, t, `${p}2`, 'network_connect');
        await insert(m, t, `${p}3`, 'logon');
      });
    }
  });

  afterAll(async () => { await app?.destroy(); await owner?.destroy(); });

  it('every method and every filter runs, and returns only the caller\'s tenant', async () => {
    const filters: Partial<EventQuery>[] = [{}, { deviceIds: ['DEV-SHARED'] }, { types: ['logon'] }, { excludeTypes: ['logon'] }, { severities: ['info'] },
      { since: new Date(Date.now() - 3600_000), until: new Date() }, { ingestedAfter: new Date(Date.now() - 3600_000), ingestedUntil: new Date() },
      { fileHashes: ['a'.repeat(64)] }, { ips: ['203.0.113.9'] }, { destinationIps: ['203.0.113.9'] }, { domains: ['sub.shared.example'] },
      { domainOrSubdomainOf: 'shared.example' }, { remoteIps: ['203.0.113.9'] }, { processNames: ['SHARED.EXE'] }, { userNames: ['shared-user'] },
      { hostnames: ['shared-host'] }, { mitreTechniques: ['T1059'] }, { hasTechnique: true }, { successOnly: true }, { text: 'shared' },
      { hostnameContains: 'shared' }, { userContains: 'shared' }, { processContains: '--x' }, { eventKeys: ['a1', 'b1'] },
      { orderBy: 'ingested', order: 'asc' }];
    for (const [t, own] of [[A, 'a'], [B, 'b']] as const) {
      for (const f of filters) {
        await inTenant(t, async (m) => {
          const q = { tenantId: t, limit: 100, ...f } as EventQuery;
          const found = await store.find(q, m);
          expect(found.length).toBeGreaterThan(0);
          expect(found.every((e) => e.event_key.startsWith(own))).toBe(true);
          expect((await store.count(q, m)).events).toBe(found.length);
          for (const field of EVENT_FIELDS) await store.countBy(q, field, m);
          await store.distinct(q, 'file_hash', m);
          await store.pairs(q, 'user_name', 'device_id', m);
          await store.latestByDevice(q, m);
        });
      }
      await inTenant(t, async (m) => {
        // The other tenant's id is not resolved, even with the tenant's own query.
        const other = t === A ? B : A;
        expect(await store.byIds(t, [eventId(other, `${own === 'a' ? 'b' : 'a'}1`)], m)).toHaveLength(0);
        expect((await store.byIds(t, [eventId(t, `${own}1`)], m)).map((e) => e.event_key)).toEqual([`${own}1`]);
        const e = (await store.find({ tenantId: t, types: ['network_connect'], limit: 1 }, m))[0];
        expect(e).toMatchObject({ destination_ip: '203.0.113.9', domain: 'sub.shared.example', module: 'telemetry' });
        expect(e.network).toEqual({ domain: 'sub.shared.example' });
      });
    }
  });

  it('RLS also holds when the query names another tenant', async () => {
    await inTenant(A, async (m) => {
      expect(await store.find({ tenantId: B, limit: 100 }, m)).toHaveLength(0);
    });
  });
});
