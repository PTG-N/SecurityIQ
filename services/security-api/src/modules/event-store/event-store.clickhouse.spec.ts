import { randomUUID } from 'node:crypto';
import { AgentEventStore, ClickHouseEventStore, ClickHouseHttp } from './event-store';
import { eventId } from './event-id';
import { EVENT_FIELDS } from './event-query';

/**
 * Tenant isolation against a REAL ClickHouse configured like the local pilot
 * (ingest pilot-init users.xml, schema from the ingest service). Run by
 * .github/workflows/pipeline.yml with SIQ_TEST_CH_URL,
 * SIQ_TEST_CH_WRITER_PASSWORD and SIQ_TEST_CH_READER_PASSWORD; skipped
 * otherwise. docs/agent/EVENT-PIPELINE.md section 5.
 */
const URL_ = process.env.SIQ_TEST_CH_URL;
const WRITER = process.env.SIQ_TEST_CH_WRITER_PASSWORD ?? '';
const READER = process.env.SIQ_TEST_CH_READER_PASSWORD ?? '';
const run = URL_ ? describe : describe.skip;

async function writer(sql: string, body?: string) {
  const qs = new URLSearchParams({ query: sql });
  const res = await fetch(`${URL_}/?${qs}`, { method: 'POST', body: body ?? '', headers: { 'X-ClickHouse-User': 'siq_writer', 'X-ClickHouse-Key': WRITER } });
  if (!res.ok) throw new Error(`writer: ${res.status} ${await res.text()}`);
  return res.text();
}

const fmt = (d: Date) => d.toISOString().replace('T', ' ').replace('Z', '');

function row(tenant: string, device: string, key: string, type: string, extra: Record<string, unknown> = {}) {
  const now = new Date();
  return {
    tenant_id: tenant, device_id: device, occurred_at: fmt(new Date(now.getTime() - 60_000)), event_key: key, id: eventId(tenant, key),
    event_type: type, severity: 'info', module: 'telemetry', hostname: `${device}-host`, user_name: 'shared-user', source_ip: '10.1.1.1',
    destination_ip: '203.0.113.9', source_port: 50000, destination_port: 443, domain: 'shared.example', process_name: 'shared.exe',
    process_path: 'C:\\shared.exe', command_line: 'shared.exe --x', file_path: '', file_hash: 'a'.repeat(64), rule_id: '', rule_description: '',
    mitre_technique: 'T1059', mitre_tactic: '', registry_key: '', registry_value: '', response_status: '', raw_event: '{"outcome":"success"}',
    metadata: '{"agent":{"module":"telemetry","process":{"pid":1}}}', schema_version: '2.10.0', agent_version: 't', clock_adjusted: 0,
    received_at: fmt(now), ingested_at: fmt(now), ingest_seq: 1, ingest_idx: 0, ...extra,
  };
}

run('ClickHouse event store: tenant isolation (real server)', () => {
  const A = randomUUID();
  const B = randomUUID();
  const reader = new ClickHouseHttp({ clickhouseUrl: URL_ as string, clickhouseUser: 'siq_reader', clickhousePassword: READER, queryTimeoutSeconds: 10 });
  const store: AgentEventStore = new ClickHouseEventStore(reader, 'siq');
  const m: any = undefined;

  beforeAll(async () => {
    // Identical indicators in both tenants: only the tenant tells them apart.
    const rows = [
      row(A, 'DEV-A1', 'a1', 'process_start'), row(A, 'DEV-A1', 'a2', 'network_connect'), row(A, 'DEV-A2', 'a3', 'logon'),
      row(B, 'DEV-B1', 'b1', 'process_start'), row(B, 'DEV-B1', 'b2', 'network_connect'), row(B, 'DEV-A1', 'b3', 'logon'),
    ];
    await writer('INSERT INTO siq.events FORMAT JSONEachRow', rows.map((r) => JSON.stringify(r)).join('\n'));
  });

  it('find, count, countBy, distinct, pairs and latestByDevice return only the caller\'s tenant', async () => {
    for (const [t, own, other] of [[A, 'a', 'b'], [B, 'b', 'a']] as const) {
      const all = await store.find({ tenantId: t, limit: 100 }, m);
      expect(all.map((e) => e.event_key).sort()).toEqual([`${own}1`, `${own}2`, `${own}3`]);
      // Shared device id, hash, address, domain, user: still only own rows.
      for (const q of [{ deviceIds: ['DEV-A1'] }, { fileHashes: ['a'.repeat(64)] }, { ips: ['203.0.113.9'] }, { domains: ['shared.example'] },
        { userContains: 'shared' }, { text: 'shared' }, { processNames: ['shared.exe'] }, { mitreTechniques: ['T1059'] }]) {
        const found = await store.find({ tenantId: t, ...q, limit: 100 }, m);
        expect(found.every((e) => e.event_key.startsWith(own))).toBe(true);
        expect(found.some((e) => e.event_key.startsWith(other))).toBe(false);
      }
      expect((await store.count({ tenantId: t, limit: 1 }, m)).events).toBe(3);
      for (const f of EVENT_FIELDS) {
        const groups = await store.countBy({ tenantId: t, limit: 100 }, f, m);
        expect(groups.reduce((n, g) => n + g.events, 0)).toBe(3);
      }
      const devices = await store.distinct({ tenantId: t, limit: 100 }, 'device_id', m);
      expect(devices.sort()).toEqual(t === A ? ['DEV-A1', 'DEV-A2'] : ['DEV-A1', 'DEV-B1']);
      const pairs = await store.pairs({ tenantId: t, limit: 100 }, 'user_name', 'device_id', m);
      expect(pairs.reduce((n, p) => n + p.events, 0)).toBe(3);
      const latest = await store.latestByDevice({ tenantId: t }, m);
      expect([...latest.keys()].sort()).toEqual(devices.sort());
      // Ids of the other tenant are never resolved.
      const theirs = await store.byIds(t, [eventId(t === A ? B : A, `${other}1`)], m);
      expect(theirs).toHaveLength(0);
    }
  });

  it('the row policy holds even for a statement with no tenant predicate', async () => {
    // A builder bug that dropped the predicate is simulated with a raw statement.
    const rows = await reader.select(A, { sql: 'SELECT event_key, toString(tenant_id) AS t FROM siq.events', params: {} });
    expect(rows.length).toBeGreaterThanOrEqual(3);
    expect(rows.every((r: any) => r.t === A)).toBe(true);
  });

  it('the server refuses a reader query without the tenant setting', async () => {
    const res = await fetch(`${URL_}/?query=${encodeURIComponent('SELECT count() FROM siq.events')}`, {
      method: 'POST', headers: { 'X-ClickHouse-User': 'siq_reader', 'X-ClickHouse-Key': READER } });
    expect(res.ok).toBe(false);
  });

  it('the reader cannot write', async () => {
    const res = await fetch(`${URL_}/?query=${encodeURIComponent('INSERT INTO siq.events (tenant_id) VALUES (generateUUIDv4())')}&SQL_siq_tenant=${A}`, {
      method: 'POST', headers: { 'X-ClickHouse-User': 'siq_reader', 'X-ClickHouse-Key': READER } });
    expect(res.ok).toBe(false);
  });

  it('pipeline latency is reported per tenant', async () => {
    const l = await store.latencyLastHour(A);
    expect(l!.events).toBe(3);
  });
});
