import { AgentEventsService } from './agent-events.service';
import { IngestPublisher, PipelineUnavailableError } from '../event-store/ingest-publisher';
import { eventId } from '../event-store/event-id';
import { EventStoreConfig } from '../event-store/event-store.config';

/** Event pipeline mode (docs/agent/EVENT-PIPELINE.md): agent-control publishes, PostgreSQL keeps the signal events. */
const device = { tenantId: '11111111-1111-4111-8111-111111111111', deviceId: 'DEV-0123456789ABCDEF', platform: 'linux' };
const ev = (i: number, type: string, patch: Record<string, unknown> = {}) => ({
  event_key: `p${i}`, event_type: type, severity: 'info', occurred_at: '2026-12-24T10:00:00Z', device_id: device.deviceId, module: 'telemetry',
  process: type.startsWith('process') ? { process_name: 'bash' } : undefined,
  network: type.startsWith('network') || type === 'dns_query' ? { destination_ip: '10.0.0.1', domain: 'x.example' } : undefined,
  ...patch,
});
const cfg = { mode: 'pipeline', ingestUrl: 'http://ingest:8080', ingestToken: 'tok-0123456789abcdef' } as EventStoreConfig;

function build(fetchImpl: any) {
  const queries: Array<{ sql: string; params: unknown[] }> = [];
  const manager: any = { query: async (sql: string, params: unknown[]) => { queries.push({ sql, params }); return []; } };
  const dataSource: any = { transaction: async (fn: any) => fn(manager) };
  const publisher = new IngestPublisher(cfg, fetchImpl);
  return { service: new AgentEventsService(dataSource, cfg, publisher), queries };
}

const okFetch = (calls: any[]) => async (url: string, init: any) => {
  calls.push({ url, init, body: JSON.parse(init.body) });
  return new Response(JSON.stringify({ messages: 1, duplicates: 0 }), { status: 202 });
};

describe('event upload, pipeline mode', () => {
  it('publishes every telemetry row and keeps only the signal events in security_event', async () => {
    const calls: any[] = [];
    const { service, queries } = build(okFetch(calls));
    const ack = await service.upload(device, {
      device_id: device.deviceId, schema_version: '2.10.0', agent_version: '1.4.0', dropped: 7,
      events: [ev(1, 'process_start'), ev(2, 'network_connect'), ev(3, 'detection', { severity: 'high', module: 'prevent' }),
        ev(4, 'dns_query', { module: 'webfilter' }), ev(5, 'dns_query')],
    }, 1000);
    expect(ack.accepted).toBe(5);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe('http://ingest:8080/v1/publish');
    expect(calls[0].init.headers.Authorization).toBe('Bearer tok-0123456789abcdef');
    const env = calls[0].body;
    expect(env).toMatchObject({ v: 1, tenant_id: device.tenantId, device_id: device.deviceId, dropped: 7, schema_version: '2.10.0' });
    expect(env.rows.map((r: any) => r.event_key)).toEqual(['p1', 'p2', 'p3', 'p4', 'p5']);
    expect(env.rows[0].id).toBe(eventId(device.tenantId, 'p1'));
    // Only envelope fields: no source, source_event_id...
    expect(Object.keys(env.rows[0])).not.toContain('source');
    const insert = queries.find((q) => q.sql.includes('INSERT INTO security_event'))!;
    // detection and the web filter's logged DNS query stay in PostgreSQL; raw telemetry does not.
    expect(insert.params).toContain('p3');
    expect(insert.params).toContain('p4');
    expect(insert.params).not.toContain('p1');
    expect(insert.params).not.toContain('p2');
    expect(insert.params).not.toContain('p5');
    expect(insert.params).toContain(eventId(device.tenantId, 'p3'));
    const loss = queries.find((q) => q.sql.includes('agent_event_loss'))!;
    expect(loss.params).toEqual([device.tenantId, device.deviceId, 'device_dropped', 7]);
  });

  it('answers 503 and stores nothing when the pipeline cannot take the batch', async () => {
    for (const f of [async () => new Response('{"error":"down"}', { status: 503 }), async () => { throw new Error('ECONNREFUSED'); },
      async () => new Response('{"error":"invalid"}', { status: 400 })]) {
      const { service, queries } = build(f);
      await expect(service.upload(device, { device_id: device.deviceId, schema_version: '2.10.0',
        events: [ev(1, 'process_start'), ev(2, 'detection')] }, 100)).rejects.toBeInstanceOf(PipelineUnavailableError);
      expect(queries).toHaveLength(0);
    }
  });

  it('refuses an over-long event key before anything is published', async () => {
    const calls: any[] = [];
    const { service } = build(okFetch(calls));
    const ack = await service.upload(device, { device_id: device.deviceId, schema_version: '2.10.0',
      events: [ev(1, 'logon', { event_key: 'k'.repeat(513) })] }, 100);
    expect(ack.rejected).toBe(1);
    expect(calls).toHaveLength(0);
  });

  it('PipelineUnavailableError is a 503', () => {
    expect(new PipelineUnavailableError().getStatus()).toBe(503);
  });
});
