import { AgentEventsService } from './agent-events.service';

const device = { tenantId: '11111111-1111-4111-8111-111111111111', deviceId: 'DEV-0123456789ABCDEF', platform: 'linux' };
const event = (i: number, patch: Record<string, unknown> = {}) => ({
  event_key: `k${i}`, event_type: 'logon', severity: 'info', occurred_at: '2026-12-08T10:00:00Z',
  device_id: device.deviceId, module: 'telemetry', user_name: 'alice', ...patch,
});

function build() {
  const queries: Array<{ sql: string; params: unknown[] }> = [];
  const manager: any = { query: async (sql: string, params: unknown[]) => { queries.push({ sql, params }); return []; } };
  const dataSource: any = { transaction: async (fn: any) => fn(manager) };
  return { service: new AgentEventsService(dataSource), queries };
}

describe('event upload', () => {
  it('stores valid events as source AGENT, idempotently, and counts rejections', async () => {
    const { service, queries } = build();
    const ack = await service.upload(device, {
      device_id: device.deviceId, schema_version: '2.0.0', agent_version: '1.0.0',
      events: [event(1), event(2, { event_type: 'not_a_type' }), event(3, { device_id: 'DEV-FFFFFFFFFFFFFFFF' }), event(1)],
    }, 1000);
    expect(ack.accepted).toBe(1);
    expect(ack.rejected).toBe(2);
    expect(ack.rejection_reasons.join('\n')).toMatch(/event 1: unknown event_type/);
    expect(ack.rejection_reasons.join('\n')).toMatch(/event 2: device_id does not match/);
    const insert = queries.find((q) => q.sql.includes('INSERT INTO security_event'));
    expect(insert!.sql).toMatch(/ON CONFLICT \(tenant_id, event_key\) DO NOTHING/);
    expect(insert!.params).toContain('AGENT');
    expect(insert!.params).toContain(device.tenantId);
  });

  it('never stores an invalid event', async () => {
    const { service, queries } = build();
    const ack = await service.upload(device, {
      device_id: device.deviceId, schema_version: '2.0.0', events: [event(1, { severity: 'apocalyptic' })],
    }, 100);
    expect(ack).toEqual({ accepted: 0, rejected: 1, rejection_reasons: [expect.stringMatching(/invalid severity/)] });
    expect(queries.filter((q) => q.sql.includes('INSERT INTO security_event'))).toHaveLength(0);
    // ...but the refusal is counted (EDR-01.3).
    const loss = queries.filter((q) => q.sql.includes('INSERT INTO agent_event_loss'));
    expect(loss.map((q) => q.params[2])).toEqual(['server_rejected']);
  });

  it('enforces 1,000 events and 5 MB per batch', async () => {
    const { service } = build();
    const many = Array.from({ length: 1001 }, (_, i) => event(i));
    await expect(service.upload(device, { device_id: device.deviceId, schema_version: '2.0.0', events: many }, 100))
      .rejects.toMatchObject({ status: 413 });
    await expect(service.upload(device, { device_id: device.deviceId, schema_version: '2.0.0', events: [] }, 5 * 1024 * 1024 + 1))
      .rejects.toMatchObject({ status: 413 });
  });

  it('refuses a batch for another device or another schema major', async () => {
    const { service } = build();
    await expect(service.upload(device, { device_id: 'DEV-FFFFFFFFFFFFFFFF', schema_version: '2.0.0', events: [] }, 10))
      .rejects.toMatchObject({ status: 400 });
    await expect(service.upload(device, { device_id: device.deviceId, schema_version: '1.0.0', events: [] }, 10))
      .rejects.toMatchObject({ status: 400 });
  });

  it('chunks large batches into multiple inserts', async () => {
    const { service, queries } = build();
    const ack = await service.upload(device, {
      device_id: device.deviceId, schema_version: '2.0.0', events: Array.from({ length: 1000 }, (_, i) => event(i)),
    }, 1000);
    expect(ack.accepted).toBe(1000);
    expect(queries.filter((q) => q.sql.includes('INSERT INTO security_event'))).toHaveLength(2);
  });

  it('stores inventory_change as asset-inventory history in change_event, never as security_event', async () => {
    const { service, queries } = build();
    const inv = event(7, {
      event_type: 'inventory_change', module: 'inventory', severity: 'low', user_name: undefined,
      raw_event: { table: 'installed_software', change: 'changed', key: 'openssl',
        before: { name: 'openssl', version: '3.0.1' }, after: { name: 'openssl', version: '3.0.2' }, changed_fields: ['version'] },
    });
    const ack = await service.upload(device, {
      device_id: device.deviceId, schema_version: '2.1.0', agent_version: '1.1.0', events: [inv, event(8)],
    }, 1000);
    expect(ack).toMatchObject({ accepted: 2, rejected: 0 });
    const sec = queries.find((q) => q.sql.includes('INSERT INTO security_event'))!;
    expect(sec.params).not.toContain('inventory_change');
    const chg = queries.find((q) => q.sql.includes('INSERT INTO change_event'))!;
    expect(chg.sql).toMatch(/WHERE NOT EXISTS/);
    expect(chg.params).toContain('inventory.changed');
    expect(chg.params).toContain('installed_software:openssl');
    expect(chg.params).toContain(JSON.stringify({ name: 'openssl', version: '3.0.1' }));
  });
});
