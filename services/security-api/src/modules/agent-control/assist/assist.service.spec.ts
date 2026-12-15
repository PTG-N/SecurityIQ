import { ForbiddenException } from '@nestjs/common';
import { hasSigningDomain } from '../wire/canonical';
import { AssistService } from './assist.service';
import {
  OPEN_SESSIONS_FOR_RELAY_SQL, RELAY_FOR_DEVICE_SQL, RELAY_SEEN_SQL, SET_RELAY_STATS_SQL,
} from './assist-sql';

/** The relay route with fakes: a signer that refuses bytes outside the closed domain list, as the real one does. */
function world(relay: any) {
  const calls: Array<{ sql: string; params: any[] }> = [];
  const m: any = {
    query: async (sql: string, params: any[]) => {
      calls.push({ sql, params });
      if (sql === RELAY_FOR_DEVICE_SQL) return relay ? [relay] : [];
      if (sql === OPEN_SESSIONS_FOR_RELAY_SQL) {
        return [{ id: '5f0c8e7a-1b2c-4d3e-8f90-123456789abc', device_id: 'DEV-1', technician: 't@x.example',
          ends_at: new Date(Date.now() + 600_000), viewer_token_sha256: 'ab'.repeat(32), certs: ['cd'.repeat(32)] }];
      }
      return [];
    },
  };
  const ds: any = { transaction: async (fn: any) => fn(m) };
  const keys: any = {
    signerForDevice: async () => ({ signer: { sign: async (b: Buffer) => {
      if (!hasSigningDomain(b)) throw new Error('refusing to sign bytes without a securityiq signing domain');
      return Buffer.from('signature');
    } } }),
  };
  const svc = new AssistService({ append: async () => undefined } as any, {} as any, {} as any, keys, ds);
  return { svc, calls };
}

describe('assist relay route', () => {
  const device = { tenantId: 'd0c83f14-bc00-488d-9acd-13a16d8bb131', deviceId: 'DEV-GW' } as any;

  it('signs the relay document and records the relay counters of known sessions only', async () => {
    const { svc, calls } = world({ gateway_key: 'gw-pilot', relay_enabled: true, gateway_enabled: true });
    const out = await svc.relaySession(device, { gateway_id: 'gw-pilot', sessions: {
      '5f0c8e7a-1b2c-4d3e-8f90-123456789abc': { state: 'streaming', frames: 3, bytes: 100 }, 'not-a-uuid': { frames: 1 } } });
    const doc = JSON.parse(Buffer.from(out.document, 'base64').toString('utf8'));
    expect(doc.sessions).toHaveLength(1);
    expect(out.signature).toBe(Buffer.from('signature').toString('base64'));
    expect(out.poll_after_seconds).toBe(5);
    const stats = calls.filter((c) => c.sql === SET_RELAY_STATS_SQL);
    expect(stats).toHaveLength(1);
    expect(JSON.parse(stats[0].params[3])).toMatchObject({ state: 'streaming', frames: 3, bytes: 100 });
    expect(calls.some((c) => c.sql === RELAY_SEEN_SQL)).toBe(true);
  });

  it('refuses a device that is not an enabled relay', async () => {
    await expect(world(null).svc.relaySession(device, { gateway_id: 'gw-pilot' })).rejects.toBeInstanceOf(ForbiddenException);
    await expect(world({ gateway_key: 'gw-pilot', relay_enabled: false, gateway_enabled: true }).svc.relaySession(device, { gateway_id: 'gw-pilot' }))
      .rejects.toBeInstanceOf(ForbiddenException);
  });
});
