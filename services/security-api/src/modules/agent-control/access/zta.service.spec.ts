import { generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ForbiddenException } from '@nestjs/common';
import { ZtaService } from './zta.service';
import { BROKER_SIGNING_DOMAIN, CONNECTOR_SIGNING_DOMAIN, hashZtaCode, ztaSigningBytes } from './zta-wire';

/** A fake EntityManager: answers by the first matching SQL fragment and records calls. */
function fakeDb(answers: Array<[RegExp, (params: any[]) => any]>) {
  const calls: Array<{ sql: string; params: any[] }> = [];
  const m: any = {
    query: async (sql: string, params: any[] = []) => {
      calls.push({ sql, params });
      for (const [re, fn] of answers) if (re.test(sql)) return fn(params);
      return [];
    },
  };
  const ds: any = { transaction: async (fn: any) => fn(m) };
  return { m, ds, calls };
}

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const keys: any = { signerForDevice: async () => ({ signer: { sign: async (b: Buffer) => require('node:crypto').sign(null, b, privateKey) } }) };
const audit: any = { append: jest.fn(async () => undefined) };
const enrolment: any = { createToken: jest.fn(async () => ({ id: 't1', token: 'siqe_token', expires_at: '2026-12-25T00:00:00Z' })) };
const device = { tenantId: '00000000-0000-0000-0000-000000000001', deviceId: 'DEV-BROKER', platform: 'linux' };

function selfSigned(names: string): string | null {
  try {
    const dir = mkdtempSync(join(tmpdir(), 'zta-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=broker',
      '-addext', `subjectAltName=${names}`, '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem')], { stdio: 'ignore' });
    return readFileSync(join(dir, 'c.pem'), 'utf8');
  } catch {
    return null;
  }
}

describe('ZtaService', () => {
  beforeEach(() => jest.clearAllMocks());

  it('creates a broker with a one-time code and an access-brokers token', async () => {
    const { m, calls } = fakeDb([[/INSERT INTO access_broker/, (p) => [{ broker_key: p[1] }]]]);
    const svc = new ZtaService(keys, audit, enrolment);
    const r = await svc.createBroker(m, device.tenantId, 'admin', { broker_key: 'brk-1', address: 'access.example.com:443' });
    expect(r.registration_code).toMatch(/^siqbr_/);
    expect(enrolment.createToken).toHaveBeenCalledWith(m, device.tenantId, 'admin', expect.objectContaining({ device_group: 'access-brokers', kind: 'single_use' }));
    expect(calls[0].params[8]).toBe(hashZtaCode('broker', r.registration_code));
  });

  it('creates a connector mapped to existing apps only', async () => {
    const { m } = fakeDb([
      [/INSERT INTO access_connector \(/, (p) => [{ connector_key: p[1] }]],
      [/INSERT INTO access_connector_app/, (p) => p[2].filter((a: string) => a === 'wiki').map((a: string) => ({ app_key: a }))],
    ]);
    const svc = new ZtaService(keys, audit, enrolment);
    const r = await svc.createConnector(m, device.tenantId, 'admin', { connector_key: 'conn-1', apps: ['wiki'] });
    expect(r.apps).toEqual(['wiki']);
    expect(enrolment.createToken).toHaveBeenCalledWith(m, device.tenantId, 'admin', expect.objectContaining({ device_group: 'access-connectors' }));
    await expect(svc.createConnector(m, device.tenantId, 'admin', { connector_key: 'conn-2', apps: ['nope'] })).rejects.toThrow(/No app nope/);
  });

  it('refuses broker registration with a wrong code, a used record or the wrong device group, and audits it', async () => {
    const pem = selfSigned('DNS:access.example.com,DNS:connectors.example.com');
    if (!pem) return; // no openssl on this runner
    const code = 'siqbr_right';
    const row = { broker_key: 'brk-1', server_name: 'access.example.com', connector_server_name: 'connectors.example.com',
      registration_code_hash: hashZtaCode('broker', code), registration_expires_at: new Date(Date.now() + 3600e3), device_id: null };
    const mk = (group: string, r: any = row) => fakeDb([
      [/FROM access_broker WHERE tenant_id = \$1 AND broker_key = \$2 FOR UPDATE/, () => [r]],
      [/SELECT device_group FROM device_agent/, () => [{ device_group: group }]],
      [/UPDATE access_broker\s+SET device_id/, () => [{ broker_key: 'brk-1' }]],
    ]);
    const body = { broker_id: 'brk-1', registration_code: code, certificate_pem: pem };
    for (const [db, b] of [
      [mk('access-brokers'), { ...body, registration_code: 'siqbr_wrong' }],
      [mk('local-pilot'), body],
      [mk('access-brokers', { ...row, device_id: 'DEV-OTHER' }), body],
      [mk('access-connectors'), body],
    ] as const) {
      const svc = new ZtaService(keys, audit, enrolment, db.ds);
      await expect(svc.registerBroker(device, b)).rejects.toBeInstanceOf(ForbiddenException);
    }
    expect(audit.append).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: 'access.broker_registration_refused' }));
    const ok = mk('access-brokers');
    const svc = new ZtaService(keys, audit, enrolment, ok.ds);
    expect(await svc.registerBroker(device, body)).toEqual({ broker_id: 'brk-1', status: 'registered' });
    const upd = ok.calls.find((c) => /UPDATE access_broker\s+SET device_id/.test(c.sql))!;
    expect(upd.params[4]).toMatch(/^[0-9a-f]{64}$/);
    expect(new X509Certificate(upd.params[3]).checkHost('connectors.example.com')).toBeTruthy();
    // A certificate without the connector name is refused.
    const partial = selfSigned('DNS:access.example.com');
    await expect(new ZtaService(keys, audit, enrolment, mk('access-brokers').ds).registerBroker(device, { ...body, certificate_pem: partial }))
      .rejects.toThrow(/connectors.example.com/);
  });

  it('signs the broker document with the broker domain and refuses other devices', async () => {
    const { ds, calls } = fakeDb([
      [/FROM access_broker WHERE tenant_id = \$1 AND broker_key = \$2 AND device_id = \$3/, (p) => (p[2] === 'DEV-BROKER'
        ? [{ broker_key: 'brk-1', enabled: true, withdraw_within_seconds: 15 }] : [])],
    ]);
    const svc = new ZtaService(keys, audit, enrolment, ds);
    const env = await svc.brokerSession(device, { broker_id: 'brk-1', stats: { allowed: 1 } });
    const doc = Buffer.from(env.document, 'base64');
    expect(verify(null, ztaSigningBytes(BROKER_SIGNING_DOMAIN, 'brk-1', env.version, env.issued_at, env.expires_at, doc), publicKey,
      Buffer.from(env.signature, 'base64'))).toBe(true);
    expect(env.poll_after_seconds).toBe(5);
    expect(JSON.parse(doc.toString()).settings).toEqual({ withdraw_within_seconds: 15, recheck_seconds: 2 });
    expect(calls.some((c) => /UPDATE access_broker SET last_seen_at/.test(c.sql))).toBe(true);
    await expect(svc.brokerSession({ ...device, deviceId: 'DEV-AGENT' }, { broker_id: 'brk-1' })).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('signs the connector configuration with the connector domain and stores bounded health', async () => {
    const { ds, calls } = fakeDb([
      [/FROM access_connector c WHERE c.tenant_id = \$1 AND c.connector_key = \$2 AND c.device_id = \$3/, () => [{ connector_key: 'conn-1', enabled: true, apps: ['wiki'] }]],
      [/SELECT app_key, name, hosts, ports, gateways, route FROM access_app/, () => [{ app_key: 'wiki', name: 'w', hosts: ['wiki.test'], ports: ['443'], route: 'broker' }]],
    ]);
    const svc = new ZtaService(keys, audit, enrolment, ds);
    const env = await svc.connectorSession({ ...device, deviceId: 'DEV-CONN' }, { connector_id: 'conn-1', health: { brokers: [{ broker_id: 'brk-1', state: 'connected', links: 1 }] } });
    const doc = Buffer.from(env.document, 'base64');
    expect(verify(null, ztaSigningBytes(CONNECTOR_SIGNING_DOMAIN, 'conn-1', env.version, env.issued_at, env.expires_at, doc), publicKey,
      Buffer.from(env.signature, 'base64'))).toBe(true);
    expect(JSON.parse(doc.toString()).apps.map((a: any) => a.id)).toEqual(['wiki']);
    const seen = calls.find((c) => /UPDATE access_connector SET last_seen_at/.test(c.sql))!;
    expect(JSON.parse(seen.params[3]).brokers[0]).toMatchObject({ broker_id: 'brk-1', links: 1 });
  });

  it('builds the access log rows (user, laptop, application, decision)', async () => {
    const { m } = fakeDb([[/FROM security_event e/, () => [{ occurred_at: 't', device_id: 'DEV-BROKER', module: 'accessbroker',
      raw_event: { decision: 'deny', reason: 'mfa_required', decided_by: 'broker', user: 'u@idp.test', client_device_id: 'DEV-1', app_id: 'wiki' } }]]]);
    const svc = new ZtaService(keys, audit, enrolment);
    const [r] = await svc.accessLog(m, device.tenantId, 50);
    expect(r).toMatchObject({ decision: 'deny', reason: 'mfa_required', user: 'u@idp.test', laptop: 'DEV-1', app: 'wiki', decided_by: 'broker' });
  });
});
