import { generateKeyPairSync } from 'crypto';
import { PassThrough } from 'stream';
import { AgentCertificate, DeviceAgent } from '../../entities';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentPostureService } from './agent-posture.service';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { AGENT_JSON_BODY_KEY, AgentRequestGuard } from './agent-request.guard';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519 } from './wire/ed25519';
import { validHostname } from './wire/hostname';
import { POSTURE_MAX_BYTES, POSTURE_MAX_REPORTS, parsePostureBatch } from './wire/posture';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const DEV = 'DEV-0123456789ABCDEF';
const report = (over: Record<string, unknown> = {}) => ({
  device_id: DEV, hostname: 'laptop-1.corp.example', platform: 'windows', agent_version: '1.2.0', schema_version: '1',
  key_backend: 'tpm2', collected_at: '2026-12-09T10:00:00Z',
  snapshot: { tables: { system_info: { name: 'system_info', rows: [{ os_version: '11', serial: 'S1' }], supported: true, duration_ms: 1 } } },
  rule_results: [{ rule_id: 'R1', rule_version: '1', name: 'Disk encryption', severity: 'high', domain: 'd', rule_status: 'active',
    state: 'fail', reason: 'off', evidence: [], evaluated_at: '2026-12-09T10:00:00Z', duration_ms: 1, actionable: true }],
  summary: { total: 1, pass: 0, fail: 1, error: 0, not_applicable: 0, failing_active: 1 },
  rule_bundle_id: 'b', rule_bundle_version: '7', ...over,
});

describe('SR-01: posture reports over the authenticated agent route', () => {
  it('hostnames: host-name characters only (SR-20)', () => {
    for (const ok of ['laptop-1', 'LAPTOP_01', 'a.b.example', 'x']) expect(validHostname(ok)).toBe(true);
    for (const bad of ['', ' laptop', 'a\r\nInjected: x', '<script>', 'a b', '-lead', 'a..b', 'x'.repeat(254), 'a'.repeat(64) + '.b', 5]) {
      expect(validHostname(bad)).toBe(false);
    }
  });

  it('a batch or report about another device is refused whole (403); malformed reports are skipped', () => {
    expect(parsePostureBatch({ device_id: 'DEV-FFFFFFFFFFFFFFFF', reports: [report()] }, DEV)).toMatchObject({ status: 403 });
    expect(parsePostureBatch({ device_id: DEV, reports: [report(), report({ device_id: 'DEV-FFFFFFFFFFFFFFFF' })] }, DEV)).toMatchObject({ status: 403 });
    expect(parsePostureBatch({ device_id: DEV, reports: [] }, DEV)).toMatchObject({ status: 400 });
    expect(parsePostureBatch({ device_id: DEV, reports: Array.from({ length: POSTURE_MAX_REPORTS + 1 }, () => report()) }, DEV)).toMatchObject({ status: 413 });
    const p: any = parsePostureBatch({ device_id: DEV, reports: [report(), report({ hostname: 'evil\r\nhost' }), report({ collected_at: 'yesterday' })] }, DEV);
    expect(p.reports).toHaveLength(1);
    expect(p.refused).toHaveLength(2);
  });

  function fakeDb() {
    const saved: any[] = [];
    const updated: any[] = [];
    const binds: string[] = [];
    const snapshots: any[] = [];
    const manager: any = {
      query: async (sql: string, p: any[]) => { if (/set_config/.test(sql)) binds.push(p[1]); return []; },
      create: (_e: any, v: any) => ({ ...v }),
      findOne: async (e: any, o: any) => (e?.name === 'PostureSnapshot'
        ? snapshots.find((s) => s.deviceId === o.where.deviceId && s.collectedAt.getTime() === o.where.collectedAt.getTime()) ?? null : null),
      save: async (e: any, v: any) => { saved.push({ entity: e?.name, v }); if (e?.name === 'PostureSnapshot') snapshots.push(v); return v; },
      update: async (e: any, where: any, v: any) => { updated.push({ entity: e?.name, where, v }); return { affected: 1 }; },
    };
    const ds = { transaction: async (fn: any) => fn(manager) };
    return { ds, manager, saved, updated, binds };
  }

  function service() {
    const db = fakeDb();
    const audit = { append: jest.fn(async () => ({})) };
    const outbox = { emit: jest.fn(async () => ({})) };
    const detection = { ingestAndDetect: jest.fn(async () => ({ detections: 0, behavioral: { score: 0, drivers: [] } })) };
    const dataSecurity = { evaluateMovement: jest.fn(async () => ({ dataRisk: { score: 0 }, evaluations: [] })) };
    const svc = new AgentPostureService(db.ds as any, audit as any, outbox as any, detection as any, dataSecurity as any);
    return { svc, db, audit, outbox, detection };
  }
  const device = { tenantId: TENANT, deviceId: DEV, platform: 'windows', certificateFingerprint: 'ab'.repeat(32) };

  it('writes for the authenticated device in its own tenant, verified, audited; redelivery is idempotent', async () => {
    const { svc, db, audit, outbox, detection } = service();
    await expect(svc.report(device, { device_id: DEV, reports: [report()] })).resolves.toMatchObject({ accepted: 1 });
    expect(db.binds.every((t) => t === TENANT)).toBe(true);
    const snap = db.saved.find((s) => s.entity === 'PostureSnapshot').v;
    expect(snap).toMatchObject({ tenantId: TENANT, deviceId: DEV, ingestVerified: true, ingestSignatureState: 'verified' });
    expect(db.saved.filter((s) => s.entity === 'RuleResult').map((s) => s.v)).toEqual([expect.objectContaining({ tenantId: TENANT, ruleId: 'R1' })]);
    expect(detection.ingestAndDetect).toHaveBeenCalledWith(db.manager, TENANT, DEV, 'windows', expect.anything(), expect.any(Date));
    expect(db.updated).toEqual([expect.objectContaining({ entity: 'DeviceAgent', where: { tenantId: TENANT, deviceId: DEV } })]);
    expect(outbox.emit).toHaveBeenCalledWith(db.manager, expect.objectContaining({ tenantId: TENANT, eventType: 'endpoint.posture_reported' }));
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({
      tenantId: TENANT, actor: `device:${DEV}`, action: 'agent.posture_reported', payload: expect.objectContaining({ accepted: 1, verified: true }) }));
    // Same report again: acknowledged (so the agent drops it) but not written twice.
    await expect(svc.report(device, { device_id: DEV, reports: [report()] })).resolves.toMatchObject({ accepted: 1 });
    expect(db.saved.filter((s) => s.entity === 'PostureSnapshot')).toHaveLength(1);
  });

  it('a forged batch is refused with no write and no tenant bound', async () => {
    const { svc, db } = service();
    await expect(svc.report(device, { device_id: DEV, reports: [report({ device_id: 'DEV-FFFFFFFFFFFFFFFF' })] })).rejects.toMatchObject({ status: 403 });
    expect(db.saved).toHaveLength(0);
    expect(db.binds).toHaveLength(0);
  });
});

/**
 * SR-15: JSON bodies on agent routes are read (bounded) and parsed only after
 * the device, key, certificate and signature check out.
 */
describe('AgentRequestGuard with AgentJsonBody (authenticate, then parse)', () => {
  const key = generateKeyPairSync('ed25519').privateKey;
  const pub = rawPublicKey(key);
  const deviceId = deviceIdFromPublicKey(pub);
  const other = generateKeyPairSync('ed25519').privateKey;

  function build(max = 1024) {
    const config = loadAgentControlConfig({ AGENT_REQUIRE_CLIENT_CERT: 'false' });
    const manager = {
      query: async () => [],
      findOne: async (e: unknown) => (e === DeviceAgent ? { publicKey: pub.toString('hex'), status: 'active', platform: 'linux' } : e === AgentCertificate ? {} : null),
    };
    const ds = { query: async () => [{ tenant_id: TENANT }], transaction: async (fn: any) => fn(manager) };
    return new AgentRequestGuard(ds as any, config, new AgentRateLimitService(config), { getAllAndOverride: (k: string) => (k === AGENT_JSON_BODY_KEY ? max : undefined) } as any);
  }
  function request(body: Buffer, signWith = key, headers: Record<string, string> = {}, preParsed = false) {
    const req: any = Object.assign(new PassThrough(), {
      method: 'POST', originalUrl: '/api/v1/agent-control/posture', socket: { remoteAddress: '10.0.0.9' },
      headers: { 'content-type': 'application/json', 'content-length': String(body.length), 'x-securityiq-device': deviceId,
        'x-securityiq-publickey': pub.toString('hex'), 'x-securityiq-signature': signEd25519(signWith, body).toString('hex'), ...headers },
    });
    if (preParsed) { req.rawBody = body; req.body = JSON.parse(body.toString()); req.end(); } else setImmediate(() => req.end(body));
    const ctx: any = { switchToHttp: () => ({ getRequest: () => req, getResponse: () => ({ setHeader() { return undefined; } }) }), getHandler: () => null, getClass: () => null };
    return { req, ctx };
  }
  const json = Buffer.from(JSON.stringify({ device_id: 'x', reports: [1] }));

  it('reads, verifies, then parses into req.body', async () => {
    const { req, ctx } = request(json);
    await expect(build().canActivate(ctx)).resolves.toBe(true);
    expect(req.body).toEqual({ device_id: 'x', reports: [1] });
  });

  it('a bad signature is 401 and the body is never parsed', async () => {
    const { req, ctx } = request(json, other);
    await expect(build().canActivate(ctx)).rejects.toMatchObject({ status: 401 });
    expect(req.body).toBeUndefined();
  });

  it('over the limit: 413 from Content-Length before reading; pre-parsed bodies are still held to the limit', async () => {
    const big = Buffer.from(JSON.stringify({ pad: 'x'.repeat(2000) }));
    await expect(build().canActivate(request(big).ctx)).rejects.toMatchObject({ status: 413 });
    await expect(build().canActivate(request(big, key, {}, true).ctx)).rejects.toMatchObject({ status: 413 });
    await expect(build().canActivate(request(json, key, {}, true).ctx)).resolves.toBe(true);
    expect(POSTURE_MAX_BYTES).toBe(5 * 1024 * 1024);
  });

  it('non-JSON content type is 415; invalid JSON with a valid signature is 400', async () => {
    await expect(build().canActivate(request(json, key, { 'content-type': 'text/plain' }).ctx)).rejects.toMatchObject({ status: 415 });
    await expect(build().canActivate(request(Buffer.from('{nope'), key).ctx)).rejects.toMatchObject({ status: 400 });
  });
});
