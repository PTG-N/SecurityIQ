import { generateKeyPairSync } from 'crypto';
import { PassThrough } from 'stream';
import { AgentCertificate, DeviceAgent } from '../../entities';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { AGENT_RATE_CLASS_KEY, AGENT_RAW_BODY_KEY, AgentRequestGuard } from './agent-request.guard';
import { ARTEFACT_CHUNK_BYTES } from './wire/artefact-upload';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519 } from './wire/ed25519';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

/**
 * The guard on a raw-body route (artefact chunks): it reads at most one
 * chunk into req.rawBody only after the device and its enrolled key check
 * out, and verifies the request signature over exactly those raw bytes.
 */
describe('AgentRequestGuard with raw (octet-stream) bodies', () => {
  const key = generateKeyPairSync('ed25519').privateKey;
  const pub = rawPublicKey(key);
  const deviceId = deviceIdFromPublicKey(pub);
  const other = generateKeyPairSync('ed25519').privateKey;

  let dbCalls = 0;
  let audits: any[] = [];
  function build(meta: Record<string, unknown>, env: Record<string, string> = {}) {
    const config = loadAgentControlConfig({ AGENT_REQUIRE_CLIENT_CERT: 'false', ...env });
    dbCalls = 0;
    audits = [];
    const manager = {
      query: async () => [],
      findOne: async (entity: unknown) => (entity === DeviceAgent ? { publicKey: pub.toString('hex'), status: 'active', platform: 'linux' }
        : entity === AgentCertificate ? { id: 'c1' } : null),
    };
    const ds = {
      query: async (sql: string) => { dbCalls++; return /agent_device_route/.test(sql) ? [{ tenant_id: TENANT }] : []; },
      transaction: async (fn: (m: unknown) => unknown) => fn(manager),
    };
    const reflector = { getAllAndOverride: (k: string) => meta[k] };
    const agentAudit = { recordThrottled: async (t: string, k: string, e: any) => { audits.push({ t, k, e }); } };
    return new AgentRequestGuard(ds as any, config, new AgentRateLimitService(config), reflector as any, agentAudit as any);
  }

  function request(body: Buffer, signWith = key, headers: Record<string, string> = {}) {
    const req: any = Object.assign(new PassThrough(), {
      method: 'POST', originalUrl: '/api/v1/agent-control/artefact-uploads/x/chunks/0', socket: { remoteAddress: '10.0.0.5' },
      headers: {
        'content-type': 'application/octet-stream', 'content-length': String(body.length),
        'x-securityiq-device': deviceId, 'x-securityiq-publickey': pub.toString('hex'),
        'x-securityiq-signature': signEd25519(signWith, body).toString('hex'), ...headers,
      },
    });
    setImmediate(() => req.end(body));
    const res = { headers: {} as Record<string, string>, setHeader(k: string, v: string) { this.headers[k] = v; } };
    const ctx: any = { switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }), getHandler: () => null, getClass: () => null };
    return { req, res, ctx };
  }

  it('reads the chunk into req.rawBody and verifies the signature over the raw bytes', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES, [AGENT_RATE_CLASS_KEY]: 'artefact' });
    const body = Buffer.alloc(1024 * 1024, 0xab);
    const { req, ctx } = request(body);
    await expect(guard.canActivate(ctx)).resolves.toBe(true);
    expect(req.rawBody.equals(body)).toBe(true);
    expect(req.agentDevice).toMatchObject({ tenantId: TENANT, deviceId });
  });

  it('refuses a signature over other bytes or by another key (401)', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES });
    const body = Buffer.from('chunk bytes');
    const signedOther = request(body, key, { 'x-securityiq-signature': signEd25519(key, Buffer.from('other')).toString('hex') });
    await expect(guard.canActivate(signedOther.ctx)).rejects.toMatchObject({ status: 401 });
    await expect(guard.canActivate(request(body, other).ctx)).rejects.toMatchObject({ status: 401 });
  });

  it('a chunk over 4 MiB is 413 before it is read', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES });
    const { ctx } = request(Buffer.alloc(ARTEFACT_CHUNK_BYTES + 1));
    await expect(guard.canActivate(ctx)).rejects.toMatchObject({ status: 413 });
  });

  it('without the raw-body marker a non-JSON body is never read and is refused (401)', async () => {
    const guard = build({});
    await expect(guard.canActivate(request(Buffer.from('x')).ctx)).rejects.toMatchObject({ status: 401 });
  });

  it('rate limited per device: 429 with Retry-After (seconds)', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES, [AGENT_RATE_CLASS_KEY]: 'artefact' },
      { AGENT_RATE_ARTEFACT_BURST: '1', AGENT_RATE_ARTEFACT_PER_SEC: '0.1' });
    await expect(guard.canActivate(request(Buffer.from('a')).ctx)).resolves.toBe(true);
    const second = request(Buffer.from('b'));
    await expect(guard.canActivate(second.ctx)).rejects.toMatchObject({ status: 429 });
    expect(Number(second.res.headers['Retry-After'])).toBeGreaterThan(0);
    expect(Number(second.res.headers['Retry-After'])).toBeLessThan(11);
  });

  // ── Hardening (round 7) ────────────────────────────────────────────────

  it('an unauthenticated request naming a device never spends that device\'s budget', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES, [AGENT_RATE_CLASS_KEY]: 'artefact' },
      { AGENT_RATE_ARTEFACT_BURST: '1', AGENT_RATE_ARTEFACT_PER_SEC: '0.1' });
    // An attacker sends the victim's device id with signatures it cannot make.
    for (let i = 0; i < 5; i++) await expect(guard.canActivate(request(Buffer.from('x'), other).ctx)).rejects.toMatchObject({ status: 401 });
    // The real device still has its whole budget.
    await expect(guard.canActivate(request(Buffer.from('a')).ctx)).resolves.toBe(true);
  });

  it('pre-auth limit per client address stops a flood before the database', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES }, { AGENT_RATE_PREAUTH_BURST: '2', AGENT_RATE_PREAUTH_PER_SEC: '0.01' });
    await expect(guard.canActivate(request(Buffer.from('x'), other).ctx)).rejects.toMatchObject({ status: 401 });
    await expect(guard.canActivate(request(Buffer.from('x'), other).ctx)).rejects.toMatchObject({ status: 401 });
    const calls = dbCalls;
    const third = request(Buffer.from('x'), other);
    await expect(guard.canActivate(third.ctx)).rejects.toMatchObject({ status: 429 });
    expect(dbCalls).toBe(calls);
    expect(Number(third.res.headers['Retry-After'])).toBeGreaterThan(0);
  });

  it('behind a trusted proxy the pre-auth key is the client (X-Forwarded-For), not the proxy', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES },
      { AGENT_RATE_PREAUTH_BURST: '1', AGENT_RATE_PREAUTH_PER_SEC: '0.01', AGENT_TRUSTED_PROXY_ADDRESSES: '10.0.0.5' });
    await expect(guard.canActivate(request(Buffer.from('a'), key, { 'x-forwarded-for': '192.0.2.1' }).ctx)).resolves.toBe(true);
    await expect(guard.canActivate(request(Buffer.from('b'), key, { 'x-forwarded-for': '192.0.2.2' }).ctx)).resolves.toBe(true);
    await expect(guard.canActivate(request(Buffer.from('c'), key, { 'x-forwarded-for': '198.51.100.9, 192.0.2.1' }).ctx)).rejects.toMatchObject({ status: 429 });
  });

  it('with a verified client certificate the bucket is the certificate\'s', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES, [AGENT_RATE_CLASS_KEY]: 'artefact' },
      { AGENT_RATE_ARTEFACT_BURST: '1', AGENT_RATE_ARTEFACT_PER_SEC: '0.1', AGENT_TRUSTED_PROXY_ADDRESSES: '10.0.0.5', AGENT_RATE_PREAUTH_BURST: '1' });
    const fp = 'ab'.repeat(32);
    await expect(guard.canActivate(request(Buffer.from('a'), key, { 'x-client-cert-sha256': fp }).ctx)).resolves.toBe(true);
    // A second certificate behind the same proxy is not limited by the first one's bucket, nor by the address bucket.
    await expect(guard.canActivate(request(Buffer.from('b'), key, { 'x-client-cert-sha256': 'cd'.repeat(32) }).ctx)).resolves.toBe(true);
    await expect(guard.canActivate(request(Buffer.from('c'), key, { 'x-client-cert-sha256': fp }).ctx)).rejects.toMatchObject({ status: 429 });
  });

  it('a failed authentication of an enrolled device is audited in its tenant (throttled by the audit service)', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES });
    await expect(guard.canActivate(request(Buffer.from('x'), other).ctx)).rejects.toMatchObject({ status: 401 });
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ t: TENANT, e: { action: 'agent.authentication_failed', targetId: deviceId, actor: `device:${deviceId}` } });
    // The 401 body names no reason.
    try { await guard.canActivate(request(Buffer.from('x'), other).ctx); } catch (e: any) {
      expect(JSON.stringify(e.getResponse())).not.toMatch(/signature|key|enrolled/i);
    }
  });

  it('a body error answers a fixed title, never the socket error text', async () => {
    const guard = build({ [AGENT_RAW_BODY_KEY]: ARTEFACT_CHUNK_BYTES });
    const { req, ctx } = request(Buffer.from('x'), key, { 'content-length': 'abc' });
    void req;
    await expect(guard.canActivate(ctx)).rejects.toMatchObject({ status: 400 });
    try { await guard.canActivate(request(Buffer.from('x'), key, { 'content-length': 'abc' }).ctx); } catch (e: any) {
      expect(e.getResponse().title).toBe('Invalid request body');
    }
  });
});
