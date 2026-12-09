import { X509Certificate, generateKeyPairSync } from 'crypto';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519 } from './wire/ed25519';
import { generateEnrolmentToken, hashEnrolmentToken } from './wire/tokens';
import { buildCsr, buildSelfSignedCa, issueClientCertificate, parseCaCertificate } from './wire/x509';

const TENANT = '11111111-1111-4111-8111-111111111111';

/**
 * A fake database holding ONE enrolment token, implementing the single-use
 * UPDATE … RETURNING the service relies on, with transaction rollback.
 */
function fakeDb(tokenHash: string, opts: { expired?: boolean; existingAgent?: any; routeTenant?: string } = {}) {
  const state = { used: false, agents: [] as any[], certs: [] as any[], routes: new Map<string, string>(), audits: 0, tenantBound: '' };
  if (opts.existingAgent) state.agents.push(opts.existingAgent);
  const dataSource: any = {
    transaction: async (fn: any) => {
      const snapshot = JSON.stringify({ used: state.used, agents: state.agents, certs: state.certs, routes: [...state.routes] });
      const manager: any = {
        query: async (sql: string, params: any[]) => {
          if (sql.startsWith('SELECT set_config')) { state.tenantBound = params[1]; return []; }
          if (sql.includes('UPDATE agent_enrolment_token')) {
            const ok = state.tenantBound === params[0] && params[1] === tokenHash && !state.used && !opts.expired;
            if (ok) state.used = true;
            return ok ? [[{ id: 'tok-1' }], 1] : [[], 0];
          }
          if (sql.includes('INSERT INTO agent_device_route')) {
            if (!state.routes.has(params[0])) state.routes.set(params[0], opts.routeTenant ?? params[1]);
            return [];
          }
          if (sql.includes('FROM agent_device_route')) return [{ tenant_id: state.routes.get(params[0]) }];
          return [];
        },
        findOne: async (e: any, q: any) => (e?.name === 'DeviceAgent'
          ? state.agents.find((a) => a.deviceId === q.where.deviceId) ?? null : null),
        create: (_e: any, v: any) => ({ ...v }),
        save: async (e: any, v: any) => { if (e?.name === 'DeviceAgent' && !state.agents.includes(v)) state.agents.push(v); return v; },
        insert: async (e: any, v: any) => { if (e?.name === 'AgentCertificate') state.certs.push(v); },
      };
      try {
        return await fn(manager);
      } catch (err) {
        const s = JSON.parse(snapshot);
        state.used = s.used; state.agents = s.agents; state.certs = s.certs; state.routes = new Map(s.routes);
        throw err;
      }
    },
  };
  return { dataSource, state };
}

function agentRequest(token: string) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const deviceId = deviceIdFromPublicKey(pub);
  const body = {
    device_id: deviceId, public_key: pub.toString('base64'),
    csr: buildCsr(privateKey, deviceId).toString('base64'),
    hostname: 'laptop-1', platform: 'windows', agent_version: '1.0.0',
    enrolment_token: token, key_backend: 'KEY_BACKEND_TPM2',
  };
  const raw = Buffer.from(JSON.stringify(body));
  const sig = {
    method: 'POST', pathWithQuery: '/api/v1/agent-control/enrol', rawBody: raw,
    headerDevice: deviceId, headerPublicKey: pub.toString('hex'), headerSignature: signEd25519(privateKey, raw).toString('hex'),
  };
  return { body, sig, deviceId, pub, privateKey };
}

function build(dataSource: any, opts: { ca?: boolean; key?: boolean } = {}) {
  const config = loadAgentControlConfig({ NODE_ENV: 'test' });
  const cmd = rawPublicKey(generateKeyPairSync('ed25519').privateKey);
  const keys = {
    signerFor: jest.fn(async () => {
      if (opts.key === false) throw new CommandKeyUnavailableError('no key');
      return { algorithm: 'Ed25519', publicKeyBytes: () => cmd, sign: async () => Buffer.alloc(64) };
    }),
  };
  const { privateKey: caKey } = generateKeyPairSync('ed25519');
  const ca = parseCaCertificate(Buffer.from(buildSelfSignedCa(caKey, 'Test CA', new Date(), 86400)));
  const deviceCa = {
    caFor: jest.fn(async () => (opts.ca === false ? null : {
      issue: async (spki: Buffer, deviceId: string, tenantId: string, now: Date) => {
        const c = issueClientCertificate({ ca, caKey, spki, deviceId, tenantId, now, lifetimeSeconds: 86400 });
        return { ...c, chainPem: c.pem };
      },
    })),
  };
  const audit = { append: jest.fn(async () => ({})) };
  const service = new AgentEnrolmentService(dataSource, config, keys as any, deviceCa as any, audit as any);
  (service as any).upsertEndpoint = jest.fn(async () => undefined);
  return { service, cmd, ca, audit };
}

describe('enrolment', () => {
  it('burns the token, binds the key, issues a certificate and returns the command key', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash);
    const { service, cmd, ca, audit } = build(dataSource);
    const req = agentRequest(token);
    const res = await service.enrol(req.body, req.sig);
    expect(res.accepted).toBe(true);
    expect(res.tenant_id).toBe(TENANT);
    expect(Buffer.from(res.command_public_key, 'base64')).toEqual(cmd);
    const cert = new X509Certificate(Buffer.from(res.client_certificate, 'base64'));
    expect(cert.verify(ca.x509.publicKey)).toBe(true);
    expect(cert.subject).toContain(`CN=${req.deviceId}`);
    expect(state.used).toBe(true);
    expect(state.agents[0]).toMatchObject({ deviceId: req.deviceId, publicKey: req.pub.toString('hex'), keyBackend: 'tpm2', status: 'active' });
    expect(state.routes.get(req.deviceId)).toBe(TENANT);
    expect(state.certs[0]).toMatchObject({ status: 'issued', fingerprintSha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
    expect(audit.append).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: 'agent.enrolled' }));
  });

  it('is single use: the same token is refused the second time', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource } = fakeDb(hash);
    const { service } = build(dataSource);
    const first = agentRequest(token);
    await expect(service.enrol(first.body, first.sig)).resolves.toMatchObject({ accepted: true });
    // A second device presenting the already-burned token.
    const second = agentRequest(token);
    await expect(service.enrol(second.body, second.sig)).rejects.toMatchObject({ status: 403 });
    // And the first device again: the token does not come back.
    await expect(service.enrol(first.body, first.sig)).rejects.toMatchObject({ status: 403 });
  });

  it('stores only the token hash (the service never sees a plaintext column)', () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    expect(hashEnrolmentToken(token)).toBe(hash);
    expect(hash).not.toContain(token.split('.')[2]);
  });

  it('refuses an expired token with the generic refusal', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource } = fakeDb(hash, { expired: true });
    const req = agentRequest(token);
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
  });

  it('does not burn the token when enrolment fails later (key mismatch)', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const req = agentRequest(token);
    const { dataSource, state } = fakeDb(hash, { existingAgent: { deviceId: req.deviceId, publicKey: 'ff'.repeat(32), status: 'active' } });
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
    expect(state.used).toBe(false);
  });

  it('refuses a device routed to another tenant, without burning the token', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash, { routeTenant: '99999999-9999-4999-8999-999999999999' });
    const req = agentRequest(token);
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 409 });
    expect(state.used).toBe(false);
  });

  it('refuses before touching the token when the command key is missing', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash);
    const req = agentRequest(token);
    await expect(build(dataSource, { key: false }).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 503 });
    expect(state.used).toBe(false);
  });

  it('relies on CSR proof of possession when the raw body was not kept', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource } = fakeDb(hash);
    const req = agentRequest(token);
    req.sig.rawBody = undefined as any;
    await expect(build(dataSource).service.enrol(req.body, req.sig)).resolves.toMatchObject({ accepted: true });
  });

  it('keeps the CSR as pending and says so when no CA is configured', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash);
    const req = agentRequest(token);
    const res = await build(dataSource, { ca: false }).service.enrol(req.body, req.sig);
    expect(res.accepted).toBe(true);
    expect(res.client_certificate).toBe('');
    expect(res.command_public_key).not.toBe('');
    expect(res.message).toMatch(/NO client certificate/);
    expect(state.certs[0]).toMatchObject({ status: 'pending', fingerprintSha256: null });
  });

  it.each([
    ['device id not derived from the key', (r: any) => { r.body.device_id = 'DEV-0000000000000000'; }, 400],
    ['CSR for another key', (r: any) => { r.body.csr = buildCsr(generateKeyPairSync('ed25519').privateKey, 'x').toString('base64'); }, 400],
    ['bad body signature', (r: any) => { r.sig.rawBody = Buffer.from('{}'); }, 403],
    ['malformed token', (r: any) => { r.body.enrolment_token = 'dev-enrolment-secret'; r.sig = { ...r.sig, headerSignature: undefined, headerPublicKey: undefined }; }, 403],
    ['unknown platform', (r: any) => { r.body.platform = 'plan9'; r.sig = { ...r.sig, headerSignature: undefined, headerPublicKey: undefined }; }, 400],
  ])('refuses: %s', async (_name, mutate, status) => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash);
    const req = agentRequest(token);
    (mutate as any)(req);
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status });
    expect(state.used).toBe(false);
  });
});
