import { noRotation } from './keys/testing';
import { X509Certificate, generateKeyPairSync } from 'crypto';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519 } from './wire/ed25519';
import { generateEnrolmentToken, hashEnrolmentToken } from './wire/tokens';
import { buildCsr, buildSelfSignedCa, issueClientCertificate, parseCaCertificate } from './wire/x509';

const TENANT = '11111111-1111-4111-8111-111111111111';

/**
 * A fake database holding ONE enrolment token, implementing the token SQL the
 * service relies on (lock, prior use, conditional consume, record use) with
 * transaction rollback. The SQL itself runs against real Postgres in
 * agent-control.e2e.spec.ts (CI) and the local concurrency check.
 */
function fakeDb(tokenHash: string, opts: {
  expired?: boolean; existingAgent?: any; routeTenant?: string; kind?: 'single_use' | 'reusable'; maxDevices?: number | null;
  deviceGroup?: string | null; revoked?: boolean;
  /** SR-09: a certificate of the device revoked for this reason. */
  revokedCertReason?: string;
} = {}) {
  const state = {
    used: false, useCount: 0, uses: [] as any[], agents: [] as any[], certs: [] as any[], routes: new Map<string, string>(),
    audits: 0, tenantBound: '',
  };
  const kind = opts.kind ?? 'single_use';
  const maxDevices = opts.maxDevices ?? null;
  if (opts.existingAgent) state.agents.push(opts.existingAgent);
  const usable = () => !state.used && !opts.expired && !opts.revoked;
  const dataSource: any = {
    transaction: async (fn: any) => {
      const snapshot = JSON.stringify({ used: state.used, useCount: state.useCount, uses: state.uses, agents: state.agents, certs: state.certs, routes: [...state.routes] });
      const manager: any = {
        query: async (sql: string, params: any[]) => {
          if (sql.startsWith('SELECT set_config')) { state.tenantBound = params[1]; return []; }
          if (sql.includes("coalesce(revocation_reason, '') <> 'superseded'")) {
            return opts.revokedCertReason !== undefined && opts.revokedCertReason !== 'superseded' ? [{ '?column?': 1 }] : [];
          }
          if (sql.includes('FROM agent_enrolment_token\n') || (sql.includes('FROM agent_enrolment_token') && sql.includes('FOR UPDATE'))) {
            const ok = state.tenantBound === params[0] && params[1] === tokenHash && usable();
            return ok ? [{ id: 'tok-1', kind, device_group: opts.deviceGroup ?? null, max_devices: maxDevices, use_count: state.useCount }] : [];
          }
          if (sql.includes('FROM agent_enrolment_token_use')) {
            return state.uses.some((u) => u.token_id === params[1] && u.device_id === params[2]) ? [{ '?column?': 1 }] : [];
          }
          if (sql.includes('UPDATE agent_enrolment_token')) {
            const inc = params[3];
            const ok = state.tenantBound === params[0] && params[1] === 'tok-1' && usable()
              && (maxDevices === null || state.useCount + inc <= maxDevices);
            if (!ok) return [[], 0];
            state.useCount += inc;
            if (kind === 'single_use') state.used = true;
            return [[{ id: 'tok-1', kind, device_group: opts.deviceGroup ?? null, use_count: state.useCount, max_devices: maxDevices }], 1];
          }
          if (sql.includes('INSERT INTO agent_enrolment_token_use')) {
            state.uses.push({ tenant_id: params[0], token_id: params[1], device_id: params[2], device_group: params[3],
              hostname: params[4], platform: params[5], reenrolment: params[6], command_key_sha256: params[7] });
            return [];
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
        state.used = s.used; state.useCount = s.useCount; state.uses = s.uses; state.agents = s.agents; state.certs = s.certs;
        state.routes = new Map(s.routes);
        throw err;
      }
    },
  };
  return { dataSource, state };
}

function agentRequest(token: string, keyBackend: unknown = 'KEY_BACKEND_TPM2') {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const deviceId = deviceIdFromPublicKey(pub);
  const body = {
    device_id: deviceId, public_key: pub.toString('base64'),
    csr: buildCsr(privateKey, deviceId).toString('base64'),
    hostname: 'laptop-1', platform: 'windows', agent_version: '1.0.0',
    enrolment_token: token, key_backend: keyBackend,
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
  const keys = noRotation({
    signerFor: jest.fn(async () => {
      if (opts.key === false) throw new CommandKeyUnavailableError('no key');
      return { algorithm: 'Ed25519', publicKeyBytes: () => cmd, sign: async () => Buffer.alloc(64) };
    }),
  });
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
  it('stores KEY_BACKEND_DPAPI_MACHINE (5) as dpapi_machine and an unknown backend as software', async () => {
    for (const [sent, stored] of [['KEY_BACKEND_DPAPI_MACHINE', 'dpapi_machine'], [5, 'dpapi_machine'], ['KEY_BACKEND_FUTURE_HSM', 'software'], [null, 'software']] as const) {
      const { token, hash } = generateEnrolmentToken(TENANT);
      const { dataSource, state } = fakeDb(hash);
      const { service } = build(dataSource);
      const req = agentRequest(token, sent);
      expect((await service.enrol(req.body, req.sig)).accepted).toBe(true);
      expect(state.agents[0].keyBackend).toBe(stored);
    }
  });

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
    // The use is recorded with the device id and the command key it pinned.
    expect(state.uses).toEqual([expect.objectContaining({
      token_id: 'tok-1', device_id: req.deviceId, reenrolment: false, command_key_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    })]);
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

describe('fleet enrolment tokens (decision 9)', () => {
  it('a reusable token enrols several devices into its device group, each use recorded and audited', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash, { kind: 'reusable', maxDevices: 3, deviceGroup: 'finance-laptops' });
    const { service, audit } = build(dataSource);
    const devices = [agentRequest(token), agentRequest(token), agentRequest(token)];
    for (const d of devices) await expect(service.enrol(d.body, d.sig)).resolves.toMatchObject({ accepted: true });
    expect(state.useCount).toBe(3);
    expect(state.used).toBe(false);
    expect(state.uses.map((u) => [u.device_id, u.device_group])).toEqual(devices.map((d) => [d.deviceId, 'finance-laptops']));
    // Round 11: the device carries the group, which selects its group policy.
    expect(state.agents.map((a: any) => a.deviceGroup)).toEqual(['finance-laptops', 'finance-laptops', 'finance-laptops']);
    const enrolled = (audit.append as any).mock.calls.filter((c: any[]) => c[1].action === 'agent.enrolled');
    expect(enrolled).toHaveLength(3);
    expect(enrolled[2][1].payload).toMatchObject({ tokenId: 'tok-1', tokenKind: 'reusable', deviceGroup: 'finance-laptops', tokenUses: 3, tokenMaxDevices: 3 });
  });

  it('refuses the device past max_devices, without side effects', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash, { kind: 'reusable', maxDevices: 2 });
    const { service } = build(dataSource);
    const a = agentRequest(token); const b = agentRequest(token); const c = agentRequest(token);
    await expect(service.enrol(a.body, a.sig)).resolves.toMatchObject({ accepted: true });
    await expect(service.enrol(b.body, b.sig)).resolves.toMatchObject({ accepted: true });
    await expect(service.enrol(c.body, c.sig)).rejects.toMatchObject({ status: 403 });
    expect(state.useCount).toBe(2);
    expect(state.agents.map((x) => x.deviceId)).not.toContain(c.deviceId);
  });

  it('a device re-enrolling with the same reusable token does not take a new slot', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource, state } = fakeDb(hash, { kind: 'reusable', maxDevices: 1 });
    const { service } = build(dataSource);
    const a = agentRequest(token);
    await expect(service.enrol(a.body, a.sig)).resolves.toMatchObject({ accepted: true });
    await expect(service.enrol(a.body, a.sig)).resolves.toMatchObject({ accepted: true });
    expect(state.useCount).toBe(1);
    expect(state.uses.map((u) => u.reenrolment)).toEqual([false, true]);
    const b = agentRequest(token);
    await expect(service.enrol(b.body, b.sig)).rejects.toMatchObject({ status: 403 });
  });

  it('refuses a revoked or expired reusable token', async () => {
    for (const o of [{ revoked: true }, { expired: true }]) {
      const { token, hash } = generateEnrolmentToken(TENANT);
      const { dataSource, state } = fakeDb(hash, { kind: 'reusable', ...o });
      const r = agentRequest(token);
      await expect(build(dataSource).service.enrol(r.body, r.sig)).rejects.toMatchObject({ status: 403 });
      expect(state.uses).toHaveLength(0);
    }
  });

  it('a failed enrolment does not consume a slot of a reusable token', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const req = agentRequest(token);
    const { dataSource, state } = fakeDb(hash, { kind: 'reusable', maxDevices: 1,
      existingAgent: { deviceId: req.deviceId, publicKey: 'ff'.repeat(32), status: 'active' } });
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
    expect(state.useCount).toBe(0);
    expect(state.uses).toHaveLength(0);
  });
});

describe('token administration', () => {
  function adminManager() {
    const calls: Array<{ sql: string; params: any[] }> = [];
    const manager: any = {
      query: jest.fn(async (sql: string, params: any[]) => {
        calls.push({ sql, params });
        if (sql.includes('INSERT INTO agent_enrolment_token')) return [{ id: 'tok-9', expires_at: new Date(Date.now() + params[6] * 3600_000) }];
        if (sql.includes('SET revoked_at')) return params[1] === '00000000-0000-4000-8000-000000000001' ? [[{ id: params[1], kind: 'reusable', use_count: 7 }], 1] : [[], 0];
        return [];
      }),
      find: jest.fn(async () => []),
    };
    return { manager, calls };
  }

  it('creates a reusable token: plaintext once, hash stored, default 30-day expiry from the DB clock', async () => {
    const { manager, calls } = adminManager();
    const { service, audit } = build({});
    const res = await service.createToken(manager, TENANT, 'op-1', { kind: 'reusable', max_devices: 500, device_group: 'plant-a', label: 'Intune wave 1' });
    expect(res).toMatchObject({ id: 'tok-9', kind: 'reusable', max_devices: 500, device_group: 'plant-a' });
    expect(res.token).toMatch(new RegExp(`^siqe1\\.${TENANT}\\.`));
    const insert = calls.find((c) => c.sql.includes('INSERT INTO agent_enrolment_token'))!;
    expect(insert.params).toEqual([TENANT, 'reusable', hashEnrolmentToken(res.token), 'Intune wave 1', 'plant-a', 500, 720, 'op-1']);
    expect(JSON.stringify(insert.params)).not.toContain(res.token.split('.')[2]);
    const created = (audit.append as any).mock.calls.find((c: any[]) => c[1].action === 'agent.enrolment_token_created');
    expect(JSON.stringify(created)).not.toContain(res.token.split('.')[2]);
  });

  it.each([
    [{ expires_in_days: 91 }, /90 days/],
    [{ ttl_hours: 2161 }, /90 days/],
    [{ kind: 'single_use', max_devices: 5 }, /exactly one device/],
    [{ kind: 'reusable', max_devices: 0 }, /max_devices/],
    [{ kind: 'forever' }, /kind/],
    [{ device_group: 'Finance Laptops' }, /device_group/],
  ])('refuses %j', async (body, re) => {
    const { manager } = adminManager();
    await expect(build({}).service.createToken(manager, TENANT, 'op', body)).rejects.toThrow(re as RegExp);
    expect(manager.query).not.toHaveBeenCalled();
  });

  it('revokes a token (audited with the number of devices it enrolled); refuses unknown ids', async () => {
    const { manager } = adminManager();
    const { service, audit } = build({});
    await service.revokeToken(manager, TENANT, 'op', '00000000-0000-4000-8000-000000000001');
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({
      action: 'agent.enrolment_token_revoked', payload: { kind: 'reusable', devicesEnrolled: 7 } }));
    await expect(service.revokeToken(manager, TENANT, 'op', '00000000-0000-4000-8000-000000000002')).rejects.toMatchObject({ status: 400 });
    await expect(service.revokeToken(manager, TENANT, 'op', 'not-a-uuid')).rejects.toMatchObject({ status: 400 });
  });

  it('lists tokens without plaintext or hash', async () => {
    const { manager } = adminManager();
    const now = Date.now();
    manager.find = jest.fn(async () => [
      { id: 'a', kind: 'reusable', label: 'w1', deviceGroup: 'g', maxDevices: 2, useCount: 2, tokenHash: 'ab'.repeat(32),
        expiresAt: new Date(now + 86400_000), usedAt: null, revokedAt: null, createdBy: 'op', createdAt: new Date(now) },
      { id: 'b', kind: 'single_use', label: null, deviceGroup: null, maxDevices: null, useCount: 0, tokenHash: 'cd'.repeat(32),
        expiresAt: new Date(now + 86400_000), usedAt: null, revokedAt: null, createdBy: 'op', createdAt: new Date(now) },
    ]);
    const all = await build({}).service.listTokens(manager, TENANT, { includeInactive: true });
    expect(all.map((t: any) => [t.id, t.status])).toEqual([['a', 'exhausted'], ['b', 'active']]);
    expect(JSON.stringify(all)).not.toMatch(/abab|cdcd|token_hash|tokenHash/);
    expect((await build({}).service.listTokens(manager, TENANT)).map((t: any) => t.id)).toEqual(['b']);
  });
});

describe('enrolment hardening (round 7)', () => {
  it('a refused enrolment is audited in the token\'s tenant, throttled, outside the rolled-back transaction', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource } = fakeDb(hash, { expired: true });
    const { service } = build(dataSource);
    const records: any[] = [];
    (service as any).agentAudit = { recordThrottled: async (t: string, k: string, e: any) => { records.push({ t, k, e }); } };
    const req = agentRequest(token);
    await expect(service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({ t: TENANT, k: `enrol|${req.deviceId}`, e: {
      action: 'agent.enrolment_refused', actor: `device:${req.deviceId}`, payload: { reason: 'Enrolment refused', status: 403, hostname: 'laptop-1' } } });
  });

  it('a malformed CSR is refused with a fixed message (the parser\'s reason stays in the log)', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const { dataSource } = fakeDb(hash);
    const req = agentRequest(token);
    const body = { ...req.body, csr: Buffer.from('3003020100', 'hex').toString('base64') };
    const err = await build(dataSource).service.enrol(body, { ...req.sig, rawBody: undefined }).catch((e) => e);
    expect(err.status).toBe(400);
    expect(String(err.message)).toBe('csr rejected: not a valid PKCS#10 request self-signed by public_key.');
  });

  it('SR-20: a hostname with CR/LF, spaces or markup is refused before anything is written', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    for (const hostname of ['laptop\r\nForged: log line', '<img src=x>', 'a b', '', 'x'.repeat(300)]) {
      const { dataSource, state } = fakeDb(hash);
      const req = agentRequest(token);
      const err = await build(dataSource).service.enrol({ ...req.body, hostname }, { ...req.sig, rawBody: undefined }).catch((e) => e);
      expect(err.status).toBe(400);
      expect(state.used).toBe(false);
    }
  });

  it('SR-09: a revoked device is refused with any token, before the token is touched', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const req = agentRequest(token);
    const { dataSource, state } = fakeDb(hash, { kind: 'reusable', maxDevices: 10,
      existingAgent: { deviceId: req.deviceId, publicKey: req.pub.toString('hex'), status: 'revoked' } });
    await expect(build(dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
    expect(state.useCount).toBe(0);
  });

  it('SR-09: a device whose certificate an operator revoked cannot re-enrol with the reusable fleet token; renewal supersession can', async () => {
    const { token, hash } = generateEnrolmentToken(TENANT);
    const req = agentRequest(token);
    const revoked = fakeDb(hash, { kind: 'reusable', maxDevices: 10, revokedCertReason: 'laptop stolen' });
    await expect(build(revoked.dataSource).service.enrol(req.body, req.sig)).rejects.toMatchObject({ status: 403 });
    expect(revoked.state.certs).toHaveLength(0);
    const superseded = fakeDb(hash, { kind: 'reusable', maxDevices: 10, revokedCertReason: 'superseded' });
    await expect(build(superseded.dataSource).service.enrol(req.body, req.sig)).resolves.toMatchObject({ accepted: true });
  });

  it('SR-09: revokeDevice revokes the agent and its certificates, audited; unknown devices are 404', async () => {
    const updates: any[] = [];
    const manager: any = { update: async (e: any, where: any, v: any) => { updates.push({ e: e?.name, where, v }); return { affected: e?.name === 'DeviceAgent' ? 1 : 2 }; } };
    const { service, audit } = build({});
    await expect(service.revokeDevice(manager, TENANT, 'admin', 'DEV-0123456789ABCDEF', 'stolen')).resolves.toEqual({ certificates: 4 });
    expect(updates[0]).toMatchObject({ e: 'DeviceAgent', where: { tenantId: TENANT, deviceId: 'DEV-0123456789ABCDEF' }, v: { status: 'revoked' } });
    expect(updates.slice(1, 3).map((u) => u.where.status)).toEqual(['issued', 'pending']);
    expect(updates[1].v).toMatchObject({ status: 'revoked', revocationReason: 'device revoked: stolen' });
    // Round 11: the inventory row no longer shows the device as enrolled.
    expect(updates[3]).toMatchObject({ e: 'Endpoint', where: { tenantId: TENANT, deviceId: 'DEV-0123456789ABCDEF' }, v: { enrollmentStatus: 'revoked' } });
    expect(audit.append).toHaveBeenCalledWith(manager, expect.objectContaining({ action: 'agent.device_revoked', targetId: 'DEV-0123456789ABCDEF' }));
    const none: any = { update: async () => ({ affected: 0 }) };
    await expect(service.revokeDevice(none, TENANT, 'admin', 'DEV-FFFFFFFFFFFFFFFF', '')).rejects.toMatchObject({ status: 404 });
  });
});
