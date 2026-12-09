import { X509Certificate, generateKeyPairSync } from 'crypto';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { loadAgentControlConfig } from './agent-control.config';
import { deviceCaFrom } from './keys/providers';
import { deviceIdFromPublicKey, rawPublicKey } from './wire/ed25519';
import { buildCsr, buildSelfSignedCa, localCaSigner, parseAndVerifyCsr, parseCaCertificate } from './wire/x509';

const TENANT = '11111111-1111-4111-8111-111111111111';
const DAY = 86400_000;

function setup(opts: { ca?: boolean; agentStatus?: string; caCurve?: 'ed25519' | 'p256' } = {}) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const deviceId = deviceIdFromPublicKey(pub);
  const caKey = opts.caCurve === 'p256'
    ? generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
    : generateKeyPairSync('ed25519').privateKey;
  const ca = parseCaCertificate(Buffer.from(buildSelfSignedCa(caKey, 'Test CA', new Date(), 365 * 86400)));
  const deviceCa = { caFor: jest.fn(async () => (opts.ca === false ? null : deviceCaFrom(ca, localCaSigner(caKey), 30 * 86400))) };

  const certs: any[] = [];
  const agent = { tenantId: TENANT, deviceId, publicKey: pub.toString('hex'), status: opts.agentStatus ?? 'active' };
  const manager: any = {
    query: async () => [],
    findOne: async (e: any, q: any) => {
      if (e?.name === 'DeviceAgent') return q.where.deviceId === deviceId ? agent : null;
      if (e?.name === 'AgentCertificate') {
        const live = certs.filter((c) => c.status === 'issued' && !c.revokedAt && c.notAfter > new Date()
          && (!q.where.fingerprintSha256 || c.fingerprintSha256 === q.where.fingerprintSha256));
        return live.sort((a, b) => b.notAfter - a.notAfter)[0] ?? null;
      }
      return null;
    },
    create: (_e: any, v: any) => ({ ...v }),
    insert: async (e: any, v: any) => { if (e?.name === 'AgentCertificate') certs.push(v); },
  };
  const dataSource: any = { transaction: async (fn: any) => fn(manager) };
  const audit = { append: jest.fn(async () => ({})) };
  const service = new AgentEnrolmentService(dataSource, loadAgentControlConfig({ NODE_ENV: 'test' }), {} as any, deviceCa as any, audit as any);

  /** A current certificate issued `ageDays` ago with a 30-day life. */
  const current = (ageDays: number, fp = 'aa'.repeat(32)) => {
    const notBefore = new Date(Date.now() - ageDays * DAY);
    const c = { tenantId: TENANT, deviceId, status: 'issued', serial: 'old', fingerprintSha256: fp,
      notBefore, notAfter: new Date(notBefore.getTime() + 30 * DAY), revokedAt: null };
    certs.push(c);
    return c;
  };
  const device = (fp?: string) => ({ tenantId: TENANT, deviceId, platform: 'linux', certificateFingerprint: fp });
  const csr = (cn = deviceId, key = privateKey) => ({ csr: buildCsr(key, cn).toString('base64') });
  return { service, certs, current, device, csr, ca, audit, deviceId, deviceCa };
}

describe('certificate renewal', () => {
  it('issues a new certificate with the same CN once 70% of the lifetime has passed, and audits the supersession', async () => {
    const t = setup();
    t.current(25, 'bb'.repeat(32));
    const res = await t.service.renew(t.device('bb'.repeat(32)), t.csr());
    const leaf = new X509Certificate(Buffer.from(res.client_certificate, 'base64'));
    expect(leaf.subject).toContain(`CN=${t.deviceId}`);
    expect(leaf.verify(t.ca.x509.publicKey)).toBe(true);
    expect(t.certs).toHaveLength(2);
    expect(t.certs[1]).toMatchObject({ status: 'issued', deviceId: t.deviceId });
    // The superseded certificate is NOT revoked yet: the grace period covers a lost response.
    expect(t.certs[0].status).toBe('issued');
    expect(t.audit.append).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      action: 'agent.certificate_renewed',
      payload: expect.objectContaining({ previousSerial: 'old', previousRevokedAfter: expect.any(String) }),
    }));
  });

  it('works with a P-256 (Key Vault style) CA and an Ed25519 device key', async () => {
    const t = setup({ caCurve: 'p256' });
    t.current(29);
    const res = await t.service.renew(t.device(), t.csr());
    const leaf = new X509Certificate(Buffer.from(res.client_certificate, 'base64'));
    expect(leaf.verify(t.ca.x509.publicKey)).toBe(true);
    expect(leaf.publicKey.asymmetricKeyType).toBe('ed25519');
  });

  it('refuses when renewal is not due (409)', async () => {
    const t = setup();
    t.current(5);
    await expect(t.service.renew(t.device(), t.csr())).rejects.toMatchObject({ status: 409 });
    expect(t.certs).toHaveLength(1);
  });

  it('judges the PRESENTED certificate, so a lost response can be retried with the old one', async () => {
    const t = setup();
    t.current(25, 'cc'.repeat(32));
    await t.service.renew(t.device('cc'.repeat(32)), t.csr());
    // The newest certificate is fresh, but the agent still presents the old one.
    await expect(t.service.renew(t.device('cc'.repeat(32)), t.csr())).resolves.toBeDefined();
    expect(t.certs).toHaveLength(3);
  });

  it.each([
    ['no current certificate', (_t: any) => undefined, 403],
    ['presented certificate unknown', (t: any) => { t.current(25); return 'dd'.repeat(32); }, 403],
  ])('refuses: %s', async (_n, prep, status) => {
    const t = setup();
    const fp = (prep as any)(t);
    await expect(t.service.renew(t.device(fp), t.csr())).rejects.toMatchObject({ status });
  });

  it('refuses a CSR for another CN or another key, and a revoked device', async () => {
    const t = setup();
    t.current(25);
    await expect(t.service.renew(t.device(), t.csr('DEV-FFFFFFFFFFFFFFFF'))).rejects.toMatchObject({ status: 400 });
    const other = generateKeyPairSync('ed25519').privateKey;
    await expect(t.service.renew(t.device(), t.csr(t.deviceId, other))).rejects.toMatchObject({ status: 400 });
    await expect(t.service.renew(t.device(), { csr: 'not base64!' })).rejects.toMatchObject({ status: 400 });
    const r = setup({ agentStatus: 'revoked' });
    r.current(25);
    await expect(r.service.renew(r.device(), r.csr())).rejects.toMatchObject({ status: 403 });
  });

  it('answers 503 (not 501) and keeps the current certificate when no CA is available', async () => {
    const t = setup({ ca: false });
    t.current(25);
    await expect(t.service.renew(t.device(), t.csr())).rejects.toMatchObject({ status: 503 });
    expect(t.certs).toHaveLength(1);
    expect(t.certs[0].status).toBe('issued');
  });

  it('revoke-on-supersede: revokes only after the grace period, and audits each revocation', async () => {
    const t = setup();
    const calls: any[] = [];
    const m: any = { query: async (sql: string, params: any[]) => { calls.push({ sql, params }); return [[{ id: 'c1', device_id: t.deviceId, serial: 's' }], 1]; } };
    expect(await t.service.revokeSuperseded(m, TENANT)).toBe(1);
    expect(calls[0].params).toEqual([TENANT, 86400]);
    expect(calls[0].sql).toMatch(/n\.created_at > old\.created_at/);
    expect(calls[0].sql).toMatch(/now\(\) - make_interval\(secs => \$2::double precision\)/);
    expect(t.audit.append).toHaveBeenCalledWith(m, expect.objectContaining({
      action: 'agent.certificate_revoked', payload: expect.objectContaining({ reason: 'superseded' }) }));
  });
});

describe('enrolment CSR subject', () => {
  it('parses the CN the Go agent sets (CN=device id)', () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const id = deviceIdFromPublicKey(rawPublicKey(privateKey));
    expect(parseAndVerifyCsr(buildCsr(privateKey, id)).commonName).toBe(id);
  });
});
