/**
 * BitLocker escrow and retrieval (decision 17, SME MGT-02.1) against a real
 * Postgres 16 with forced RLS, as the application role. Runs only when
 * DATABASE_URL is set (CI: .github/workflows/api.yml); otherwise skipped.
 *
 * Proves: a sealed message made exactly as the Go agent makes it is opened,
 * stored envelope-encrypted (no plain text in the row) and answered with
 * the agent's fingerprint; only an open BitLocker command of that device is
 * accepted; MGT-02.1 passes once the escrowed protector matches the status;
 * a recovery request needs a reason and a second person (the CHECK refuses
 * self-approval even in SQL), is shown once to the requester only, triggers
 * a rotation, is rate-limited, and every step is audited without the key;
 * tenant isolation.
 */
import { createCipheriv, createECDH, createHmac, hkdfSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { capabilitiesFor } from '../../../common/auth/capabilities';
import { Principal } from '../../../common/auth/principal';
import { BitLockerService } from './bitlocker.service';
import { ESCROW_INFO, LocalEscrowKeyProvider, additionalData } from './escrow-crypto';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

/** The Go agent's escrow.Seal, for the test. */
function agentSeal(publicPoint: Buffer, b: { deviceId: string; commandId: string; volume: string; protectorId: string; keyId: string }, pw: string) {
  const eph = createECDH('prime256v1');
  eph.generateKeys();
  const shared = eph.computeSecret(publicPoint);
  const okm = Buffer.from(hkdfSync('sha256', shared, Buffer.concat([eph.getPublicKey(), publicPoint]), ESCROW_INFO, 64));
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', okm.subarray(0, 32), nonce);
  c.setAAD(additionalData(b));
  const ct = Buffer.concat([c.update(JSON.stringify({ protector_id: b.protectorId, recovery_password: pw })), c.final(), c.getAuthTag()]);
  const fp = createHmac('sha256', okm.subarray(32)).update(b.protectorId).update(Buffer.from([0])).update(pw).digest();
  return { body: { device_id: b.deviceId, command_id: b.commandId, volume: b.volume, protector_id: b.protectorId, key_id: b.keyId,
    ephemeral_public_key: eph.getPublicKey().toString('base64'), nonce: nonce.toString('base64'), ciphertext: ct.toString('base64') }, fp: fp.toString('base64') };
}

describeDb('BitLocker escrow (Postgres, forced RLS)', () => {
  jest.setTimeout(120_000);
  const A = randomUUID();
  const B = randomUUID();
  const DEV = `BL-${randomUUID().slice(0, 8).toUpperCase()}`;
  const PROT = '{6F1D2C3B-0000-4000-8000-00000000000A}';
  const PW = '111111-222222-333333-444444-555555-666666-777777-888888';
  const alice: Principal = { userId: 'alice', tenantId: A, roles: ['IT_OPERATIONS'], capabilities: capabilitiesFor(['IT_OPERATIONS']) };
  const carol: Principal = { userId: 'carol', tenantId: A, roles: ['CISO'], capabilities: capabilitiesFor(['CISO']) };
  let owner: DataSource;
  let ds: DataSource;
  let svc: BitLockerService;
  const audits: any[] = [];
  const audit = { append: jest.fn(async (_m: unknown, e: any) => { audits.push(e); return {}; }) } as any;
  const issued: any[] = [];
  const commands = { issue: jest.fn(async (_m: unknown, input: any) => { issued.push(input); return { id: randomUUID(), type: input.type, status: 'queued' }; }) } as any;
  const policies = { targetFor: jest.fn(async () => null), publish: jest.fn(async () => ({ version: '7' })) } as any;

  function inTenant<T>(t: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => { await m.query(`SELECT set_config('app.tenant_id', $1, true)`, [t]); return fn(m); });
  }

  async function openCommand(type = 'ESCROW_BITLOCKER_KEY'): Promise<string> {
    const [r] = await owner.query(`INSERT INTO agent_command (tenant_id, device_id, type, issued_by, issued_at, expires_at, signature, status)
      VALUES ($1, $2, $3, 'test', now(), now() + interval '10 minutes', 'sig', 'delivered') RETURNING id`, [A, DEV, type]);
    return r.id;
  }

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `bl-${t.slice(0, 8)}`, 'bitlocker spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await ds.initialize();
    svc = new BitLockerService(audit, policies, commands, ds);
    svc.useKeys(new LocalEscrowKeyProvider(mkdtempSync(join(tmpdir(), 'bl-db-keys-')), 'test'));
    await inTenant(A, (m) => m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status)
      VALUES ($1, $2, 'pk', 'laptop-1', 'windows', '1.0.0', now(), now(), 'active')`, [A, DEV]));
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  const device = () => ({ tenantId: A, deviceId: DEV, platform: 'windows' });

  it('opens the agent\'s sealed message, stores it envelope-encrypted and answers the fingerprint', async () => {
    const t = await (svc as any).keys.transport(A);
    const cmd = await openCommand();
    const { body, fp } = agentSeal(t.key.publicPoint, { deviceId: DEV, commandId: cmd, volume: 'C:', protectorId: PROT, keyId: t.keyId }, PW);
    const ack = await svc.agentEscrow(device(), body);
    expect(ack).toMatchObject({ stored: true, fingerprint: fp });
    const [row] = await owner.query(`SELECT ciphertext, wrapped_key, provider FROM bitlocker_recovery_key WHERE id = $1`, [ack.escrow_id]);
    expect(row.provider).toBe('local');
    expect(Buffer.from(row.ciphertext).toString('latin1')).not.toContain('111111');
    expect(JSON.stringify(audits)).not.toContain('111111');
    // Replay for another command, an unknown command or another device: refused.
    await expect(svc.agentEscrow(device(), { ...body, command_id: randomUUID() })).rejects.toThrow(/no open BitLocker command/);
    await expect(svc.agentEscrow({ ...device(), deviceId: 'DEV-OTHER' }, body)).rejects.toThrow();
    const cmd2 = await openCommand();
    await expect(svc.agentEscrow(device(), { ...body, command_id: cmd2 })).rejects.toThrow(/refused/);
  });

  it('MGT-02.1 passes when the status names the escrowed protector', async () => {
    await owner.query(`INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event, received_at)
      VALUES ($1, $2, 'AGENT', 'bitlocker_status', 'info', now(), $3, $4::jsonb, now())`, [A, `bl-${DEV}`, DEV, JSON.stringify({
      volume: 'C:', volume_type: 'os', protection: 'on', conversion: 'encrypted', encryption_method: 'XTS-AES 256', recovery_password: true,
      protectors: [{ id: PROT, type: 'recovery_password' }] })]);
    const f = await inTenant(A, (m) => svc.fleet(m, A));
    const d = f.items.find((i: any) => i.device_id === DEV)!;
    expect(d.compliance).toMatchObject({ state: 'pass', disk_encrypted: true, key_escrowed: true });
    expect(JSON.stringify(f)).not.toContain('111111');
    const csv = await inTenant(A, (m) => svc.complianceCsv(m, A));
    expect(csv).toContain(`${DEV},laptop-1,MGT-02.1,pass`);
  });

  it('two people, one reveal by the requester, rotation, audit without the key', async () => {
    await expect(inTenant(A, (m) => svc.request(m, alice, { device_id: DEV, reason: 'short' }))).rejects.toThrow(/reason/);
    const r = await inTenant(A, (m) => svc.request(m, alice, { device_id: DEV, reason: 'user locked out after a firmware update', ticket: 'INC-1001' }));
    expect(r.status).toBe('pending_approval');
    await expect(inTenant(A, (m) => svc.reveal(m, alice, r.id, '10.0.0.1'))).rejects.toThrow(/pending_approval/);
    await expect(inTenant(A, (m) => svc.approve(m, alice, r.id, {}))).rejects.toThrow(/two people/);
    await expect(owner.query(`UPDATE bitlocker_recovery_request SET approved_by = requested_by WHERE id = $1`, [r.id])).rejects.toThrow(/two_people/);
    await inTenant(A, (m) => svc.approve(m, carol, r.id, { note: 'verified caller' }));
    await expect(inTenant(A, (m) => svc.reveal(m, carol, r.id, '10.0.0.2'))).rejects.toThrow(/only the requester/);
    const shown = await inTenant(A, (m) => svc.reveal(m, alice, r.id, '10.0.0.1'));
    expect(shown).toMatchObject({ recovery_password: PW, protector_id: PROT, rotation: { requested: true } });
    expect(issued.at(-1)).toMatchObject({ type: 'ROTATE_BITLOCKER_KEY', params: { volume: 'c', protectorId: PROT.slice(1, -1).toLowerCase() } });
    await expect(inTenant(A, (m) => svc.reveal(m, alice, r.id, '10.0.0.1'))).rejects.toThrow(/revealed/);
    const viewed = audits.filter((a) => a.action === 'bitlocker.recovery_key_viewed');
    expect(viewed).toHaveLength(1);
    expect(JSON.stringify(audits)).not.toContain('111111');
    const [k] = await owner.query(`SELECT view_count FROM bitlocker_recovery_key WHERE tenant_id = $1 AND device_id = $2 AND superseded_at IS NULL`, [A, DEV]);
    expect(k.view_count).toBe(1);
  });

  it('rate limits per device and isolates tenants', async () => {
    for (let i = 0; i < 2; i++) await inTenant(A, (m) => svc.request(m, alice, { device_id: DEV, reason: `second and third request ${i}` }));
    await expect(inTenant(A, (m) => svc.request(m, alice, { device_id: DEV, reason: 'fourth request for this device' }))).rejects.toThrow(/per device/);
    expect(await inTenant(B, (m) => svc.listRequests(m, B))).toEqual([]);
    expect((await inTenant(B, (m) => svc.fleet(m, B))).items).toEqual([]);
    expect(await inTenant(B, (m) => m.query('SELECT count(*)::int AS n FROM bitlocker_recovery_key'))).toEqual([{ n: 0 }]);
  });
});
