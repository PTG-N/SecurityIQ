/**
 * App Control (decision 17) against a real Postgres 16 with forced RLS, as
 * the application role. Runs only when DATABASE_URL is set (CI:
 * .github/workflows/api.yml, postgres job); otherwise skipped.
 *
 * Proves: the migration's two-person and separation-of-duties CHECKs, the
 * compile sequence, policy save and rollout through the service, the
 * enforce-only guardrail (protected device, kill switch) of the real
 * agent-guard command guard, device status, events and suggestions from
 * security_event, and tenant isolation.
 */
import { randomUUID } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { capabilitiesFor } from '../../../common/auth/capabilities';
import { Principal } from '../../../common/auth/principal';
import { AgentGuardService } from '../../agent-guard/guard.service';
import { GuardRefusedError } from '../wire/guard-hooks';
import { AppControlService } from './app-control.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

describeDb('App Control (Postgres, forced RLS)', () => {
  jest.setTimeout(120_000);
  const A = randomUUID();
  const B = randomUUID();
  const DEV = `APPC-${randomUUID().slice(0, 8).toUpperCase()}`;
  const DEV2 = `${DEV}-2`;
  const alice: Principal = { userId: 'alice', tenantId: A, roles: ['PLATFORM_ADMIN'], capabilities: capabilitiesFor(['PLATFORM_ADMIN']) };
  const carol: Principal = { userId: 'carol', tenantId: A, roles: ['CISO'], capabilities: capabilitiesFor(['CISO']) };
  let owner: DataSource;
  let ds: DataSource;
  let svc: AppControlService;
  let guard: AgentGuardService;
  const audit = { append: jest.fn(async () => ({})) } as any;
  const policies = {
    targetFor: jest.fn(async () => null),
    publish: jest.fn(async () => ({ version: '1' })),
  } as any;
  const issued: any[] = [];
  const commands = {
    issue: jest.fn(async (m: EntityManager, input: any) => {
      const extra = await guard.check(m, { tenantId: input.tenantId, deviceId: input.deviceId, type: input.type, params: input.params, actor: input.actor });
      issued.push({ ...input, params: { ...input.params, ...(extra?.addParams ?? {}) } });
      return { id: `c-${issued.length}` };
    }),
  } as any;

  function inTenant<T>(t: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => { await m.query(`SELECT set_config('app.tenant_id', $1, true)`, [t]); return fn(m); });
  }

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `ac-${t.slice(0, 8)}`, 'app control spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await ds.initialize();
    guard = new AgentGuardService(ds, audit, policies, { get: () => commands } as any, {} as any);
    svc = new AppControlService(audit, policies, commands);
    await inTenant(A, async (m) => {
      for (const d of [DEV, DEV2]) {
        await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status, device_group)
          VALUES ($1, $2, 'pk', $3, 'windows', '1.0.0', now(), now(), 'active', 'appc')`, [A, d, d.toLowerCase()]);
        await m.query(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, module_health) VALUES ($1, $2, now(), $3::jsonb)`,
          [A, d, JSON.stringify([{ module: 'appcontrol', state: 'healthy', detail: 'policy pilot, mode audit' }])]);
      }
    });
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  const doc = { mode: 'audit', allow: { hashes: [{ id: 'tool', sha256: '12'.repeat(32) }] } };

  it('saves policies with a monotonic VersionEx; audit rollout to two devices dispatches at once', async () => {
    const r1 = await inTenant(A, (m) => svc.savePolicy(m, alice, 'pilot', { document: doc }));
    const r2 = await inTenant(A, (m) => svc.savePolicy(m, alice, 'pilot-enf', { document: { ...doc, mode: 'enforce' } }));
    const [a, b] = [r1.policy_version, r2.policy_version].map((v: string) => Number(v.split('.')[2]) + 65536 * Number(v.split('.')[1]));
    expect(b).toBeGreaterThan(a);
    const r = await inTenant(A, (m) => svc.requestRollout(m, alice, { policy_key: 'pilot', device_group: 'appc' }));
    expect(r).toMatchObject({ status: 'dispatched', mode: 'audit' });
    expect(issued.map((i) => i.deviceId).sort()).toEqual([DEV, DEV2].sort());
  });

  it('the CHECKs refuse an enforce dispatch without a second person and self-approval', async () => {
    const r = await inTenant(A, (m) => svc.requestRollout(m, alice, { policy_key: 'pilot-enf', device_group: 'appc' }));
    expect(r).toMatchObject({ status: 'pending_approval', needs_approval: true });
    await expect(owner.query(`UPDATE app_control_rollout SET status = 'dispatched' WHERE id = $1`, [r.id])).rejects.toThrow(/two_person/);
    await expect(owner.query(`UPDATE app_control_rollout SET approved_by = requested_by WHERE id = $1`, [r.id])).rejects.toThrow(/sod/);
  });

  it('enforce: a protected device is refused by the command guard unless overridden; audit is not gated', async () => {
    await inTenant(A, (m) => guard.addProtected(m, A, 'u-admin', { kind: 'device', value: DEV2, reason: 'finance controller' }));
    const r = await inTenant(A, (m) => svc.requestRollout(m, alice, { policy_key: 'pilot-enf', device_group: 'appc' }));
    issued.length = 0;
    const done = await inTenant(A, (m) => svc.approve(m, carol, r.id, { note: 'CHG-7' }));
    expect(done.status).toBe('dispatched');
    expect(issued.map((i) => i.deviceId)).toEqual([DEV]);
    expect(done.dispatch_summary.refused).toEqual([expect.objectContaining({ device_id: DEV2 })]);
    expect(done.dispatch_summary.refused[0].reason).toMatch(/protected/);
    await expect(inTenant(A, (m) => guard.check(m, { tenantId: A, deviceId: DEV2, type: 'APPLY_APP_CONTROL_POLICY',
      params: { policySha256: 'ab'.repeat(32), mode: 'audit' }, actor: 'x' }))).resolves.toBeUndefined();
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'protected_override', reason: 'pilot enforce',
      device_id: DEV2, command_type: 'APPLY_APP_CONTROL_POLICY' }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    const ok = await inTenant(A, (m) => guard.check(m, { tenantId: A, deviceId: DEV2, type: 'APPLY_APP_CONTROL_POLICY',
      params: { policySha256: 'ab'.repeat(32), mode: 'enforce' }, actor: 'x' }));
    expect(ok?.addParams?.guardOverride).toBe(req.id);
  });

  it('the app_control kill switch exists (widened CHECK) and refuses enforce only', async () => {
    const ks = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'kill_switch', reason: 'too many blocks', feature: 'app_control', engage: true }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', ks.id));
    const refuse = await inTenant(A, (m) => guard.check(m, { tenantId: A, deviceId: DEV, type: 'APPLY_APP_CONTROL_POLICY',
      params: { policySha256: 'ab'.repeat(32), mode: 'enforce' }, actor: 'x' })).then(() => 'allowed', (e) => (e instanceof GuardRefusedError ? e.rule : String(e)));
    expect(refuse).toBe('kill_switch');
    await expect(inTenant(A, (m) => guard.check(m, { tenantId: A, deviceId: DEV, type: 'APPLY_APP_CONTROL_POLICY',
      params: { policySha256: 'ab'.repeat(32), mode: 'audit' }, actor: 'x' }))).resolves.toBeUndefined();
  });

  it('device status, events and suggestions come from agent events; tenant B sees nothing', async () => {
    await inTenant(A, async (m) => {
      const ins = (key: string, type: string, status: string | null, raw: Record<string, unknown>, file: string | null) => m.query(
        `INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event, received_at, response_status, file_path)
         VALUES ($1, $2, 'AGENT', $3, 'low', now(), $4, $5::jsonb, now(), $6, $7)`, [A, key, type, DEV, JSON.stringify(raw), status, file]);
      const sha = JSON.parse((await m.query(`SELECT section_text FROM app_control_policy WHERE policy_key = 'pilot'`))[0].section_text);
      await ins(`s-${DEV}`, 'app_control_status', null, { state: 'applied', policy_sha256: (await m.query(
        `SELECT section_sha256 FROM app_control_policy WHERE policy_key = 'pilot-enf'`))[0].section_sha256, mode: 'enforce', policy_key: 'pilot-enf', method: 'citool' }, null);
      expect(sha.mode).toBe('audit');
      await ins(`a-${DEV}`, 'app_control_event', 'detected', { mode: 'audit', original_file_name: 'contoso-tool.exe', sha256_authenticode: 'ab'.repeat(32),
        signers: [{ publisher_cn: 'Contoso Tools Ltd', issuer_cn: 'Contoso CA', issuer_tbs_sha256: 'cd'.repeat(32) }] }, 'C:\\Users\\a\\Downloads\\contoso-tool.exe');
      await ins(`b-${DEV}`, 'app_control_event', 'blocked', { mode: 'enforce', original_file_name: 'x.exe' }, 'C:\\Users\\a\\x.exe');
    });
    const st = await inTenant(A, (m) => svc.deviceStatus(m, A, DEV));
    expect(st[0]).toMatchObject({ state: 'in_sync', mode: 'enforce', method: 'citool', audits_24h: 1, blocks_24h: 1 });
    expect(st[0].health).toMatchObject({ module: 'appcontrol' });
    const ev = await inTenant(A, (m) => svc.events(m, A, {}));
    expect(ev.map((e: any) => e.outcome).sort()).toEqual(['blocked', 'would_have_been_blocked']);
    const sug = await inTenant(A, (m) => svc.suggestions(m, A, { policy_key: 'pilot' }));
    expect(sug.items).toEqual([expect.objectContaining({ kind: 'publisher', devices: 1 })]);
    const accepted = await inTenant(A, (m) => svc.acceptSuggestions(m, alice, 'pilot', { keys: [sug.items[0].key] }));
    expect(accepted.version).toBe(2);
    expect(await inTenant(B, (m) => svc.listPolicies(m, B))).toEqual([]);
    expect(await inTenant(B, (m) => svc.events(m, B, {}))).toEqual([]);
    expect(await inTenant(B, (m) => svc.deviceStatus(m, B))).toEqual([]);
  });
});
