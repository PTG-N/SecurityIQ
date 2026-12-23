/**
 * Lane agentctl services against a real Postgres 16 with forced RLS, as the
 * application role. Runs only when DATABASE_URL is set (CI:
 * .github/workflows/api.yml, postgres job); otherwise skipped.
 *
 * Proves: the command guard (kill switch, safe mode, protected device with a
 * single-use two-person override, protected process, rate limit, blast
 * radius with approval and waves), the two-person CHECK, the composed
 * agentctl section, uninstall tokens, tamper and silence alerts, update
 * rings and the automatic rollback, and tenant isolation.
 */
import { generateKeyPairSync, randomUUID, sign as edSign, verify as edVerify } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { Alert } from '../../entities';
import { AlertsService } from '../alerts/alerts.service';
import { GuardRefusedError } from '../agent-control/wire/guard-hooks';
import { AgentGuardService } from './guard.service';
import { AgentRolloutService } from './rollout.service';
import { AgentTamperService } from './tamper.service';
import { SYSTEM_ACTOR } from './guard-core';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

describeDb('agent guard (Postgres, forced RLS)', () => {
  jest.setTimeout(120_000);
  const A = randomUUID();
  const B = randomUUID();
  const DEV = `GUARD-${randomUUID().slice(0, 8).toUpperCase()}`;
  const DEV2 = `${DEV}-2`;
  const DEV3 = `${DEV}-3`;
  let owner: DataSource;
  let ds: DataSource;
  const audit = { append: jest.fn(async () => ({})) } as any;
  const published: Array<{ group: string | null; sections: Record<string, unknown> }> = [];
  const policies = {
    targetFor: jest.fn(async () => null),
    publish: jest.fn(async (_m: unknown, _t: string, _a: string, sections: Record<string, unknown>, group: string | null) => {
      published.push({ group, sections });
      return { version: String(published.length) };
    }),
  } as any;
  const issued: any[] = [];
  const commands = {
    issue: jest.fn(async (m: EntityManager, input: any) => {
      const [c] = await m.query(`INSERT INTO agent_command (tenant_id, device_id, type, params, issued_by, issued_at, expires_at, signature)
        VALUES ($1, $2, $3, $4::jsonb, $5, now(), now() + interval '5 minutes', 'sig') RETURNING id`,
      [input.tenantId, input.deviceId, input.type, JSON.stringify(input.params), input.actor]);
      issued.push({ ...input, id: c.id });
      return { id: c.id };
    }),
  } as any;
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const keys = {
    signerForDevice: async () => ({ signer: { algorithm: 'ed25519', sign: async (b: Buffer) => edSign(null, b, privateKey) }, validUntil: null }),
    signerFor: async () => ({ algorithm: 'ed25519', sign: async (b: Buffer) => edSign(null, b, privateKey) }),
  } as any;
  const moduleRef = { get: () => commands } as any;
  let guard: AgentGuardService;
  let rollouts: AgentRolloutService;
  let tamper: AgentTamperService;

  function inTenant<T>(t: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => { await m.query(`SELECT set_config('app.tenant_id', $1, true)`, [t]); return fn(m); });
  }
  const check = (type: string, device: string, params: Record<string, string> = {}, actor = 'u-admin') =>
    inTenant(A, (m) => guard.check(m, { tenantId: A, deviceId: device, type, params, actor }));
  async function refusedRule(p: Promise<unknown>): Promise<string> {
    try {
      await p;
      return 'allowed';
    } catch (err) {
      if (err instanceof GuardRefusedError) return err.rule;
      throw err;
    }
  }

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `g-${t.slice(0, 8)}`, 'guard spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, entities: [Alert], logging: ['error'] });
    await ds.initialize();
    guard = new AgentGuardService(ds, audit, policies, moduleRef, keys);
    rollouts = new AgentRolloutService(ds, audit, moduleRef, guard);
    tamper = new AgentTamperService(ds, new AlertsService({} as any), guard);
    await inTenant(A, async (m) => {
      for (const [d, group] of [[DEV, null], [DEV2, 'g1'], [DEV3, null]]) {
        await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status, device_group)
          VALUES ($1, $2, 'pk', $3, 'linux', '1.0.0', now() - interval '1 day', now(), 'active', $4)`, [A, d, d.toLowerCase(), group]);
        await m.query(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, module_health) VALUES ($1, $2, now(), $3::jsonb)`,
          [A, d, JSON.stringify([{ module: 'respond', state: 'healthy' }, { module: 'agentctl', state: 'healthy' }])]);
      }
    });
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  it('allows an ordinary command; a forged guardOverride is refused and recorded', async () => {
    expect(await refusedRule(check('BLOCK_HASH', DEV, { sha256: 'ab'.repeat(32) }))).toBe('allowed');
    expect(await refusedRule(check('BLOCK_HASH', DEV, { sha256: 'ab'.repeat(32), guardOverride: 'x' }))).toBe('override_forged');
    const d = await inTenant(A, (m) => guard.decisions(m, A, { outcome: 'refused' }));
    expect(d.items.some((i: any) => i.rule === 'override_forged' && i.device_id === DEV)).toBe(true);
  });

  it('kill switch: two people, then the feature is refused fleet-wide and the section carries it', async () => {
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'kill_switch', reason: 'bad firewall rule set', feature: 'process_block', engage: true }));
    await expect(inTenant(A, (m) => guard.approveRequest(m, A, 'u-admin', req.id))).rejects.toThrow(/Two-person/);
    await expect(owner.query(`UPDATE agent_guard_request SET decided_by = requested_by WHERE id = $1`, [req.id])).rejects.toThrow(/two_person/);
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    expect(await refusedRule(check('BLOCK_HASH', DEV, { sha256: 'ab'.repeat(32) }))).toBe('kill_switch');
    expect(await refusedRule(check('UNBLOCK_HASH', DEV, { sha256: 'ab'.repeat(32) }))).toBe('allowed');
    const last = published[published.length - 1];
    expect((last.sections.agentctl as any).kill_switches).toEqual(['process_block']);
    const off = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'kill_switch', reason: 'fixed', feature: 'process_block', engage: false }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', off.id));
    expect(await refusedRule(check('BLOCK_HASH', DEV, { sha256: 'ab'.repeat(32) }))).toBe('allowed');
  });

  it('protected device: refused, then one approved override is used once', async () => {
    await inTenant(A, (m) => guard.addProtected(m, A, 'u-admin', { kind: 'device', value: DEV, reason: 'domain controller' }));
    expect(await refusedRule(check('ISOLATE_ENDPOINT', DEV))).toBe('protected_device');
    expect(await refusedRule(check('SCAN_PATH', DEV, { path: '/tmp' }))).toBe('allowed');
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'protected_override', reason: 'active ransomware', device_id: DEV, command_type: 'ISOLATE_ENDPOINT' }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    const r = await check('ISOLATE_ENDPOINT', DEV);
    expect(r?.addParams?.guardOverride).toBe(req.id);
    expect(await refusedRule(check('ISOLATE_ENDPOINT', DEV))).toBe('protected_device');
    const prot = await inTenant(A, (m) => guard.protectedAssets(m, A));
    expect(prot.protected_devices).toEqual([DEV]);
    expect((published[published.length - 1].sections.agentctl as any).protected.devices).toEqual([DEV]);
    await inTenant(A, (m) => guard.addProtected(m, A, 'u-admin', { kind: 'process', value: 'lsass.exe', reason: 'never kill' }));
    expect(await refusedRule(check('TERMINATE_PROCESS', DEV3, { pid: '100', processName: 'LSASS.EXE' }))).toBe('protected_asset');
  });

  it('group safe mode refuses enforcing commands, keeps isolation', async () => {
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'group_safe_mode', reason: 'maintenance', device_group: 'g1', engage: true }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    expect(await refusedRule(check('BLOCK_HASH', DEV2, { sha256: 'cd'.repeat(32) }))).toBe('safe_mode');
    expect(await refusedRule(check('ISOLATE_ENDPOINT', DEV2))).toBe('allowed');
    const g1 = published.filter((p) => p.group === 'g1').pop()!;
    expect((g1.sections.agentctl as any).safe_mode).toBe(true);
    const def = published.filter((p) => p.group === null).pop()!;
    expect((def.sections.agentctl as any).safe_mode).toBe(false);
  });

  it('rate limit per device and blast radius with approval and waves; hard limits refuse settings', async () => {
    await expect(inTenant(A, (m) => guard.updateSettings(m, A, 'u-admin', { rate_limits: { per_device_per_hour: 101 } }))).rejects.toThrow(/hard limit/);
    await inTenant(A, (m) => guard.updateSettings(m, A, 'u-admin', { rate_limits: { per_device_per_hour: 1 }, blast_radius: { max_devices: 1 } }));
    await inTenant(A, (m) => m.query(`INSERT INTO agent_command (tenant_id, device_id, type, params, issued_by, issued_at, expires_at, signature)
      VALUES ($1, $2, 'BLOCK_HASH', '{}'::jsonb, 'u-admin', now(), now() + interval '5 minutes', 'sig')`, [A, DEV3]));
    expect(await refusedRule(check('QUARANTINE_FILE', DEV3, { path: '/tmp/x' }))).toBe('rate_limit_device');
    await inTenant(A, (m) => m.query(`INSERT INTO agent_command (tenant_id, device_id, type, params, issued_by, issued_at, expires_at, signature)
      VALUES ($1, $2, 'INSTALL_PATCHES', '{}'::jsonb, 'u-admin', now(), now() + interval '5 minutes', 'sig')`, [A, DEV]));
    expect(await refusedRule(check('INSTALL_PATCHES', DEV3, { patchIds: 'kb1' }))).toBe('blast_radius_needs_approval');
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'blast_radius', reason: 'patch tuesday',
      command_type: 'INSTALL_PATCHES', max_devices: 5, wave_size: 1, wave_interval_minutes: 30 }));
    await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    expect(await refusedRule(check('INSTALL_PATCHES', DEV3, { patchIds: 'kb1' }))).toBe('blast_radius_wave_full');
    await inTenant(A, (m) => guard.updateSettings(m, A, 'u-admin', { rate_limits: { per_device_per_hour: 20 }, blast_radius: { max_devices: 10 } }));
    const needs = await inTenant(A, (m) => guard.decisions(m, A, { outcome: 'needs_approval' }));
    expect(needs.items.some((i: any) => i.rule === 'blast_radius_needs_approval')).toBe(true);
  });

  it('uninstall token: signed by the device key, secret only for the two people', async () => {
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'uninstall_token', reason: 'decommission laptop', device_id: DEV3, validity_minutes: 60 }));
    const ok = await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id));
    const token = String(ok.result.token);
    expect(token.startsWith('siq-ut1.')).toBe(true);
    const [, p, s] = token.split('.');
    const payload = Buffer.from(p, 'base64url');
    expect(edVerify(null, payload, publicKey, Buffer.from(s, 'base64url'))).toBe(true);
    expect(payload.toString()).toContain(`${DEV3.length}:${DEV3}\n`);
    await expect(inTenant(A, (m) => guard.requestSecret(m, A, 'u-other', req.id))).rejects.toThrow(/requester and the approver/);
    expect((await inTenant(A, (m) => guard.requestSecret(m, A, 'u-admin', req.id))).token).toBe(token);
    const list = await inTenant(A, (m) => guard.requests(m, A, { kind: 'uninstall_token' }));
    expect(JSON.stringify(list)).not.toContain(token);
  });

  it('offline codes: verifier issued once delivered state is unknown; code revealed only after delivery', async () => {
    const n = await inTenant(A, (m) => guard.offlineCodesFor(m, A, 10));
    expect(n).toBeGreaterThan(0);
    const cmd = issued.find((c) => c.type === 'SET_UNINSTALL_CODE' && c.deviceId === DEV3);
    expect(cmd.params.generation).toBe('g1');
    expect(cmd.actor).toBe(SYSTEM_ACTOR);
    const req = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'offline_code', reason: 'device offline in the field', device_id: DEV3 }));
    await expect(inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req.id))).rejects.toThrow(/not confirmed/);
    await owner.query(`UPDATE agent_command SET status = 'succeeded' WHERE id = $1`, [cmd.id]);
    await inTenant(A, (m) => guard.offlineCodesFor(m, A, 10));
    const req2 = await inTenant(A, (m) => guard.createRequest(m, A, 'u-admin', { kind: 'offline_code', reason: 'device offline in the field', device_id: DEV3 }));
    const ok = await inTenant(A, (m) => guard.approveRequest(m, A, 'u-approver', req2.id));
    expect(ok.result.code).toMatch(/^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$/);
    const { offlineCodeVerifier } = await import('./guard-core');
    expect(offlineCodeVerifier(String(ok.result.code), DEV3, 'g1')).toBe(cmd.params.codeVerifier);
  });

  it('tamper events and unexpected silence become alerts; a planned stop does not', async () => {
    await inTenant(A, async (m) => {
      await m.query(`INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event, received_at)
        VALUES ($1, $2, 'AGENT', 'agent_tamper', 'high', now(), $3, $4::jsonb, now())`, [A, `t-${DEV}`, DEV, JSON.stringify({ kind: 'agent_killed' })]);
      await m.query(`UPDATE device_agent SET last_heartbeat_at = now() - interval '2 hours' WHERE tenant_id = $1 AND device_id IN ($2, $3)`, [A, DEV2, DEV3]);
      await m.query(`INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event, received_at)
        VALUES ($1, $2, 'AGENT', 'agent_health', 'info', now() - interval '2 hours', $3, $4::jsonb, now())`,
      [A, `p-${DEV3}`, DEV3, JSON.stringify({ kind: 'planned_stop', purpose: 'uninstall', until: new Date(Date.now() + 3600_000).toISOString() })]);
    });
    const r = await inTenant(A, (m) => tamper.alertsFor(m, A));
    expect(r).toMatchObject({ tamper: 1, silent: 1, planned: 1 });
    const alerts = await owner.query(`SELECT source_rule_id, device_id FROM alert WHERE tenant_id = $1 ORDER BY source_rule_id`, [A]);
    expect(alerts.map((a: any) => `${a.source_rule_id}:${a.device_id}`)).toEqual([`agentctl.silent_unexpected:${DEV2}`, `agentctl.tamper.agent_killed:${DEV}`]);
    await inTenant(A, (m) => tamper.alertsFor(m, A));
    expect((await owner.query(`SELECT count(*)::int AS n FROM alert WHERE tenant_id = $1`, [A]))[0].n).toBe(2);
    await inTenant(A, (m) => m.query(`UPDATE device_agent SET last_heartbeat_at = now() WHERE tenant_id = $1`, [A]));
  });

  it('update rings: offered only to open rings; injected crashes roll back automatically', async () => {
    const V = '2026.12.18.1';
    await inTenant(A, (m) => m.query(`INSERT INTO agent_artifact_release (tenant_id, kind, version, version_key, platform, arch, sha256, size, published_by)
      VALUES ($1, 'ARTIFACT_KIND_AGENT_BINARY', $2, '{2026,12,18,1}', 'linux', 'any', $3, 10, 'u-admin')`, [A, V, 'ef'.repeat(32)]));
    const row = { kind: 'ARTIFACT_KIND_AGENT_BINARY', version: V, platform: 'linux', arch: 'any', sha256: 'ef'.repeat(32), size: 10 };
    const ro = await inTenant(A, (m) => rollouts.create(m, A, 'u-admin', { version: V, rings: [{ name: 'pilot', percent: 1 }, { name: 'broad', percent: 100 }], pilot_groups: ['g1'] }));
    expect(await inTenant(A, (m) => rollouts.filter(m, A, DEV2, 'g1', 'linux', [row]))).toHaveLength(1);
    // Pinned group: never past its pin.
    await inTenant(A, (m) => rollouts.setPin(m, A, 'u-admin', { device_group: 'pinned', version: V }));
    expect((await inTenant(A, (m) => rollouts.filter(m, A, DEV, 'pinned', 'linux', [])))[0]?.version).toBe(V);
    // The device was offered the version and crashed twice since the ring opened.
    await inTenant(A, async (m) => {
      await m.query(`UPDATE agent_heartbeat SET update_notices = $3::jsonb WHERE tenant_id = $1 AND device_id = $2`,
        [A, DEV2, JSON.stringify({ ARTIFACT_KIND_AGENT_BINARY: { version: V, at: new Date().toISOString() } })]);
      for (const i of [1, 2]) {
        await m.query(`INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event, received_at)
          VALUES ($1, $2, 'AGENT', 'agent_tamper', 'high', now(), $3, $4::jsonb, now())`, [A, `k${i}-${DEV2}`, DEV2, JSON.stringify({ kind: 'agent_killed' })]);
      }
    });
    const out = await inTenant(A, (m) => rollouts.evaluate(m, A));
    expect(out).toEqual([expect.objectContaining({ id: ro.id, state: 'rolled_back' })]);
    const rb = issued.filter((c) => c.type === 'ROLLBACK_AGENT_UPDATE');
    expect(rb).toEqual([expect.objectContaining({ deviceId: DEV2, actor: SYSTEM_ACTOR, params: { version: V, sha256: 'ef'.repeat(32) } })]);
    expect(await inTenant(A, (m) => rollouts.filter(m, A, DEV2, 'g1', 'linux', [row]))).toHaveLength(0);
    const list = await inTenant(A, (m) => rollouts.list(m, A));
    expect(list.items[0]).toMatchObject({ state: 'rolled_back', state_reason: expect.stringMatching(/crash rate/) });
  });

  it('another tenant sees none of it', async () => {
    const d = await inTenant(B, (m) => guard.decisions(m, B, {}));
    expect(d.total).toBe(0);
    expect((await inTenant(B, (m) => guard.protectedAssets(m, B))).items).toEqual([]);
    expect((await inTenant(B, (m) => rollouts.list(m, B))).items).toEqual([]);
  });
});
