/**
 * Decision 15 (itops) services against a real Postgres 16 with forced RLS,
 * as the application role. Runs only when DATABASE_URL is set (CI:
 * .github/workflows/api.yml, postgres job); otherwise skipped. Migrations
 * run with DATABASE_OWNER_URL when set, else DATABASE_URL.
 *
 * Seeds agent data the way the agent paths store it (device_agent,
 * agent_heartbeat, posture_snapshot with the hardware table, rule_result,
 * patch_status in security_event, vuln_device_inventory) and checks every
 * service reads it, writes only its own records, and sees nothing of
 * another tenant.
 */
import { randomUUID } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { AgentJobsService } from './agent-jobs.service';
import { FleetOpsService } from './fleet-ops.service';
import { HygieneService } from './hygiene.service';
import { MaintenanceWindowService } from './maintenance-window.service';
import { PatchService } from './patch.service';
import { SoftwareDeploymentService } from './software-deployment.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

describeDb('itops services (Postgres, forced RLS)', () => {
  jest.setTimeout(120_000);
  const A = randomUUID();
  const B = randomUUID();
  const DEV = `ITOPS-${randomUUID().slice(0, 8).toUpperCase()}`;
  const DEV2 = `${DEV}-2`;
  const LEGACY = `${DEV}-DIR`;
  let owner: DataSource;
  let ds: DataSource;
  const audit = { append: jest.fn(async () => ({})) } as any;
  const published: Array<{ group: string | null; sections: Record<string, string> }> = [];
  const policies = {
    targetFor: jest.fn(async () => (published.length ? { version: String(published.length), sections: published[published.length - 1].sections } : null)),
    publish: jest.fn(async (_m: unknown, _t: string, _a: string, sections: Record<string, string>, group: string | null) => {
      published.push({ group, sections }); return { version: String(published.length) };
    }),
  } as any;
  let actionSeq = 0;
  const response = {
    propose: jest.fn(async (p: any, dto: any) => {
      const key = `RESP-ITOPS${++actionSeq}`;
      await inTenant(p.tenantId, (m) => m.query(`INSERT INTO response_action (tenant_id, action_key, action_type, target_type, target_id, mode, status, requested_by, parameters, approved_by)
        VALUES ($1, $2, $3, 'endpoint', $4, 'agent_operation', 'approved', $5, $6::jsonb, '{u-approver}')`, [p.tenantId, key, dto.actionType, dto.targetId, p.userId, JSON.stringify(dto.parameters)]));
      return { actionKey: key, status: 'proposed' };
    }),
  } as any;
  const commands = {
    issueOperatorCommand: jest.fn(async (m: EntityManager, input: any) => {
      const [c] = await m.query(`INSERT INTO agent_command (tenant_id, device_id, type, params, issued_by, issued_at, expires_at, signature)
        VALUES ($1, $2, $3, $4::jsonb, $5, now(), now() + interval '5 minutes', 'sig') RETURNING id, type, status, expires_at`,
      [input.tenantId, input.deviceId, input.type, JSON.stringify(input.params), input.actor]);
      return { id: c.id, type: c.type, status: c.status, expiresAt: c.expires_at };
    }),
  } as any;
  const principal = (t: string, userId = 'u-admin') => ({ tenantId: t, userId, capabilities: new Set<string>(), roles: [] } as any);

  function inTenant<T>(t: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => { await m.query(`SELECT set_config('app.tenant_id', $1, true)`, [t]); return fn(m); });
  }

  const hygiene = new HygieneService(audit);
  const patch = new PatchService(audit, response, commands, policies);
  const windows = new MaintenanceWindowService(audit, policies);
  const software = new SoftwareDeploymentService(audit, response, policies);
  const jobs = new AgentJobsService(audit);
  const fleetOps = new FleetOpsService(audit, hygiene,
    { compliance: async () => [], device: async () => null } as any, { deviceStatus: async () => [] } as any,
    { tenantSigner: async () => ({}) } as any);

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `i-${t.slice(0, 8)}`, 'itops spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await ds.initialize();
    await inTenant(A, async (m) => {
      for (const [d, host] of [[DEV, 'itops-a'], [DEV2, 'itops-b']]) {
        await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status)
          VALUES ($1, $2, 'pk', $3, 'linux', '1.0.0', now() - interval '1 day', now(), 'active')`, [A, d, host]);
        await m.query(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, module_health) VALUES ($1, $2, now(), $3::jsonb)`,
          [A, d, JSON.stringify([{ module: 'patch', state: 'healthy' }, { module: 'software', state: 'healthy' }])]);
        await m.query(`INSERT INTO security_event (tenant_id, event_key, source, event_type, severity, occurred_at, device_id, raw_event)
          VALUES ($1, $2, 'AGENT', 'patch_status', 'high', now(), $3, $4::jsonb)`, [A, `ps-${d}`, d, JSON.stringify({ kind: 'assessment', reason: 'scheduled',
          missing_total: 1, eligible_total: 1, by_severity: { high: 1 }, updates: [{ id: 'apt-openssl-3.0.2-1', name: 'openssl', classification: 'security', severity: 'high', eligible: true, advisories: ['CVE-2024-1'] }] })]);
      }
      await m.query(`INSERT INTO posture_snapshot (tenant_id, device_id, collected_at, agent_version, schema_version, tables) VALUES ($1, $2, now(), '1', '1', $3::jsonb)`, [A, DEV, JSON.stringify({
        hardware: { rows: [{ manufacturer: 'Dell Inc.', model: 'Latitude', cpu_cores: 8, memory_mb: 16000 }], supported: true },
        system_info: { rows: [{ product_name: 'Ubuntu', os_version: '22.04', serial: 'SER1' }], supported: true },
        logged_in_users: { rows: [{ user: 'alice', type: 'local' }], supported: true },
        local_admins: { rows: [{ username: 'alice', source: 'sudo' }], supported: true },
        disk_encryption: { rows: [{ status: 'off', protected: false }], supported: true } })]);
      await m.query(`INSERT INTO rule_result (tenant_id, device_id, rule_id, rule_version, rule_status, name, severity, domain, state, evaluated_at)
        VALUES ($1, $2, 'R1', '1', 'active', 'Firewall', 'high', 'D1', 'pass', now()), ($1, $2, 'R2', '1', 'active', 'Encryption', 'critical', 'D1', 'fail', now())`, [A, DEV]);
      await m.query(`INSERT INTO vuln_device_inventory (tenant_id, device_id, hostname, snapshot_id, collected_at, platform, rows, row_count)
        VALUES ($1, $2, 'itops-a', 's1', now(), 'linux', $3::jsonb, 3)`, [A, DEV, JSON.stringify([
        { source: 'dpkg', name: 'python3.8', version: '3.8.10-0ubuntu1', publisher: 'Ubuntu' },
        { source: 'dpkg', name: 'qbittorrent', version: '4.4.1', publisher: 'x' },
        { source: 'dpkg', name: 'openssl', version: '3.0.2-0ubuntu1', publisher: 'Ubuntu' }])]);
      await m.query(`INSERT INTO endpoint (tenant_id, device_id, hostname, platform) VALUES ($1, $2, 'no-agent-laptop', 'windows')`, [A, LEGACY]);
    });
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  it('assets and asset detail: hardware, agent, users, software hygiene from agent data', async () => {
    const list = await inTenant(A, (m) => hygiene.assets(m, A, {}));
    const a = list.items.find((i: any) => i.deviceId === DEV)!;
    expect(a.hardware).toMatchObject({ manufacturer: 'Dell Inc.', memoryMb: 16000, cpuCores: 8, serial: 'SER1', reported: true });
    expect(a.agent.status).toBe('healthy');
    expect(a.encryption).toBe('off');
    expect(list.items.find((i: any) => i.deviceId === LEGACY)).toMatchObject({ hasAgent: false });
    const d = await inTenant(A, (m) => hygiene.asset(m, A, DEV));
    expect(d.users.localAdmins).toEqual([{ username: 'alice', source: 'sudo' }]);
    expect(d.patches).toMatchObject({ missing: 1 });
    expect(d.software.count).toBe(3);
  });

  it('lifecycle import, baseline policies and assessment find EOL and unauthorized software', async () => {
    const refused = await inTenant(A, (m) => hygiene.syncLifecycle(m, A, 'u-admin', { document: { format: 'securityiq.eol/v1', version: 'x', products: [], extra: 1 } }));
    expect(refused).toMatchObject({ status: 'failed' });
    const ok = await inTenant(A, (m) => hygiene.syncLifecycle(m, A, 'u-admin', { document: { format: 'securityiq.eol/v1', version: '2026.12',
      products: [{ key: 'python', name: 'Python', match: ['python3*'], cycles: [{ cycle: '3.8', eol: '2024-10-07' }] }] } }));
    expect(ok).toMatchObject({ status: 'succeeded', products: 1 });
    const b = await inTenant(A, (m) => hygiene.applyBaseline(m, A, 'u-admin', { categories: ['p2p'] }));
    expect(b.added).toBeGreaterThan(0);
    const again = await inTenant(A, (m) => hygiene.applyBaseline(m, A, 'u-admin', { categories: ['p2p'] }));
    expect(again).toMatchObject({ added: 0 });
    const s = await inTenant(A, (m) => hygiene.assess(m, A, 'u-admin'));
    expect(s).toMatchObject({ eolInstalls: 1, unauthorizedInstalls: 1, devicesWithUnauthorized: 1, hardwareKnown: 1, encryptionOff: 1 });
    const sw = await inTenant(A, (m) => hygiene.software(m, A, { status: 'eol' }));
    expect(sw.items.map((i: any) => i.name)).toEqual(['python3.8']);
    const lc = await inTenant(A, (m) => hygiene.lifecycle(m, A));
    expect(lc.status).toBe('fresh');
    expect(lc.history.map((h: any) => h.status)).toEqual(expect.arrayContaining(['succeeded', 'failed']));
    const pol = await inTenant(A, (m) => hygiene.policies(m, A, {}));
    const deact = await inTenant(A, (m) => hygiene.deactivatePolicy(m, A, 'u-admin', pol.items[0].id));
    expect(deact.active).toBe(false);
  });

  it('users: logged-in users and local administrators', async () => {
    const u = await inTenant(A, (m) => hygiene.users(m, A, {}));
    expect(u.items.map((i: any) => [i.kind, i.user])).toEqual([['logged_in', 'alice'], ['local_admin', 'alice']]);
    expect(u.localAdminAccounts).toEqual([{ user: 'alice', devices: 1 }]);
  });

  it('posture, patch catalogue, recommendations and the on-demand scan command', async () => {
    const dash = await inTenant(A, (m) => patch.dashboard(m, A));
    expect(dash).toMatchObject({ postureReporting: 1, averageScore: 50 });
    const cat = await inTenant(A, (m) => patch.patches(m, A, {}));
    expect(cat.items[0]).toMatchObject({ id: 'apt-openssl-3.0.2-1', missingOn: 2 });
    await inTenant(A, (m) => patch.requiredBaseline(m, A, 'u-admin', 'apt-openssl-3.0.2-1', { required: true }));
    const rec = await inTenant(A, (m) => patch.recommendations(m, A, DEV));
    expect(rec.missingRequired).toEqual(['apt-openssl-3.0.2-1']);
    const scan = await inTenant(A, (m) => patch.scan(m, A, 'u-admin', DEV));
    expect(scan).toMatchObject({ type: 'ASSESS_PATCHES', status: 'queued' });
    const hist = await inTenant(A, (m) => patch.history(m, A, DEV, {}));
    expect(hist.items[0]).toMatchObject({ pass: 1, fail: 1, score: 50 });
  });

  it('maintenance windows: two people; approval publishes the patch section; revoke removes it', async () => {
    const w = await inTenant(A, (m) => windows.propose(m, A, 'u-admin', { name: 'Always', days: ['*'], start: '00:00', end: '24:00', timezone: 'UTC' }));
    await expect(inTenant(A, (m) => windows.approve(m, A, 'u-admin', w.id))).rejects.toThrow(/Separation of duties/);
    const ok = await inTenant(A, (m) => windows.approve(m, A, 'u-approver', w.id));
    expect(ok).toMatchObject({ state: 'approved', policyVersion: '1', openNow: true });
    expect(JSON.parse(published[0].sections.patch)).toEqual({ timezone: 'UTC', maintenance_windows: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'], start: '00:00', end: '24:00' }] });
    const plan = await inTenant(A, (m) => patch.plan(m, A, ['apt-openssl-3.0.2-1']));
    expect(plan.devices.map((d: any) => d.eligible)).toEqual([true, true]);
    // Staged: two waves; wave 2 waits for wave 1; halt withdraws the open actions.
    const r = await inTenant(A, (m) => patch.deployBulk(m, principal(A), 'apt-openssl-3.0.2-1', { waves: 2 }));
    expect(r.rollout).toMatchObject({ state: 'running', totalWaves: 2 });
    await expect(inTenant(A, (m) => patch.release(m, principal(A), r.rollout!.key))).rejects.toThrow(/not finished/);
    const h = await inTenant(A, (m) => patch.halt(m, principal(A), r.rollout!.key, { reason: 'bad patch' }));
    expect(h.state).toBe('halted');
    expect(h.withdrawn).toHaveLength(1);
    const [row] = await inTenant(A, (m) => m.query(`SELECT status, approved_by FROM response_action WHERE tenant_id = $1 AND action_key = $2`, [A, h.withdrawn[0]]));
    expect(row).toEqual({ status: 'rejected', approved_by: [] });
    const rv = await inTenant(A, (m) => windows.revoke(m, A, 'u-admin', w.id, { reason: 'test over' }));
    expect(rv.state).toBe('revoked');
    expect(JSON.parse(published[1].sections.patch)).toEqual({ timezone: 'UTC' });
  });

  it('software deployment catalogue and plan explain every blocker', async () => {
    const e = await inTenant(A, (m) => software.addEntry(m, A, 'u-admin', { software_id: '7zip-23.01', name: '7-Zip' }));
    await expect(inTenant(A, (m) => software.addEntry(m, A, 'u-admin', { software_id: '7zip-23.01', name: '7-Zip' }))).rejects.toThrow(/already exists/);
    const plan = await inTenant(A, (m) => software.plan(m, A, { software_id: '7zip-23.01' }));
    expect(plan.devices[0].blockers).toEqual(expect.arrayContaining(['no signed package for linux']));
    const cat = await inTenant(A, (m) => software.catalog(m, A, {}));
    expect(cat.items[0]).toMatchObject({ softwareId: '7zip-23.01', deployable: false });
    await inTenant(A, (m) => software.deactivate(m, A, 'u-admin', e.id));
    const prov = await inTenant(A, (m) => software.providers(m, A));
    expect(prov.items.map((p: any) => p.platform)).toEqual(['windows', 'linux', 'darwin']);
  });

  it('sync, lifecycle, sensor rollout tickets settle when the device enrols', async () => {
    const s = await inTenant(A, (m) => fleetOps.sync(m, A, 'u-admin'));
    expect(s.created.sort()).toEqual([DEV, DEV2].sort());
    const c = await inTenant(A, (m) => fleetOps.candidates(m, A, {}));
    expect(c.items.map((i: any) => i.candidateKey)).toEqual([LEGACY]);
    const req = await inTenant(A, (m) => fleetOps.requestPilot(m, A, 'u-admin', { candidates: [LEGACY, 'unknown'] }));
    expect(req.requested.map((r: any) => r.state)).toEqual(['requested']);
    expect(req.refused).toHaveLength(1);
    await inTenant(A, (m) => m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, status)
      VALUES ($1, $2, 'pk', 'no-agent-laptop', 'windows', '1.0.0', now(), 'active')`, [A, `${DEV}-NEW`]));
    const st = await inTenant(A, (m) => fleetOps.status(m, A));
    expect(st).toMatchObject({ installed: 1, requested: 0 });
  });

  it('agent jobs: result of a read-only command; cancel only before delivery', async () => {
    const c = await inTenant(A, (m) => commands.issueOperatorCommand(m, { tenantId: A, deviceId: DEV, type: 'RUN_APPROVED_QUERY', params: { queryId: 'processes' }, actor: 'u-admin' })) as any;
    const j = await inTenant(A, (m) => jobs.get(m, A, c.id));
    expect(j).toMatchObject({ state: 'pending', type: 'RUN_APPROVED_QUERY', rows: [] });
    const x = await inTenant(A, (m) => jobs.cancel(m, A, 'u-admin', c.id));
    expect(x).toMatchObject({ state: 'cancelled', commandStatus: 'cancelled' });
    const c2 = await inTenant(A, (m) => commands.issueOperatorCommand(m, { tenantId: A, deviceId: DEV, type: 'RUN_APPROVED_QUERY', params: { queryId: 'users' }, actor: 'u-admin' })) as any;
    await inTenant(A, (m) => m.query(`UPDATE agent_command SET status = 'succeeded', result = $3::jsonb WHERE tenant_id = $1 AND id = $2`,
      [A, c2.id, JSON.stringify({ detail: 'ok', output: { rows: [{ username: 'alice' }], row_count: 1 } })]));
    expect(await inTenant(A, (m) => jobs.get(m, A, c2.id))).toMatchObject({ state: 'succeeded', rowCount: 1, rows: [{ username: 'alice' }] });
    await expect(inTenant(A, (m) => jobs.cancel(m, A, 'u-admin', c2.id))).rejects.toThrow(/succeeded/);
    // A command that is not a read-only job is not a job.
    const scan = await inTenant(A, (m) => commands.issueOperatorCommand(m, { tenantId: A, deviceId: DEV, type: 'ASSESS_PATCHES', params: {}, actor: 'u-admin' })) as any;
    await expect(inTenant(A, (m) => jobs.get(m, A, scan.id))).rejects.toThrow(/No read-only agent job/);
    await expect(inTenant(B, (m) => jobs.get(m, B, c2.id))).rejects.toThrow(/No read-only agent job/);
  });

  it('another tenant sees none of it', async () => {
    const [assets, sw, users, cov, rollouts] = await inTenant(B, (m) => Promise.all([
      hygiene.assets(m, B, {}), hygiene.software(m, B, {}), hygiene.users(m, B, {}), fleetOps.reportingCoverage(m, B), patch.rollouts(m, B)]));
    expect([assets.total, sw.items.length, users.items.length, cov.enrolled, rollouts.items.length]).toEqual([0, 0, 0, 0, 0]);
  });
});
