/**
 * Experience storage, rollups, score, alerts, retention and tenant
 * isolation against a REAL Postgres (decision 14, batch D1). Runs only when
 * DATABASE_URL is set (CI: .github/workflows/api.yml); migrations run as
 * DATABASE_OWNER_URL, the queries as the app role with forced RLS.
 */
import { randomUUID } from 'crypto';
import { readdirSync } from 'fs';
import { join } from 'path';
import { DataSource, EntityManager } from 'typeorm';
import { bindTenant } from '../agent-tenancy';
import { prepareExperience, storeExperience } from './experience-store';
import { ExperienceService } from './experience.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

describeDb('experience on Postgres (forced RLS)', () => {
  let owner: DataSource;
  let app: DataSource;
  const tenantA = randomUUID();
  const tenantB = randomUUID();
  const dev = `DEV-EXP${randomUUID().replace(/-/g, '').slice(0, 13).toUpperCase()}`;
  const dev2 = `${dev}2`;
  const audits: any[] = [];
  const published: any[] = [];
  const svc = new ExperienceService(
    { append: async (_m: unknown, a: unknown) => { audits.push(a); } } as any,
    { targetFor: async () => ({ version: '3', sections: { respond: '{"allow_hosts":[]}' } }),
      publish: async (_m: unknown, _t: string, _a: string, sections: unknown, group: unknown) => { published.push({ sections, group }); return { version: '4' }; } } as any,
  );

  const inTenant = <T>(t: string, fn: (m: EntityManager) => Promise<T>) => app.transaction(async (m) => { await bindTenant(m, t); return fn(m); });
  const now = () => new Date().toISOString();
  const minutesAgo = (n: number) => new Date(Date.now() - n * 60000).toISOString();
  let seq = 0;
  const key = () => `${Date.now().toString(16).padStart(16, '0')}${(seq++).toString(16).padStart(16, '0')}`;

  function sample(extra: Record<string, unknown> = {}, end = now()) {
    return prepareExperience({ event_type: 'experience_sample', event_key: key(), occurred_at: end, raw_event: {
      window_start: minutesAgo(5), window_end: end, samples: 5, platform: 'linux', os_build: 'ubuntu 24.04', cpu_avg_pct: 20,
      mem_avg_pct: 60, disk_used_pct: 50, disk_queue_avg: 0.2, crashes: 1, hangs: 0, crash_apps: [{ app: 'teams', crashes: 1, hangs: 0 }],
      network_kind: 'wired', gateway_subnet: '10.20.30.0/24', gateway_rtt_ms: 3, gateway_loss_pct: 0, dns_ms: 20, dns_ok: true, ...extra } }) as any;
  }
  function probe(ok: boolean, at = now()) {
    return prepareExperience({ event_type: 'experience_probe', event_key: key(), occurred_at: at, raw_event: { started_at: at, results: [
      { target_id: 'intranet', host: 'intranet.example', via: 'direct', ok, status: ok ? 200 : 503, ttfb_ms: 40, total_ms: 50, slow: false,
        ...(ok ? {} : { error: 'status' }) }] } }) as any;
  }

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const [t, d, g] of [[tenantA, dev, 'site-a'], [tenantA, dev2, 'site-a'], [tenantB, `${dev}B`, null]] as const) {
      await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [t, `exp-${t.slice(0, 8)}`, 'experience spec']);
      await owner.transaction(async (m) => {
        await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', t]);
        await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, device_group)
                       VALUES ($1, $2, 'k', $3, 'linux', 'test', now(), $4)`, [t, d, `host-${d.slice(-4)}`, g]);
      });
    }
    app = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await app.initialize();
  });

  afterAll(async () => {
    await app?.destroy();
    await owner?.destroy();
  });

  it('stores samples and probes once (re-sent events are not rolled up twice)', async () => {
    const s = sample();
    const p = probe(true);
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev, [s, p]));
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev, [s, p])); // the spool re-sends
    const [hour] = await inTenant(tenantA, (m) => m.query('SELECT samples, crashes, cpu_n, device_group FROM experience_device_hour WHERE tenant_id = $1 AND device_id = $2', [tenantA, dev]));
    expect(hour).toMatchObject({ samples: 1, crashes: 1, cpu_n: 1, device_group: 'site-a' });
    const [ph] = await inTenant(tenantA, (m) => m.query('SELECT n, ok_n FROM experience_probe_hour WHERE tenant_id = $1 AND target_id = $2', [tenantA, 'intranet']));
    expect(ph).toMatchObject({ n: 1, ok_n: 1 });
    const [app1] = await inTenant(tenantA, (m) => m.query('SELECT crashes, devices FROM experience_app_hour WHERE tenant_id = $1 AND app = $2', [tenantA, 'teams']));
    expect(app1).toMatchObject({ crashes: 1, devices: [dev] });
  });

  it('scores the device with explainable components and builds the fleet views', async () => {
    const [d] = await inTenant(tenantA, (m) => svc.scores(m, tenantA, dev));
    expect(d.score).toBeGreaterThanOrEqual(90);
    expect(d.components.map((c) => c.name)).toEqual(expect.arrayContaining(['cpu', 'memory', 'disk', 'stability', 'network', 'apps']));
    const ov = await inTenant(tenantA, (m) => svc.overview(m, tenantA));
    expect(ov.fleet.devices).toBe(1);
    expect(ov.by_site[0]).toMatchObject({ key: 'site-a', devices: 1 });
    expect(ov.by_network[0].key).toBe('10.20.30.0/24');
    expect(ov.targets[0]).toMatchObject({ target_id: 'intranet', success_pct: 100 });
    expect(ov.apps[0]).toMatchObject({ app: 'teams', crashes: 1 });
    const detail = await inTenant(tenantA, (m) => svc.device(m, tenantA, dev, 24));
    expect(detail.samples).toHaveLength(1);
    expect(detail.probes).toHaveLength(1);
  });

  it('raises probe_degraded for the group when the target fails, and resolves it when it recovers', async () => {
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev, [probe(false)]));
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev2, [sample(), probe(false)]));
    const r1 = await inTenant(tenantA, (m) => svc.evaluateAlerts(m, tenantA));
    expect(r1.opened).toBe(1);
    const open = await inTenant(tenantA, (m) => svc.alerts(m, tenantA, 'open', 50));
    expect(open).toHaveLength(1);
    expect(open[0]).toMatchObject({ kind: 'probe_degraded', group_key: 'site-a', subject: 'intranet', state: 'open' });
    expect(open[0].detail).toMatchObject({ devices: 2, failed: 2, statuses: [503] });
    // Evaluating again keeps one open alert.
    expect((await inTenant(tenantA, (m) => svc.evaluateAlerts(m, tenantA))).opened).toBe(0);
    const later = new Date(Date.now() + 1000).toISOString();
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev, [probe(true, later)]));
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev2, [probe(true, later)]));
    const r2 = await inTenant(tenantA, (m) => svc.evaluateAlerts(m, tenantA));
    expect(r2.resolved).toBe(1);
    const all = await inTenant(tenantA, (m) => svc.alerts(m, tenantA, '', 50));
    expect(all[0]).toMatchObject({ state: 'resolved', resolution: 'recovered' });
  });

  it('isolates tenants', async () => {
    const rows = await inTenant(tenantB, (m) => m.query('SELECT count(*)::int AS n FROM experience_sample'));
    expect(rows[0].n).toBe(0);
    expect(await inTenant(tenantB, (m) => svc.scores(m, tenantB))).toEqual([]);
    expect(await inTenant(tenantB, (m) => svc.alerts(m, tenantB, '', 50))).toEqual([]);
  });

  it('retention deletes old rows', async () => {
    const old = new Date(Date.now() - 10 * 86400000).toISOString();
    const s = prepareExperience({ event_type: 'experience_sample', event_key: key(), occurred_at: old,
      raw_event: { window_start: old, window_end: old, samples: 1 } }) as any;
    await inTenant(tenantA, (m) => storeExperience(m, tenantA, dev, [s]));
    const count = () => inTenant(tenantA, (m) => m.query('SELECT count(*)::int AS n FROM experience_sample WHERE tenant_id = $1', [tenantA]));
    const before = (await count())[0].n;
    await inTenant(tenantA, (m) => svc.retention(m, tenantA));
    expect((await count())[0].n).toBe(before - 1);
  });

  it('publishes the section for a group, keeping the other sections, audited; refuses what the agent would refuse', async () => {
    const principal = { tenantId: tenantA, userId: 'admin@test' } as any;
    await expect(inTenant(tenantA, (m) => svc.publishPolicy(m, principal, { device_group: 'site-a',
      policy: { enabled: true, targets: [{ id: 'x', url: 'http://plain.example/' }] } }))).rejects.toThrow(/https/);
    const out = await inTenant(tenantA, (m) => svc.publishPolicy(m, principal, { device_group: 'site-a',
      policy: { enabled: true, probe_interval: '1m', targets: [{ id: 'intranet', url: 'https://intranet.example/health?token=abc' }] } }));
    expect(out).toMatchObject({ device_group: 'site-a', version: '4', sections: ['respond', 'experience'] });
    expect(published[0].sections.respond).toBe('{"allow_hosts":[]}');
    expect(audits[0]).toMatchObject({ action: 'experience.policy_published', payload: { deviceGroup: 'site-a', targets: [{ id: 'intranet', host: 'intranet.example' }] } });
    expect(JSON.stringify(audits[0])).not.toContain('token=abc');
  });
});
