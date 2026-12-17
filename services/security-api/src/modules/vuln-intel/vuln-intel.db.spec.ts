/**
 * CVE matching against a real Postgres 16 (forced RLS, the app role).
 *
 * Runs only when DATABASE_URL is set (CI: .github/workflows/api.yml, the
 * postgres job); otherwise every test is skipped. Migrations run with
 * DATABASE_OWNER_URL when set, else DATABASE_URL.
 *
 * Covers: the offline fixture bundle import (and a tampered bundle refused),
 * agent inventory_snapshot parts through the agent event path, assembly,
 * matching for Ubuntu, Debian, RHEL and Windows devices, severity and KEV,
 * fixed only with a later inventory, reopen, accept, and tenant isolation.
 */
import { randomUUID } from 'node:crypto';
import { cpSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { importBundle } from './feeds/importer';
import { bindTenant, feedGeneration, VulnMatcher } from './matching/matcher';
import { view, VulnIntelService } from './vuln-intel.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;
const FIX = join(__dirname, 'fixtures');

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

function snapshotEvents(deviceId: string, snapshotId: string, os: Record<string, string>, rows: Record<string, string>[], opts: { perPart?: number; complete?: boolean; at?: string } = {}) {
  const per = opts.perPart ?? 2;
  const parts = Math.max(1, Math.ceil(rows.length / per));
  const at = opts.at ?? new Date().toISOString();
  return Array.from({ length: parts }, (_, i) => ({
    event_key: `${snapshotId}-${i}`, event_type: 'inventory_snapshot', severity: 'info', occurred_at: at, device_id: deviceId,
    hostname: `host-${deviceId.slice(-4)}`, module: 'inventory',
    raw_event: { inventory_snapshot: true, table: 'software', snapshot_id: snapshotId, part: i + 1, parts, row_count: rows.length,
      collected_at: at, complete: opts.complete !== false, os, rows: rows.slice(i * per, (i + 1) * per) },
  }));
}

describeDb('vuln-intel CVE matching (Postgres)', () => {
  jest.setTimeout(120_000);
  const tenantA = randomUUID();
  const tenantB = randomUUID();
  let owner: DataSource;
  let ds: DataSource;
  let events: AgentEventsService;
  let matcher: VulnMatcher;
  const audit = { append: async () => ({}) } as any;
  const dev = (n: number) => `DEV-${String(n).padStart(4, '0')}${randomUUID().replace(/-/g, '').slice(0, 12).toUpperCase()}`;
  const UBU = dev(1);
  const DEB = dev(2);
  const RHEL = dev(3);
  const WIN = dev(4);
  const OTHER = dev(5);

  function inTenant<T>(tenantId: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => { await bindTenant(m, tenantId); return fn(m); });
  }
  const upload = (tenantId: string, deviceId: string, evs: unknown[]) =>
    events.upload({ tenantId, deviceId, platform: 'linux' }, { device_id: deviceId, schema_version: '2.2.0', agent_version: '1.2.0', events: evs }, 1000);
  const findings = (tenantId: string, deviceId: string) => inTenant(tenantId, (m) =>
    m.query(`SELECT * FROM vuln_finding WHERE tenant_id = $1 AND device_id = $2 ORDER BY vuln_id, component_key`, [tenantId, deviceId]));

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [tenantA, tenantB]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `v-${t.slice(0, 8)}`, 'vuln-intel spec']);
    // Feed tables are global: start from a clean slate for this spec.
    await owner.query('TRUNCATE vuln_osv_affected, vuln_cpe_match, vuln_msrc_fix, vuln_kev, vuln_cve, vuln_feed_import RESTART IDENTITY CASCADE');
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await ds.initialize();
    events = new AgentEventsService(ds);
    matcher = new VulnMatcher(ds);
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  it('refuses a tampered bundle and records the refusal', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vb-'));
    cpSync(join(FIX, 'bundle'), join(dir, 'b'), { recursive: true });
    writeFileSync(join(dir, 'b', 'osv', 'distros.json'), '[]');
    const out = await importBundle(ds, join(dir, 'b'), 'tampered', 'spec');
    expect(out.map((o) => o.status)).toEqual(['failed', 'failed', 'failed', 'failed', 'failed']);
    expect(out[0].error).toMatch(/does not match the manifest/);
    expect(await feedGeneration(ds)).toBe(0);
  });

  it('imports the fixture bundle (OSV, NVD, MSRC, KEV) as the app role', async () => {
    const out = await importBundle(ds, join(FIX, 'bundle'), 'bundle', 'spec');
    expect(out.map((o) => [o.feed, o.status, o.error ?? null])).toEqual([
      ['osv', 'succeeded', null], ['nvd', 'succeeded', null], ['msrc', 'succeeded', null], ['kev', 'succeeded', null],
      ['epss', 'succeeded', null]]);
    expect(out[0].files[0]).toMatchObject({ verified: 'bundle-manifest', name: 'osv/distros.json' });
    const [c] = await ds.query(`SELECT (SELECT count(*) FROM vuln_cve) cve, (SELECT count(*) FROM vuln_kev) kev, (SELECT count(*) FROM vuln_msrc_fix) msrc,
      (SELECT count(*) FROM vuln_cpe_match) cpe, (SELECT count(DISTINCT osv_id) FROM vuln_osv_affected) osv`);
    expect(Object.fromEntries(Object.entries(c).map(([k, v]) => [k, Number(v)]))).toEqual({ cve: 4, kev: 3, msrc: 7, cpe: 7, osv: 6 });
    // Loading the same delta again replaces, never duplicates.
    await importBundle(ds, join(FIX, 'bundle'), 'bundle', 'spec');
    const [again] = await ds.query(`SELECT count(*) n FROM vuln_osv_affected`);
    expect(Number(again.n)).toBe(9);
    expect(await feedGeneration(ds)).toBeGreaterThan(0);
  });

  it('assembles inventory snapshots from parts delivered in any order, through the agent event path', async () => {
    const ubuntuRows = [
      { source: 'dpkg', name: 'openssl', version: '3.0.2-0ubuntu1.10', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.10' },
      { source: 'dpkg', name: 'libssl3', version: '3.0.2-0ubuntu1.10', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.10' },
      { source: 'dpkg', name: 'bash', version: '5.1-6ubuntu1', arch: 'amd64', source_name: 'bash', source_version: '5.1-6ubuntu1' },
    ];
    const evs = snapshotEvents(UBU, 'snap-u1', { platform: 'linux', distro_id: 'ubuntu', version_id: '22.04' }, ubuntuRows);
    const first = await upload(tenantA, UBU, [evs[1]]);
    expect(first).toMatchObject({ accepted: 1, rejected: 0 });
    expect(await inTenant(tenantA, (m) => m.query('SELECT 1 FROM vuln_device_inventory WHERE device_id = $1', [UBU]))).toHaveLength(0);
    await upload(tenantA, UBU, [evs[0], evs[0]]);
    const [inv] = await inTenant(tenantA, (m) => m.query('SELECT * FROM vuln_device_inventory WHERE device_id = $1', [UBU]));
    expect(inv).toMatchObject({ snapshot_id: 'snap-u1', row_count: 3, complete: true, platform: 'linux' });
    // Telemetry never sees inventory parts.
    expect(await inTenant(tenantA, (m) => m.query(`SELECT 1 FROM security_event WHERE device_id = $1`, [UBU]))).toHaveLength(0);
    // A malformed part is rejected like any invalid event.
    const bad = await upload(tenantA, UBU, [{ ...evs[0], event_key: 'bad', raw_event: { inventory_snapshot: true, table: 'software', snapshot_id: '../x', part: 1, parts: 1 } }]);
    expect(bad).toMatchObject({ accepted: 0, rejected: 1 });

    await upload(tenantA, DEB, snapshotEvents(DEB, 'snap-d1', { platform: 'linux', distro_id: 'debian', version_id: '12' }, [
      { source: 'dpkg', name: 'libc6', version: '2.36-9+deb12u3', arch: 'amd64', source_name: 'glibc', source_version: '2.36-9+deb12u3' }]));
    await upload(tenantA, RHEL, snapshotEvents(RHEL, 'snap-r1', { platform: 'linux', distro_id: 'rhel', version_id: '9.3' }, [
      { source: 'rpm', name: 'openssl-libs', version: '3.0.7-24.el9', epoch: '1', arch: 'x86_64', source_name: 'openssl' }]));
    await upload(tenantA, WIN, snapshotEvents(WIN, 'snap-w1', { platform: 'windows', build: '22631', ubr: '2861', installation_type: 'Client', arch: 'amd64' }, [
      { source: 'windows_registry', name: 'Mozilla Firefox (x64 en-US)', version: '120.0.1', publisher: 'Mozilla', arch: 'x64', scope: 'machine' },
      { source: 'windows_registry', name: '7-Zip 22.01 (x64)', version: '22.01', publisher: 'Igor Pavlov', arch: 'x64' },
      { source: 'windows_kb', name: 'KB5033375' }]));
    // Windows Update says Office's KB5002522 is missing (patch module).
    await upload(tenantA, WIN, [{ event_key: 'patch-1', event_type: 'patch_status', severity: 'high', occurred_at: new Date().toISOString(),
      device_id: WIN, module: 'patch', raw_event: { kind: 'assessment', provider: 'wua', assessed_at: new Date().toISOString(),
        updates: [{ id: 'kb5002522', name: 'KB5002522', title: 'Security Update for Microsoft Office LTSC 2021 (KB5002522)' }, { id: 'kb5034123', name: 'KB5034123' }] } }]);
    // Tenant B's device: same software, never visible to tenant A.
    await upload(tenantB, OTHER, snapshotEvents(OTHER, 'snap-o1', { platform: 'linux', distro_id: 'ubuntu', version_id: '22.04' }, ubuntuRows));
  });

  it('matches every device and records severity, KEV, evidence and confidence', async () => {
    const done = await matcher.runOnce();
    const mine = [UBU, DEB, RHEL, WIN, OTHER];
    expect(done.map((d) => d.deviceId).filter((d) => mine.includes(d)).sort()).toEqual([...mine].sort());
    const u = await findings(tenantA, UBU);
    expect(u.map((f: any) => `${f.vuln_id} ${f.component} ${f.installed_version}->${f.fixed_version} ${f.severity} ${f.match_source}/${f.confidence} ${f.state}`)).toEqual([
      'CVE-2022-3715 bash 5.1-6ubuntu1->5.1-6ubuntu1.1 medium osv/high open',
      'CVE-2023-6237 openssl 3.0.2-0ubuntu1.10->3.0.2-0ubuntu1.14 unknown osv/high open',
      'CVE-2024-0727 openssl 3.0.2-0ubuntu1.10->3.0.2-0ubuntu1.14 medium osv/high open',
    ]);
    // NVD's own score wins over the advisory's vector (CVE-2024-0727: 5.5 from NVD, 7.5 in the OSV record).
    expect(u[2]).toMatchObject({ cvss_score: '5.5', cvss_version: '3.1', kev: false });
    expect(u[1]).toMatchObject({ cvss_score: null, severity: 'unknown' }); // only USN-6622-1 names it, with no rating: never guessed
    expect(u[0]).toMatchObject({ cvss_score: null, severity: 'medium' }); // Ubuntu's own priority
    expect(u[2].evidence.installed.map((r: any) => r.name)).toEqual(['openssl', 'libssl3']);
    expect(u[2].evidence.advisories).toEqual(['UBUNTU-CVE-2024-0727', 'USN-6622-1']);

    const d = await findings(tenantA, DEB);
    expect(d.map((f: any) => [f.vuln_id, f.kev, f.kev_due_date && view(f).kev_due_date])).toEqual([
      ['CVE-2023-6246', true, '2024-02-22'], ['CVE-2023-6779', false, null]]);
    const r = await findings(tenantA, RHEL);
    expect(r.map((f: any) => [f.vuln_id, f.component_key, f.fixed_version, f.severity])).toEqual([['CVE-2023-5678', 'rpm:openssl-libs.x86_64', '1:3.0.7-25.el9_3', 'medium']]);

    const w = await findings(tenantA, WIN);
    expect(w.map((f: any) => `${f.vuln_id} ${f.component_key} ${f.match_source} ${f.fixed_kb ?? f.fixed_version} ${f.severity} kev=${f.kev}`)).toEqual([
      'CVE-2023-31102 app:windows_registry:7-zip 22.01 (x64):x64 nvd_cpe 23.00 high kev=false',
      'CVE-2023-6856 app:windows_registry:mozilla firefox (x64 en-us):x64 nvd_cpe 121.0 high kev=false',
      'CVE-2024-20674 windows_os msrc_build KB5034123 critical kev=false',
      'CVE-2024-20677 ms_kb:KB5002522 msrc_kb KB5002522 high kev=false',
      'CVE-2024-20700 windows_os msrc_build KB5034123 high kev=true',
    ]);
    expect(w.find((f: any) => f.match_source === 'nvd_cpe').confidence).toBe('medium');
    expect(w.find((f: any) => f.match_source === 'msrc_build').confidence).toBe('high');

    // Nothing pending afterwards: a second pass matches nothing.
    expect((await matcher.runOnce()).filter((d) => mine.includes(d.deviceId))).toEqual([]);
  });

  it('keeps tenants apart (forced RLS)', async () => {
    expect(await findings(tenantA, OTHER)).toHaveLength(0);
    expect(await findings(tenantB, OTHER)).toHaveLength(3);
    expect(await ds.query('SELECT * FROM vuln_finding')).toHaveLength(0); // no tenant bound: nothing
    const svc = new VulnIntelService(ds, audit);
    const sum = await inTenant(tenantA, (m) => svc.summary(m, tenantA));
    expect(sum.findings.open).toMatchObject({ total: 11, critical: 1, high: 4, medium: 3, unknown: 3 });
    expect(sum.findings).toMatchObject({ kev_open: 2, devices_affected: 4 });
    expect(sum.coverage).toMatchObject({ devices_with_inventory: 4, devices_matched: 4 });
    const top = await inTenant(tenantA, (m) => svc.topSoftware(m, tenantA, {}));
    expect(top.items[0]).toMatchObject({ kev: 1 });
    const list = await inTenant(tenantA, (m) => svc.findings(m, tenantA, { kev: 'true' }));
    expect(list.items.map((f: any) => f.vuln_id).sort()).toEqual(['CVE-2023-6246', 'CVE-2024-20700']);
    const devView = await inTenant(tenantA, (m) => svc.device(m, tenantA, WIN, {}));
    const os = devView.findings.items.find((f: any) => f.vuln_id === 'CVE-2024-20700') as any;
    expect(os.remediation).toMatchObject({ available: true, actionType: 'INSTALL_PATCHES', parameters: { patchIds: 'kb5034123' } });
    const feeds = await svc.feedStatus();
    expect(feeds.feeds.map((f) => [f.feed, f.state])).toEqual([['osv', 'fresh'], ['nvd', 'fresh'], ['msrc', 'fresh'], ['kev', 'fresh'], ['epss', 'fresh']]);
  });

  it('marks fixed only with a later inventory, and reopens on regression', async () => {
    const os = { platform: 'linux', distro_id: 'ubuntu', version_id: '22.04' };
    const upgraded = [
      { source: 'dpkg', name: 'openssl', version: '3.0.2-0ubuntu1.14', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.14' },
      { source: 'dpkg', name: 'libssl3', version: '3.0.2-0ubuntu1.14', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.14' },
      { source: 'dpkg', name: 'bash', version: '5.1-6ubuntu1', arch: 'amd64', source_name: 'bash', source_version: '5.1-6ubuntu1' },
    ];
    // An incomplete snapshot without openssl is NOT evidence of removal.
    await upload(tenantA, UBU, snapshotEvents(UBU, 'snap-u2', os, upgraded.slice(2), { complete: false, at: new Date(Date.now() + 1000).toISOString() }));
    await matcher.runOnce();
    expect((await findings(tenantA, UBU)).map((f: any) => f.state)).toEqual(['open', 'open', 'open']);
    expect((await findings(tenantA, UBU)).filter((f: any) => f.unmatched_since).length).toBe(2);

    await upload(tenantA, UBU, snapshotEvents(UBU, 'snap-u3', os, upgraded, { at: new Date(Date.now() + 2000).toISOString() }));
    await matcher.runOnce();
    const after = await findings(tenantA, UBU);
    expect(after.map((f: any) => [f.vuln_id, f.state])).toEqual([['CVE-2022-3715', 'open'], ['CVE-2023-6237', 'fixed'], ['CVE-2024-0727', 'fixed']]);
    expect(after[2].fixed_evidence).toMatchObject({ reason: 'version_changed', after: '3.0.2-0ubuntu1.14', before: '3.0.2-0ubuntu1.10', snapshot_id: 'snap-u3' });

    // An older snapshot arriving late never replaces a newer one.
    await upload(tenantA, UBU, snapshotEvents(UBU, 'snap-old', os, upgraded, { at: new Date(Date.now() - 86400_000).toISOString() }));
    const [inv] = await inTenant(tenantA, (m) => m.query('SELECT snapshot_id FROM vuln_device_inventory WHERE device_id = $1', [UBU]));
    expect(inv.snapshot_id).toBe('snap-u3');

    // Downgrade: the fixed finding is reopened.
    await upload(tenantA, UBU, snapshotEvents(UBU, 'snap-u4', os, [{ ...upgraded[0], version: '3.0.2-0ubuntu1.10', source_version: '3.0.2-0ubuntu1.10' }, upgraded[2]],
      { at: new Date(Date.now() + 3000).toISOString() }));
    await matcher.runOnce();
    const again = await findings(tenantA, UBU);
    expect(again.find((f: any) => f.vuln_id === 'CVE-2024-0727')).toMatchObject({ state: 'open', fixed_at: null });
    expect(again.find((f: any) => f.vuln_id === 'CVE-2024-0727').reopened_at).not.toBeNull();
  });

  it('accepts with a reason; a later fix still closes an accepted finding', async () => {
    const svc = new VulnIntelService(ds, audit);
    const [f] = (await findings(tenantA, DEB)).filter((x: any) => x.vuln_id === 'CVE-2023-6779');
    await expect(inTenant(tenantA, (m) => svc.accept(m, tenantA, 'u1', f.id, { reason: 'no' }))).rejects.toThrow(/reason/);
    await inTenant(tenantA, (m) => svc.accept(m, tenantA, 'u1', f.id, { reason: 'compensating control: no local users' }));
    await expect(inTenant(tenantB, (m) => svc.accept(m, tenantB, 'u1', f.id, { reason: 'other tenant tries' }))).rejects.toThrow(/no such finding/);
    await upload(tenantA, DEB, snapshotEvents(DEB, 'snap-d2', { platform: 'linux', distro_id: 'debian', version_id: '12' }, [
      { source: 'dpkg', name: 'libc6', version: '2.36-9+deb12u4', arch: 'amd64', source_name: 'glibc', source_version: '2.36-9+deb12u4' }],
    { at: new Date(Date.now() + 5000).toISOString() }));
    await matcher.runOnce();
    const d = await findings(tenantA, DEB);
    expect(d.map((x: any) => [x.vuln_id, x.state, x.accepted_reason])).toEqual([
      ['CVE-2023-6246', 'fixed', null], ['CVE-2023-6779', 'fixed', 'compensating control: no local users']]);
  });
});
