/**
 * Vulnerability management (decision 15) against a real Postgres 16 with
 * forced RLS, as the app role. Runs only when DATABASE_URL is set (CI: the
 * api workflow's postgres job); otherwise skipped.
 *
 * Covers: container image inventory through the agent event path, OSV
 * matching (Debian fixture advisory and an Alpine advisory), validation by a
 * later inventory, image removal, cancel; dispositions on both stores with
 * expiry and history; observations from the triggers; the validation SLA;
 * schedules (pause, resume, edit back to approval, run now, delete); risk
 * scoring of agent findings with EPSS; scan runs; tenant isolation.
 */
import { randomUUID } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { NetworkScanService } from '../network-scan/network-scan.service';
import { VulnerabilityService } from '../vulnerability/vulnerability.service';
import { importBundle } from '../vuln-intel/feeds/importer';
import { bindTenant } from '../vuln-intel/matching/matcher';
import { VulnIntelService } from '../vuln-intel/vuln-intel.service';
import { ContainersService } from './containers/containers.service';
import { ExposureService } from './exposure.service';
import { FindingsService } from './findings.service';
import { SchedulesService } from './schedules.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

const hex = (c: string) => c.repeat(64);
const DEB_IMG = hex('d');
const ALP_IMG = hex('e');

describeDb('vuln-mgmt (Postgres)', () => {
  jest.setTimeout(120_000);
  const tenant = randomUUID();
  const other = randomUUID();
  const DEV = `DEV-${randomUUID().replace(/-/g, '').slice(0, 16).toUpperCase()}`;
  const SCANNER = `DEV-${randomUUID().replace(/-/g, '').slice(0, 16).toUpperCase()}`;
  let owner: DataSource;
  let ds: DataSource;
  let events: AgentEventsService;
  let containers: ContainersService;
  let findings: FindingsService;
  let exposure: ExposureService;
  let schedules: SchedulesService;
  let netscan: NetworkScanService;
  const audit = { append: async () => ({}) } as any;
  const alice = { userId: 'alice', tenantId: tenant, roles: [], capabilities: new Set<string>() };
  const bob = { userId: 'bob', tenantId: tenant, roles: [], capabilities: new Set<string>() };

  const inTenant = <T>(t: string, fn: (m: EntityManager) => Promise<T>) => ds.transaction(async (m) => { await bindTenant(m, t); return fn(m); });
  const upload = (evs: unknown[]) => events.upload({ tenantId: tenant, deviceId: DEV, platform: 'linux' } as any,
    { device_id: DEV, schema_version: '2.8.0', agent_version: '1.3.0', events: evs }, 1000);
  const ev = (key: string, raw: Record<string, unknown>) => ({
    event_key: key, event_type: 'container_inventory', severity: 'info', occurred_at: new Date().toISOString(), device_id: DEV, module: 'containers', raw_event: raw,
  });
  const image = (scan: string, id: string, os: Record<string, string>, db: string, packages: any[], tags: string[]) => ({
    scan_id: scan, kind: 'image', image_id: id, part: 1, parts: 1, store: 'docker', repo_tags: tags, created: '2026-12-01T00:00:00Z', os,
    package_db: db, packages_available: true, reason: '', packages,
  });
  const summary = (scan: string, images: string[], complete = true) => ({ scan_id: scan, kind: 'summary', images, complete, truncated: false,
    stores: [{ store: 'docker', state: 'read' }], errors: [] });
  const newScan = async (key: string) => inTenant(tenant, (m) => m.query(
    `INSERT INTO container_scan (tenant_id, scan_key, device_id, requested_by) VALUES ($1, $2, $3, 'alice')`, [tenant, key, DEV]));

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [tenant, other]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `vm-${t.slice(0, 8)}`, 'vuln-mgmt spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'] });
    await ds.initialize();
    await importBundle(ds, join(__dirname, '../vuln-intel/fixtures/ci-bundle'), 'ci', 'spec');
    await owner.query(`DELETE FROM vuln_osv_affected WHERE osv_id = 'SIQ-TEST-ALPINE-1'`);
    await owner.query(
      `INSERT INTO vuln_osv_affected (osv_id, feed_file, ecosystem, package, introduced, fixed, cve_ids, summary, cvss_v3_score)
       VALUES ('SIQ-TEST-ALPINE-1', 'spec', 'Alpine:v3.19', 'openssl', '0', '3.1.4-r6', '{CVE-2099-0001}', 'synthetic', 9.8)`);
    await owner.query(`INSERT INTO vuln_epss (cve_id, epss, percentile) VALUES ('CVE-2099-0001', 0.9, 0.99) ON CONFLICT (cve_id) DO UPDATE SET epss = 0.9`);
    await inTenant(tenant, async (m) => {
      await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at)
        VALUES ($1, $2, 'k', 'ctr-host', 'linux', '1.3.0', now())`, [tenant, DEV]);
      await m.query(`INSERT INTO endpoint (tenant_id, device_id, hostname, platform, ip_address) VALUES ($1, $2, 'ctr-host', 'linux', '10.77.0.5')`, [tenant, DEV]);
    });
    events = new AgentEventsService(ds);
    containers = new ContainersService(ds, audit);
    netscan = new NetworkScanService(ds, audit);
    findings = new FindingsService(ds, audit, netscan, containers);
    exposure = new ExposureService(findings, new VulnIntelService(ds, audit), audit);
    schedules = new SchedulesService(netscan, audit);
  });

  afterAll(async () => {
    await owner?.query(`DELETE FROM vuln_osv_affected WHERE osv_id = 'SIQ-TEST-ALPINE-1'`).catch(() => undefined);
    await ds?.destroy();
    await owner?.destroy();
  });

  it('turns a container inventory into findings, and validates them with the next one', async () => {
    const s1 = 'cis-000000000000000000000001';
    await newScan(s1);
    const ack = await upload([
      ev('c1', image(s1, DEB_IMG, { id: 'debian', version_id: '12' }, 'dpkg', [{ name: 'siq-vuln-fixture', version: '1.0-1' }, { name: 'bash', version: '5.2-1' }], ['app:1'])),
      ev('c2', image(s1, ALP_IMG, { id: 'alpine', version_id: '3.19.1' }, 'apk', [{ name: 'libcrypto3', version: '3.1.4-r5', source_name: 'openssl' }], ['edge:1'])),
      ev('c3', summary(s1, [DEB_IMG, ALP_IMG])),
    ]);
    expect(ack).toMatchObject({ accepted: 3, rejected: 0 });
    // Nothing went to security_event.
    const [{ n }] = await inTenant(tenant, (m) => m.query(`SELECT count(*)::int AS n FROM security_event WHERE tenant_id = $1 AND event_type = 'container_inventory'`, [tenant]));
    expect(n).toBe(0);
    expect(await inTenant(tenant, (m) => containers.process(m, tenant))).toEqual([s1]);
    const scan = await inTenant(tenant, (m) => containers.getScan(m, tenant, s1));
    expect(scan.scan).toMatchObject({ status: 'completed', images_found: 2, images_scanned: 2, findings: 2 });
    const keys = scan.findings.map((f: any) => f.name).sort();
    expect(keys).toEqual([expect.stringMatching(/^CVE-2099-0001: openssl 3.1.4-r5 in edge:1/), expect.stringMatching(/^SIQ-TEST-2026-0001: siq-vuln-fixture 1.0-1 in app:1/)]);
    const imgs = await inTenant(tenant, (m) => containers.images(m, tenant, DEV));
    expect(imgs.items.map((i: any) => [i.image_id, i.open_findings, i.package_db])).toEqual(expect.arrayContaining([[DEB_IMG, 1, 'dpkg'], [ALP_IMG, 1, 'apk']]));

    // Second inventory: the fixture package was upgraded, the Alpine image is gone.
    const s2 = 'cis-000000000000000000000002';
    await newScan(s2);
    await upload([
      ev('d1', image(s2, DEB_IMG, { id: 'debian', version_id: '12' }, 'dpkg', [{ name: 'siq-vuln-fixture', version: '1.0-2' }], ['app:1'])),
      ev('d2', summary(s2, [DEB_IMG])),
    ]);
    await inTenant(tenant, (m) => containers.process(m, tenant));
    const rows = await inTenant(tenant, (m) => m.query(
      `SELECT finding_key, status, validation_report_id FROM vulnerability WHERE tenant_id = $1 AND source_system = 'securityiq-container' ORDER BY finding_key`, [tenant]));
    expect(rows.map((r: any) => [r.status, r.validation_report_id])).toEqual([['resolved', s2], ['resolved', s2]]);
    const gone = await inTenant(tenant, (m) => m.query(`SELECT present FROM container_image WHERE tenant_id = $1 AND image_id = $2`, [tenant, ALP_IMG]));
    expect(gone[0].present).toBe(false);
    // The trigger recorded first_seen and the state change.
    const obs = await inTenant(tenant, (m) => findings.observations(m, tenant, rows[0].finding_key));
    expect(obs.items.map((o: any) => o.event).sort()).toEqual(['first_seen', 'state_changed']);
  });

  it('drops parts of a cancelled scan and refuses another device\'s scan', async () => {
    const s3 = 'cis-000000000000000000000003';
    await newScan(s3);
    await inTenant(tenant, (m) => containers.cancelScan(m, alice as any, s3, { reason: 'not needed' }));
    await upload([ev('e1', summary(s3, []))]);
    const [{ n }] = await inTenant(tenant, (m) => m.query(`SELECT count(*)::int AS n FROM container_image_part WHERE tenant_id = $1 AND scan_key = $2`, [tenant, s3]));
    expect(n).toBe(0);
    await expect(inTenant(tenant, (m) => containers.cancelScan(m, alice as any, s3, {}))).rejects.toThrow(/cancelled/);
  });

  it('sets dispositions on both stores, keeps history, and expires accepted risks', async () => {
    const [netKey] = await inTenant(tenant, async (m) => {
      await m.query(
        `INSERT INTO vulnerability (tenant_id, finding_key, device_id, name, cvss, severity, source_system, scanned_at, first_seen_at, last_seen_at, status, finding_type, host_address)
         VALUES ($1, 'ns:10.77.0.5:http.directory_listing:80', $2, 'Web server lists directory contents', 0, 'medium', 'securityiq-netscan', now(), now(), now(), 'open', 'misconfiguration', '10.77.0.5')`,
        [tenant, DEV]);
      return ['ns:10.77.0.5:http.directory_listing:80'];
    });
    await expect(inTenant(tenant, (m) => findings.setDisposition(m, alice as any, netKey, { disposition: 'accepted_risk', reason: 'internal only' })))
      .rejects.toThrow(/expires_at/);
    const r = await inTenant(tenant, (m) => findings.setDisposition(m, alice as any, netKey, { disposition: 'fixed', reason: 'autoindex turned off' }));
    expect(r.status).toBe('pending_validation');
    expect(r.validation).toMatchObject({ state: 'pending', sla_hours: 720 });
    const [cve] = await inTenant(tenant, (m) => m.query(
      `INSERT INTO vuln_finding (tenant_id, device_id, match_key, vuln_id, cve_id, component_key, component, component_source, match_source, confidence, severity, cvss_score)
       VALUES ($1, $2, 'CVE-2099-0001|dpkg:openssl', 'CVE-2099-0001', 'CVE-2099-0001', 'dpkg:openssl', 'openssl', 'dpkg', 'osv', 'high', 'critical', 9.8) RETURNING id`, [tenant, DEV]));
    const fp = await inTenant(tenant, (m) => findings.setDisposition(m, bob as any, cve.id, { disposition: 'false_positive', reason: 'backported fix (DSA)' }));
    expect(fp).toMatchObject({ status: 'false_positive', store: 'agent_cve', store_state: 'accepted' });
    await inTenant(tenant, (m) => findings.setDisposition(m, bob as any, cve.id, { disposition: 'open', reason: 'reviewed again' }));
    const soon = new Date(Date.now() + 1500).toISOString();
    await inTenant(tenant, (m) => findings.setDisposition(m, bob as any, cve.id, { disposition: 'accepted_risk', reason: 'compensating control', expires_at: soon }));
    await new Promise((res) => setTimeout(res, 1700));
    expect(await inTenant(tenant, (m) => findings.expire(m, tenant))).toBe(1);
    const hist = await inTenant(tenant, (m) => findings.dispositions(m, tenant, cve.id));
    expect(hist.items.map((h: any) => h.disposition)).toEqual(['open', 'accepted_risk', 'open', 'false_positive']);
    const d = await inTenant(tenant, (m) => findings.detail(m, tenant, cve.id));
    expect(d).toMatchObject({ status: 'open', epss: 0.9, device: { hostname: 'ctr-host' } });
    // The endpoint view has both stores.
    const ep = await inTenant(tenant, (m) => exposure.endpoint(m, tenant, DEV));
    expect(ep.summary.sources).toMatchObject({ agent_cve: 1, network: 1 });
    // SLA: one claim, pending.
    await inTenant(tenant, (m) => exposure.setSla(m, alice as any, { critical_hours: 24, high_hours: 72, medium_hours: 240, low_hours: 720 }));
    const sla = await inTenant(tenant, (m) => exposure.sla(m, tenant));
    expect(sla).toMatchObject({ configured: true, sla_hours: { medium: 240 }, summary: { claimed: 1, pending: 1 } });
    // Scoring includes the agent finding, with EPSS.
    const vs = new VulnerabilityService({ get manager() { return (globalThis as any).__m; } } as any);
    const scored = await inTenant(tenant, async (m) => { (globalThis as any).__m = m; return vs.scoreFindings(tenant); });
    expect(scored.agent.scored).toBe(1);
    const [risk] = await inTenant(tenant, (m) => m.query(`SELECT risk_score, epss_score, risk_reasons FROM vuln_finding WHERE id = $1`, [cve.id]));
    expect(Number(risk.epss_score)).toBeCloseTo(0.9);
    expect(Number(risk.risk_score)).toBeGreaterThan(0);
  });

  it('runs schedules: pause, resume, edit back to approval, run now, delete', async () => {
    const s = await inTenant(tenant, async (m) => {
      await m.query(`INSERT INTO network_scan_range (tenant_id, cidr, label, created_by) VALUES ($1, '10.77.0.0/24', 'spec', 'admin')`, [tenant]);
      await m.query(`INSERT INTO network_scanner (tenant_id, device_id, name, allow_ranges, last_seen_at) VALUES ($1, $2, 'spec', '{10.77.0.0/16}', now())`, [tenant, SCANNER]);
      return schedules.create(m, alice as any, { name: 'weekly', scanner_id: SCANNER, targets: ['10.77.0.0/28'], profile: 'web', interval_hours: 168 });
    });
    expect(s.status).toBe('pending_approval');
    await inTenant(tenant, (m) => netscan.decideSchedule(m, bob as any, s.id, true, {}));
    expect((await inTenant(tenant, (m) => schedules.pause(m, alice as any, s.id))).status).toBe('paused');
    await expect(inTenant(tenant, (m) => schedules.runNow(m, alice as any, s.id))).rejects.toThrow(/paused/);
    expect((await inTenant(tenant, (m) => schedules.resume(m, alice as any, s.id))).status).toBe('active');
    const run = await inTenant(tenant, (m) => schedules.runNow(m, alice as any, s.id));
    expect(run).toMatchObject({ status: 'approved', approval_ref: `schedule:${s.id}`, profile: 'web' });
    const renamed = await inTenant(tenant, (m) => schedules.edit(m, alice as any, s.id, { name: 'weekly web' }));
    expect(renamed).toMatchObject({ status: 'active', needs_approval: false });
    const edited = await inTenant(tenant, (m) => schedules.edit(m, alice as any, s.id, { targets: ['10.77.0.0/27'] }));
    expect(edited).toMatchObject({ status: 'pending_approval', needs_approval: true, requested_by: 'alice' });
    const detail = await inTenant(tenant, (m) => schedules.detail(m, tenant, s.id));
    expect(detail.runs[0].status).toBe('cancelled');
    const cov = await inTenant(tenant, (m) => schedules.perEndpoint(m, tenant, { device_id: DEV }));
    expect(cov.items[0]).toMatchObject({ target: '10.77.0.5', covered: false, schedules: [expect.objectContaining({ id: s.id, status: 'pending_approval' })] });
    const del = await inTenant(tenant, (m) => schedules.remove(m, alice as any, s.id, 'replaced'));
    expect(del.status).toBe('deleted');
    expect((await inTenant(tenant, (m) => schedules.list(m, tenant))).items.find((x: any) => x.id === s.id)).toBeUndefined();
    const runs = await inTenant(tenant, (m) => findings.scanRuns(m, tenant));
    expect(runs.items.map((r: any) => r.kind)).toEqual(expect.arrayContaining(['web', 'container']));
  });

  it('keeps tenants apart', async () => {
    expect((await inTenant(other, (m) => containers.listScans(m, other))).items).toEqual([]);
    await expect(inTenant(other, (m) => findings.detail(m, other, 'ns:10.77.0.5:http.directory_listing:80'))).rejects.toThrow(/No such finding/);
    const [{ n }] = await inTenant(other, (m) => m.query(`SELECT count(*)::int AS n FROM vuln_observation`));
    expect(n).toBe(0);
  });
});
