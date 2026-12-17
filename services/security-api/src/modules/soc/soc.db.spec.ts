/**
 * The SOC lane end to end against a real Postgres 16 (forced RLS, the app
 * role). Runs only when DATABASE_URL is set (CI: api.yml, postgres job);
 * otherwise every test is skipped.
 *
 * Agent events go in through the real agent event path
 * (AgentEventsService.upload); everything else through the soc services.
 */
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { AlertsService } from '../alerts/alerts.service';
import { Principal } from '../../common/auth/principal';
import { AlertWorkflowService } from './alert-workflow.service';
import { AttackGraphService } from './attack-graph.service';
import { IncidentsService } from './incidents.service';
import { SocPipelineService } from './pipeline.service';
import { SecurityOverviewService } from './security-overview.service';
import { sha256hex } from './threat-intel/feeds';
import { ThreatIntelService } from './threat-intel/threat-intel.service';
import { bindTenant } from './util';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

/** Await a rejection whose problem detail (or message) matches. */
async function rejects(p: Promise<unknown>, re: RegExp) {
  let err: any;
  try { await p; } catch (e) { err = e; }
  expect(err).toBeDefined();
  expect(String(err?.response?.detail ?? err?.response?.message ?? err?.message)).toMatch(re);
}

describeDb('soc lane (Postgres)', () => {
  jest.setTimeout(180_000);
  const tA = randomUUID();
  const tB = randomUUID();
  let owner: DataSource;
  let ds: DataSource;
  let events: AgentEventsService;
  let pipeline: SocPipelineService;
  const audits: any[] = [];
  const audit = { append: async (_m: unknown, e: any) => { audits.push(e); return {}; } } as any;
  const suffix = randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
  const D1 = `SOC1-${suffix}`;
  const D2 = `SOC2-${suffix}`;
  const H1 = sha256hex(Buffer.from(`soc-test-file-${suffix}`));
  const analyst = `analyst-${suffix.toLowerCase()}@soc.test`;
  const P = (tenantId: string, email = analyst): Principal => ({ userId: email, email, tenantId, roles: ['SOC_ANALYST', 'DETECTION_ENGINEER'], capabilities: new Set(['*']) });

  /** Run fn with every soc service bound to one tenant transaction, as a request would. */
  function asTenant<T>(tenantId: string, fn: (s: {
    m: EntityManager; alerts: AlertsService; wf: AlertWorkflowService; inc: IncidentsService; ti: ThreatIntelService; graph: AttackGraphService; ov: SecurityOverviewService;
  }) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => {
      await bindTenant(m, tenantId);
      const ctx = { manager: m, tenantId, isBound: true } as any;
      const alerts = new AlertsService(ctx);
      const graph = new AttackGraphService(ctx);
      const ti = new ThreatIntelService(ds, ctx, audit, pipeline);
      return fn({ m, alerts, wf: new AlertWorkflowService(ctx, audit, alerts, pipeline), inc: new IncidentsService(ctx, audit), ti, graph, ov: new SecurityOverviewService(ctx, graph) });
    });
  }
  const at = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString();
  let n = 0;
  const ev = (device: string, type: string, extra: Record<string, unknown>) => ({
    event_key: `soc-${suffix}-${++n}`, event_type: type, severity: 'info', occurred_at: at(5), device_id: device, hostname: `host-${device.slice(0, 4).toLowerCase()}`,
    module: 'telemetry', ...extra,
  });
  async function upload(tenantId: string, device: string, evs: unknown[]) {
    const ack = await events.upload({ tenantId, deviceId: device, platform: 'linux' } as any, { device_id: device, schema_version: '2.4.0', agent_version: '1.5.0', events: evs }, 1000);
    expect(ack.rejected).toBe(0);
    // Let the pipeline pass them (it reads events received at least 60 s ago).
    await owner.query(`UPDATE security_event SET received_at = now() - interval '90 seconds' WHERE tenant_id = $1 AND received_at > now() - interval '60 seconds'`, [tenantId]);
  }

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [tA, tB]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `soc-${t.slice(0, 8)}`, 'soc spec']);
    for (const [t, email, roles] of [[tA, analyst, ['SOC_ANALYST']], [tA, `ciso-${suffix.toLowerCase()}@soc.test`, ['CISO']]] as const) {
      await owner.query(`INSERT INTO app_user (tenant_id, email, display_name, roles, active) VALUES ($1, $2, $3, $4, true)`, [t, email, email.split('@')[0], roles]);
    }
    for (const d of [D1, D2]) {
      await owner.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at)
        VALUES ($1, $2, 'k', $3, 'linux', '1.5.0', now(), now())`, [tA, d, `host-${d.slice(0, 4).toLowerCase()}`]);
    }
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'],
      entities: Object.values(require('../../entities')).filter((e: any) => typeof e === 'function') as any });
    await ds.initialize();
    events = new AgentEventsService(ds);
    const alertsForPipeline = new AlertsService({ manager: ds.manager } as any);
    pipeline = new SocPipelineService(ds, alertsForPipeline);
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
  });

  it('turns agent detections and indicator matches into detections and alerts, per tenant', async () => {
    await asTenant(tA, ({ ti }) => ti.createIndicator(P(tA), { value: 'evil-soc.example', confidence: 90, tlp: 'green', description: 'test C2' }));
    await asTenant(tA, ({ ti }) => ti.createIndicator(P(tA), { value: H1, confidence: 95, tlp: 'amber' }));
    await upload(tA, D2, [
      ev(D2, 'network_listen', { network: { protocol: 'tcp', source_ip: '10.77.0.2', source_port: 22 } }),
      ev(D2, 'logon', { user_name: 'alice', network: { source_ip: '10.77.0.1' }, raw_event: { outcome: 'success' } }),
    ]);
    await upload(tA, D1, [
      ev(D1, 'detection', { module: 'prevent', severity: 'high', file: { file_path: '/tmp/x.bin', file_hash: H1 }, rule: { rule_id: 'SIQ_Test_Marker', rule_description: 'Test marker' } }),
      ev(D1, 'dns_query', { network: { domain: 'a.evil-soc.example', protocol: 'dns' } }),
      ev(D1, 'network_connect', { network: { protocol: 'tcp', source_ip: '10.77.0.1', destination_ip: '10.77.0.2', destination_port: 22 } }),
      ev(D1, 'logon', { user_name: 'alice', raw_event: { outcome: 'success' } }),
    ]);
    const r = await pipeline.runTenant(tA);
    expect(r.detections).toBe(1);
    expect(r.iocMatches).toBe(2); // the file hash and the parent domain
    const again = await pipeline.runTenant(tA);
    expect(again.events).toBe(0);
    await asTenant(tA, async ({ m }) => {
      const alerts = await m.query(`SELECT alert_key, source_rule_id, severity, cardinality(event_ids) AS n FROM alert WHERE device_id = $1 ORDER BY alert_key`, [D1]);
      expect(alerts.map((a: any) => a.source_rule_id).sort()).toEqual(['SIQ.IOC.DOMAIN', 'SIQ.IOC.SHA256', 'SIQ_Test_Marker']);
      expect(alerts.every((a: any) => a.n >= 1)).toBe(true);
    });
    await asTenant(tB, async ({ m }) => {
      expect((await m.query(`SELECT count(*)::int AS n FROM alert`))[0].n).toBe(0);
      expect((await m.query(`SELECT count(*)::int AS n FROM ti_indicator`))[0].n).toBe(0);
    });
  });

  it('suppresses alerts while generation is off, with an audited reason', async () => {
    await asTenant(tA, async ({ wf }) => {
      await rejects(wf.setGeneration(P(tA), false, { scope: 'all', reason: 'short' }), /reason/);
      const g = await wf.setGeneration(P(tA), false, { scope: 'all', reason: 'maintenance window for the spec' });
      expect(g.enabled).toBe(false);
    });
    await upload(tA, D1, [ev(D1, 'detection', { module: 'telemetry', severity: 'medium', rule: { rule_id: 'SIQ.Spec.Second' } })]);
    const r = await pipeline.runTenant(tA);
    expect(r.suppressed).toBe(1);
    await asTenant(tA, async ({ wf, m }) => {
      const s = await wf.suppressed(P(tA), {});
      expect(s.items.some((x: any) => x.rule_id === 'SIQ.Spec.Second')).toBe(true);
      expect((await m.query(`SELECT count(*)::int AS n FROM alert WHERE source_rule_id = 'SIQ.Spec.Second'`))[0].n).toBe(0);
      await wf.setGeneration(P(tA), true, { scope: 'all', reason: 'maintenance window over' });
    });
    expect(audits.some((a) => a.action === 'alert.generation_disabled')).toBe(true);
  });

  it('assigns, groups, triages and acknowledges', async () => {
    await asTenant(tA, async ({ wf, m }) => {
      const a = await wf.assignees(P(tA));
      expect(a.items.map((u: any) => u.email)).toContain(analyst);
      expect(a.items.some((u: any) => u.email.startsWith('ciso-'))).toBe(false); // no case:write
      const [al] = await m.query(`SELECT id FROM alert WHERE source_rule_id = 'SIQ_Test_Marker'`);
      const one = await wf.assign(P(tA), al.id, { assignee: analyst });
      expect(one.assignedTo).toBe(analyst);
      await rejects(wf.assign(P(tA), al.id, { assignee: 'nobody@soc.test' }), /not an active user/);
      const ids = (await m.query(`SELECT id FROM alert`)).map((x: any) => x.id);
      expect((await wf.bulkAssign(P(tA), { ids, assignee: analyst })).assigned).toBe(ids.length);
      const groups = await wf.groups(P(tA), {});
      expect(groups.items.find((g: any) => g.rule_id === 'SIQ.IOC.SHA256')?.alerts).toBe(1);
      const hosts = await wf.hosts(P(tA), {});
      expect(hosts.items[0].device_id).toBe(D1);
      const tri = await wf.triage(P(tA), {});
      expect(tri.items.length).toBe(ids.length);
      expect(tri.items[0].sla.target_minutes).toBe(60); // high first
      const ack = await wf.acknowledgeGroup(P(tA), { rule_id: 'SIQ_Test_Marker' });
      expect(ack.acknowledged).toBe(1);
      const ins = await wf.insights(P(tA), { days: 7 });
      expect(ins.time_to_acknowledge_minutes.overall.n).toBe(1);
      expect(ins.daily).toHaveLength(7);
    });
  });

  it('runs an incident from creation to closure with a trail and metrics', async () => {
    const key = await asTenant(tA, async ({ inc, m }) => {
      const ids = (await m.query(`SELECT id FROM alert WHERE device_id = $1 ORDER BY alert_key`, [D1])).map((x: any) => x.id);
      const created = await inc.create(P(tA), { title: 'Marker file on host', alert_ids: ids.slice(0, 2), tags: ['malware'] });
      expect(created.severity).toBe('high');
      expect(created.alerts).toHaveLength(2);
      await inc.addAlerts(P(tA), created.incident_key, { alert_ids: ids.slice(2) });
      await inc.note(P(tA), created.incident_key, { body: 'Scoped to one device.' });
      await inc.status(P(tA), created.incident_key, { status: 'investigating' });
      await rejects(inc.status(P(tA), created.incident_key, { status: 'new' }), /cannot move/);
      await inc.status(P(tA), created.incident_key, { status: 'contained' });
      await rejects(inc.status(P(tA), created.incident_key, { status: 'resolved' }), /resolution/);
      await inc.status(P(tA), created.incident_key, { status: 'resolved', resolution: 'File quarantined; marker only.' });
      await inc.setTags(P(tA), created.incident_key, { tags: ['malware', 'test'] });
      await inc.assign(P(tA), created.incident_key, { assignee: analyst });
      await inc.removeAlerts(P(tA), created.incident_key, { alert_ids: [ids[2]], reason: 'duplicate' });
      const d = await inc.detail(P(tA), created.incident_key);
      expect(d.trail.map((t: any) => t.action)).toEqual(expect.arrayContaining(['created', 'alerts_added', 'note_added', 'status_changed', 'tags_set', 'assigned', 'alerts_removed']));
      expect(d.timings_minutes.to_resolve).not.toBeNull();
      const mt = await inc.metrics(P(tA), {});
      expect(mt.incidents).toBe(1);
      expect(mt.mttr_minutes).not.toBeNull();
      expect((await inc.list(P(tA), { status: 'resolved' })).total).toBe(1);
      return created.incident_key;
    });
    // The trail is append-only for the app role.
    await rejects(ds.transaction(async (m) => { await bindTenant(m, tA); await m.query(`UPDATE incident_event SET action = 'x'`); }), /permission denied/);
    await asTenant(tB, async ({ inc }) => { await rejects(inc.detail(P(tB), key), /No incident/); });
  });

  it('imports a signed bundle and refuses unsigned, tampered or untrusted ones', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
    const csv = Buffer.from(`type,value,confidence,tlp,description\nsha256,${'ab'.repeat(32)},80,green,bad file\ndomain,bad-soc.example,70,green,\nipv4,not-an-ip,50,green,\n`);
    const stix = Buffer.from(JSON.stringify({ type: 'bundle', id: 'bundle--1', objects: [
      { type: 'intrusion-set', id: 'intrusion-set--1', name: 'Spec Actor' },
      { type: 'campaign', id: 'campaign--1', name: 'Spec Campaign' },
      { type: 'relationship', id: 'relationship--1', relationship_type: 'attributed-to', source_ref: 'campaign--1', target_ref: 'intrusion-set--1' },
      { type: 'indicator', id: 'indicator--1', pattern_type: 'stix', pattern: "[ipv4-addr:value = '203.0.113.9']", confidence: 85 },
      { type: 'relationship', id: 'relationship--2', relationship_type: 'indicates', source_ref: 'indicator--1', target_ref: 'campaign--1' },
    ] }));
    const manifest = Buffer.from(JSON.stringify({ format: 'securityiq.ti-bundle/v1', publisher: 'spec', files: [
      { path: 'a.csv', feed: 'spec-csv', format: 'csv', sha256: sha256hex(csv) },
      { path: 'b.json', feed: 'spec-stix', format: 'stix2', sha256: sha256hex(stix) },
    ] }));
    const signature = sign(null, manifest, privateKey).toString('base64');
    const upload = { manifest: manifest.toString('base64'), signature, files: [{ path: 'a.csv', data: csv.toString('base64') }, { path: 'b.json', data: stix.toString('base64') }] };
    await asTenant(tA, async ({ ti }) => { await rejects(ti.sync(P(tA), { upload }), /no trusted bundle publisher key/); });
    await asTenant(tA, ({ ti }) => ti.addBundleKey(P(tA), { public_key: raw, label: 'spec publisher' }));
    const tampered = { ...upload, files: [{ path: 'a.csv', data: Buffer.from(csv.toString() + 'x').toString('base64') }, upload.files[1]] };
    await asTenant(tA, async ({ ti }) => { await rejects(ti.sync(P(tA), { upload: tampered }), /does not match the manifest/); });
    const res = await asTenant(tA, ({ ti }) => ti.sync(P(tA), { upload }));
    expect(res.results.map((x: any) => [x.feed_id, x.status, x.added, x.rejected])).toEqual([['spec-csv', 'succeeded', 2, 1], ['spec-stix', 'succeeded', 1, 0]]);
    await asTenant(tA, async ({ ti }) => {
      const feeds = await ti.feeds(P(tA));
      expect(feeds.items.find((f: any) => f.feed_id === 'spec-csv')?.state).toBe('fresh');
      const camps = await ti.campaigns(P(tA), {});
      const c = camps.items.find((x: any) => x.name === 'Spec Campaign');
      expect(c.actor).toBe('Spec Actor');
      expect(c.indicators).toBe(1);
      const detail = await ti.campaign(P(tA), c.id);
      expect(detail.indicators[0].value).toBe('203.0.113.9');
      // TLP clearance: lower it below green and the values are withheld.
      await ti.setClearance(P(tA), { max_tlp: 'clear', reason: 'spec: restrict to TLP clear' });
      const list = await ti.indicators(P(tA), { source: 'spec-csv' });
      expect(list.items.every((i: any) => i.withheld && i.value === null)).toBe(true);
      await ti.setClearance(P(tA), { max_tlp: 'amber', reason: 'spec: back to amber' });
      const st = await ti.status(P(tA));
      expect(st.indicators.active).toBeGreaterThanOrEqual(5);
    });
  });

  it('retro-hunts hashes, answers reputation and hash lookups', async () => {
    await asTenant(tA, async ({ ti }) => {
      const hunt = await ti.retroHunt(P(tA), { hashes: [H1, 'cd'.repeat(32)], lookback_days: 7 });
      expect(hunt.events_matched).toBe(1);
      expect(hunt.found[0]).toMatchObject({ hash: H1, is_indicator: true });
      expect(hunt.not_found).toBe(1);
      expect(hunt.new_matches).toBe(0); // already matched live
      const rep = await ti.reputation(P(tA), { value: 'x.a.evil-soc.example' });
      expect(rep.verdict).toBe('malicious');
      const unknown = await ti.reputation(P(tA), { value: '198.51.100.7' });
      expect(unknown.verdict).toBe('unknown');
      const hl = await ti.hashLookup(P(tA), { hash: H1 });
      expect(hl.verdict).toBe('malicious');
      expect(hl.agent_detections.length).toBe(1);
      expect(hl.sightings.devices).toBe(1);
      const sum = await ti.summary(P(tA));
      expect(sum.last_retro_hunt.status).toBe('succeeded');
      expect(sum.matches.last_24h).toBe(2);
    });
  });

  it('builds attack paths, blast radius and the detection story in Postgres', async () => {
    await asTenant(tA, async ({ graph, m }) => {
      const br = await graph.blastRadius(P(tA), D1, { hops: 3 });
      const ids = br.reachable.map((r: any) => r.id);
      expect(ids).toEqual(expect.arrayContaining([`device:${D2}`, 'user:alice']));
      expect(br.observed).toBe(true);
      const paths = await graph.paths(P(tA), { from: `device:${D1}`, to: `device:${D2}` });
      expect(paths.paths[0].hops).toBe(1);
      expect(['connected_to', 'remote_logon']).toContain(paths.paths[0].path[0].kind);
      const attack = await graph.paths(P(tA), { to: `device:${D2}` });
      expect(attack.paths.some((x: any) => x.from === `device:${D1}`)).toBe(true);
      const [d] = await m.query(`SELECT detection_key FROM detection WHERE rule_id = 'SIQ_Test_Marker'`);
      const story = await graph.story(P(tA), d.detection_key);
      const types = new Set(story.nodes.map((x: any) => x.type));
      for (const t of ['detection', 'device', 'file', 'alert', 'incident', 'indicator', 'domain', 'ip']) expect(types.has(t)).toBe(true);
    });
  });

  it('serves the overview, feature map, workflows, endpoint risk and the vulnerability policy', async () => {
    await owner.query(
      `INSERT INTO vuln_finding (tenant_id, device_id, hostname, match_key, vuln_id, cve_id, component_key, component, component_source, match_source, confidence, severity, cvss_score, kev)
       VALUES ($1, $2, 'host', 'k1', 'CVE-2026-0001', 'CVE-2026-0001', 'openssl', 'openssl', 'dpkg', 'osv', 'high', 'critical', 9.8, true)`, [tA, D2]);
    await asTenant(tA, async ({ wf }) => {
      const p0 = await wf.vulnPolicy(P(tA));
      expect(p0.policy.enabled).toBe(false);
      const p1 = await wf.setVulnPolicy(P(tA), { enabled: true, min_severity: 'high' });
      expect(p1.findings.matching_policy).toBe(1);
    });
    const r = await pipeline.runTenant(tA);
    expect(r.vulnAlerts).toBe(1);
    await asTenant(tA, async ({ ov }) => {
      const o = await ov.overview(P(tA));
      expect(o.domains.alerts.open).toBeGreaterThan(0);
      expect(o.domains.vulnerabilities.kev).toBe(1);
      expect(o.domains.threat_intel.indicators).toBeGreaterThan(0);
      const fm = await ov.featureMap(P(tA));
      expect(fm.items.find((x: any) => x.falcon === 'Falcon Intelligence')?.status).toBe('running');
      const wfl = await ov.workflows(P(tA), {});
      const marker = wfl.items.find((x: any) => x.rule_id === 'SIQ_Test_Marker');
      expect(marker.reached).toEqual(expect.arrayContaining(['observed_on_device', 'received_by_server', 'detection', 'alert', 'acknowledged', 'incident']));
      const e = await ov.endpoint(P(tA), D1);
      expect(e.risk.score).toBeGreaterThanOrEqual(75);
      expect(e.blast_radius.devices).toBe(1);
    });
  });
});
