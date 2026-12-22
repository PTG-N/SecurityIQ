/**
 * Lane ti end to end against a real Postgres 16 (forced RLS, the app role).
 * Runs only when DATABASE_URL is set (CI: api.yml, postgres job). Feeds are
 * imported from the recorded-format fixtures (never fetched); agent events go
 * in through the real agent event path; the indicator set is published
 * through the real release registry into a temporary artefact store.
 */
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { Principal } from '../../common/auth/principal';
import { AgentArtifactReleaseService } from '../agent-control/agent-artifact-release.service';
import { loadAgentControlConfig } from '../agent-control/agent-control.config';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { FilesystemArtifactStore } from '../agent-control/artifacts/artifact-store';
import { AlertsService } from '../alerts/alerts.service';
import { SocPipelineService } from '../soc/pipeline.service';
import { ThreatIntelService } from '../soc/threat-intel/threat-intel.service';
import { bindTenant } from '../soc/util';
import { builtinFeed } from './catalogue';
import { TiService } from './ti.service';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;
const FIX = join(__dirname, 'fixtures');

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

async function rejects(p: Promise<unknown>, re: RegExp) {
  let err: any;
  try { await p; } catch (e) { err = e; }
  expect(err).toBeDefined();
  expect(String(err?.response?.detail ?? err?.response?.message ?? err?.message)).toMatch(re);
}

describeDb('threat intelligence, production (Postgres)', () => {
  jest.setTimeout(180_000);
  const tA = randomUUID();
  const tB = randomUUID();
  let owner: DataSource;
  let ds: DataSource;
  let events: AgentEventsService;
  let pipeline: SocPipelineService;
  let releases: AgentArtifactReleaseService;
  let artDir: string;
  const audits: any[] = [];
  const audit = { append: async (_m: unknown, e: any) => { audits.push(e); return {}; } } as any;
  const suffix = randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
  const D1 = `TI1-${suffix}`;
  const analyst = `ti-${suffix.toLowerCase()}@ti.test`;
  const P = (tenantId: string): Principal => ({ userId: analyst, email: analyst, tenantId, roles: ['SOC_ANALYST'], capabilities: new Set(['*']) });

  function asTenant<T>(tenantId: string, fn: (s: { m: EntityManager; ti: TiService; store: ThreatIntelService }) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => {
      await bindTenant(m, tenantId);
      const ctx = { manager: m, tenantId, isBound: true } as any;
      const store = new ThreatIntelService(ds, ctx, audit, pipeline);
      return fn({ m, store, ti: new TiService(ds, ctx, audit, store, releases) });
    });
  }
  /** A service bound to nothing, for the background paths (imports run their own transactions). */
  const bg = () => {
    const ctx = { manager: ds.manager } as any;
    const store = new ThreatIntelService(ds, ctx, audit, pipeline);
    return new TiService(ds, ctx, audit, store, releases);
  };
  let n = 0;
  const ev = (type: string, extra: Record<string, unknown>) => ({
    event_key: `ti-${suffix}-${++n}`, event_type: type, severity: 'info', occurred_at: new Date(Date.now() - 300_000).toISOString(), device_id: D1,
    hostname: 'ti-host', module: 'telemetry', ...extra,
  });
  async function upload(evs: unknown[]) {
    const ack = await events.upload({ tenantId: tA, deviceId: D1, platform: 'linux' } as any, { device_id: D1, schema_version: '2.10.0', agent_version: '1.5.0', events: evs }, 1000);
    expect(ack.rejected).toBe(0);
    await owner.query(`UPDATE security_event SET received_at = now() - interval '90 seconds' WHERE tenant_id = $1 AND received_at > now() - interval '60 seconds'`, [tA]);
    await pipeline.runTenant(tA);
  }
  const matchedValues = async () => (await owner.query(
    `SELECT i.source, x.matched_value FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = $1 ORDER BY 1, 2`, [tA]))
    .map((r: any) => `${r.source}:${r.matched_value}`);

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [tA, tB]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `ti-${t.slice(0, 8)}`, 'ti spec']);
    await owner.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at)
      VALUES ($1, $2, 'k', 'ti-host', 'linux', '1.5.0', now(), now())`, [tA, D1]);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'],
      entities: Object.values(require('../../entities')).filter((e: any) => typeof e === 'function') as any });
    await ds.initialize();
    events = new AgentEventsService(ds);
    pipeline = new SocPipelineService(ds, new AlertsService({ manager: ds.manager } as any));
    artDir = mkdtempSync(join(tmpdir(), 'ti-art-'));
    releases = new AgentArtifactReleaseService(new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: artDir })), audit, ds);
  });

  afterAll(async () => {
    await ds?.destroy();
    await owner?.destroy();
    if (artDir) rmSync(artDir, { recursive: true, force: true });
  });

  it('imports built-in feeds from fixtures with parsers, caps, licences and health', async () => {
    const svc = bg();
    for (const [id, file] of [['abusech-sslbl-ip', 'sslbl-sslipblacklist.csv'], ['spamhaus-drop-v4', 'spamhaus-drop_v4.json'], ['digitalside-domains', 'digitalside-latestdomains.txt']]) {
      const r = await svc.importBuiltin(tA, builtinFeed(id)!, readFileSync(join(FIX, file)), undefined, 'spec', `fixture:${file}`);
      expect([id, r.status]).toEqual([id, 'succeeded']);
    }
    const failed = await svc.importBuiltin(tA, builtinFeed('abusech-feodo')!, null, 'HTTP 503 from feodotracker.abuse.ch', 'spec');
    expect(failed.status).toBe('failed');
    // Row cap: one row kept, the rest counted.
    const capped = await svc.importBuiltin(tA, { ...builtinFeed('digitalside-ips')!, maxRows: 1 }, readFileSync(join(FIX, 'digitalside-latestips.txt')), undefined, 'spec');
    expect([capped.added, capped.capped, capped.rejected]).toEqual([1, 1, 1]);

    const cat = await asTenant(tA, ({ ti }) => ti.catalogue(P(tA)));
    const by = Object.fromEntries(cat.items.map((f: any) => [f.feed_id, f]));
    expect(by['abusech-sslbl-ip']).toMatchObject({ health: 'fresh', enabled: true, indicators_active: 2, licence: { commercial: 'free' } });
    expect(by['spamhaus-drop-v4'].indicators_active).toBe(2);
    expect(by['abusech-feodo']).toMatchObject({ health: 'failing', last_error: 'HTTP 503 from feodotracker.abuse.ch' });
    expect(by['abusech-malwarebazaar']).toMatchObject({ enabled: false, health: 'disabled', needs_auth_key: true, licence: { commercial: 'subscription' } });
    expect(by['digitalside-ips'].last_import.capped).toBe(1);
    // The soc feeds view lists the built-ins too.
    const soc = await asTenant(tA, ({ store }) => store.feeds(P(tA)));
    expect(soc.items.find((f: any) => f.feed_id === 'abusech-malwarebazaar')).toMatchObject({ builtin: true, enabled: false });

    // Licence-gated feeds need an acknowledgement; every change is audited.
    await asTenant(tA, ({ ti }) => rejects(ti.setFeed(P(tA), 'abusech-malwarebazaar', { enabled: true, reason: 'enable for the spec' }), /licence_ack/));
    const on = await asTenant(tA, ({ ti }) => ti.setFeed(P(tA), 'abusech-malwarebazaar', { enabled: true, licence_ack: true, reason: 'subscription held (spec)' }));
    expect(on).toMatchObject({ enabled: true, licence_acknowledged: { by: analyst } });
    await asTenant(tA, ({ ti }) => ti.setFeed(P(tA), 'digitalside-domains', { confidence: 75, reason: 'raise OSINT confidence' }));
    expect(audits.filter((a) => a.action === 'threat_intel.feed_settings').length).toBe(2);
    // Tenant B sees none of it (forced RLS).
    const catB = await asTenant(tB, ({ ti }) => ti.catalogue(P(tB)));
    expect(catB.items.every((f: any) => f.indicators_active === 0 && f.last_success_at === null)).toBe(true);
  });

  it('scores, matches CIDR blocks, and honours the allow list and false positives on the server', async () => {
    const rows = await asTenant(tA, async ({ m, ti }) => { await ti.rescore(m, tA); return ti.search(P(tA), { type: 'ipv4', source: 'abusech-sslbl-ip' }); });
    expect(rows.items.map((r: any) => [r.value, r.score]).sort()).toEqual([['198.51.100.20', 81], ['198.51.100.21', 81]]);

    await asTenant(tA, ({ ti }) => ti.addAllow(P(tA), { value: '198.51.100.20', reason: 'our partner gateway (spec)' }));
    await asTenant(tA, ({ ti }) => rejects(ti.addAllow(P(tA), { value: '198.51.100.20', reason: 'duplicate entry for spec' }), /already/));
    await upload([
      ev('network_connect', { network: { protocol: 'tcp', direction: 'outbound', destination_ip: '198.51.100.20', destination_port: 443 } }),
      ev('network_connect', { network: { protocol: 'tcp', direction: 'outbound', destination_ip: '198.51.100.21', destination_port: 443 } }),
      ev('dns_query', { network: { domain: 'x.cdn.payload-host.test', protocol: 'dns' } }),
    ]);
    expect(await matchedValues()).toEqual(['abusech-sslbl-ip:198.51.100.21', 'digitalside-domains:x.cdn.payload-host.test', 'spamhaus-drop-v4:198.51.100.21']);

    // A false positive (from its match) stops that indicator only; the DROP block still matches.
    const [mt] = await owner.query(`SELECT x.id FROM ti_match x JOIN ti_indicator i ON i.id = x.indicator_id WHERE x.tenant_id = $1 AND i.source = 'abusech-sslbl-ip'`, [tA]);
    const fp = await asTenant(tA, ({ ti }) => ti.matchFalsePositive(P(tA), mt.id, { reason: 'shared CDN address (spec)' }));
    expect(fp.false_positive).toBe(true);
    await upload([ev('network_connect', { network: { protocol: 'tcp', direction: 'outbound', destination_ip: '198.51.100.21', destination_port: 8443 } })]);
    const after = await matchedValues();
    expect(after.filter((v) => v.startsWith('abusech-sslbl-ip')).length).toBe(1); // only the match from before the mark
    expect(after.filter((v) => v.startsWith('spamhaus-drop-v4')).length).toBe(2);

    const detail = await asTenant(tA, ({ ti }) => ti.detail(P(tA), fp.id));
    expect(detail).toMatchObject({ false_positive: true, device_protection: { layer: 'ip', in_device_set: false } });
    expect(audits.map((a) => a.action)).toEqual(expect.arrayContaining(['threat_intel.allow_added', 'threat_intel.false_positive_marked']));
  });

  it('publishes a signed indicator set to agents, skips unchanged content and reports each device', async () => {
    await asTenant(tA, ({ store }) => store.createIndicator(P(tA), { value: 'd'.repeat(64), type: 'sha256', confidence: 95, tlp: 'green' }));
    await asTenant(tA, ({ store }) => store.createIndicator(P(tA), { value: 'e'.repeat(64), type: 'sha256', confidence: 95, tlp: 'red' }));
    await asTenant(tA, ({ ti }) => ti.addAllow(P(tA), { type: 'domain', value: 'malware-drop.example', reason: 'test lab host (spec)' }));
    await asTenant(tA, ({ ti }) => rejects(ti.setProtection(P(tA), { ip: { mode: 'kill' }, reason: 'bad mode for spec' }), /ip.mode/));
    await asTenant(tA, ({ ti }) => ti.setProtection(P(tA), { domain: { mode: 'block', min_confidence: 40 }, reason: 'block OSINT domains (spec)' }));
    const pub = await asTenant(tA, ({ ti }) => ti.publish(P(tA), { reason: 'first set (spec)' }));
    expect(pub).toMatchObject({ published: true, counts: { sha256: 1, domain: 1, ip: 2, 'allow-ip': 1, 'allow-domain': 1 } });
    const [rel] = await owner.query(`SELECT kind, version, platform, sha256 FROM agent_artifact_release WHERE tenant_id = $1`, [tA]);
    expect(rel).toMatchObject({ kind: 'ARTIFACT_KIND_INDICATOR_SET', version: (pub as any).version, platform: 'any' });
    const body = (await releases.buildsOfVersion(tA, 'ARTIFACT_KIND_INDICATOR_SET', (pub as any).version))[0];
    expect(body.sha256).toBe(rel.sha256);
    const stored = readFileSync(join(artDir, 'tenants', tA, 'ARTIFACT_KIND_INDICATOR_SET', (pub as any).version, 'any-any')).toString('utf8');
    expect(stored.split('\n')[0]).toBe('securityiq.indicator-set/v1');
    expect(stored).toContain(`sha256 ${'d'.repeat(64)} `);
    expect(stored).not.toContain('e'.repeat(64)); // TLP:RED never leaves the server
    expect(stored).not.toMatch(/^domain malware-drop\.example /m); // allow-listed
    expect(stored).toContain('allow-domain malware-drop.example');
    expect(stored).not.toMatch(/^ip 198\.51\.100\.21 /m); // false positive
    expect(stored).toMatch(/^ip 198\.51\.100\.0\/24 100$/m); // 95 + 5 for the device that sighted it
    expect(JSON.parse(stored.split('\n')[1]).layers.domain).toEqual({ mode: 'block', min_confidence: 40 });

    const again = await asTenant(tA, ({ ti }) => ti.publish(P(tA), {}));
    expect(again).toMatchObject({ published: false, reason: 'unchanged' });

    // The device reports the version it holds.
    await owner.query(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, update_status, module_health)
      VALUES ($1, $2, now(), $3::jsonb, $4::jsonb)
      ON CONFLICT (tenant_id, device_id) DO UPDATE SET update_status = EXCLUDED.update_status, module_health = EXCLUDED.module_health`,
      [tA, D1, JSON.stringify({ ARTIFACT_KIND_INDICATOR_SET: { version: (pub as any).version, state: 'applied', detail: '', at: new Date().toISOString() } }),
        JSON.stringify([{ module: 'prevent', state: 'healthy', detail: `sets: indicators:${(pub as any).version}` }, { module: 'firewall', state: 'disabled', detail: `no firewall policy applied; indicators:${(pub as any).version} ip layer audit` }])]);
    const devs = await asTenant(tA, ({ ti }) => ti.devices(P(tA), {}));
    expect(devs.summary).toMatchObject({ devices: 1, current: 1 });
    expect(devs.items[0].modules.prevent.indicator_set).toBe((pub as any).version);
    const vers = await asTenant(tA, ({ ti }) => ti.versions(P(tA), {}));
    expect(vers.items).toHaveLength(1);
    expect(audits.some((a) => a.action === 'threat_intel.device_set_published')).toBe(true);
  });

  it('lists device blocks and audits, expires in bulk, and the old soc routes still answer', async () => {
    await upload([
      ev('web_block', { module: 'webfilter', response_status: 'blocked', network: { protocol: 'dns', direction: 'outbound', domain: 'cdn.payload-host.test' },
        raw_event: { method: 'dns', reason: 'threat_intel', match: 'cdn.payload-host.test', threat_intel: { set_version: '1.1', score: 75, mode: 'block' } } }),
      ev('firewall_block', { module: 'firewall', response_status: 'detected', network: { protocol: 'tcp', direction: 'outbound', destination_ip: '203.0.113.9', destination_port: 443 },
        rule: { rule_id: 'ti-indicator' }, raw_event: { mode: 'audit', threat_intel: { set_version: '1.1', score: 95, mode: 'audit' } } }),
      ev('detection', { module: 'prevent', severity: 'critical', response_status: 'detected', file: { file_path: '/tmp/drop.bin', file_hash: 'd'.repeat(64) },
        rule: { rule_id: 'SIQ.ThreatIntel.Hash' }, raw_event: { auto_quarantine: { status: 'quarantined', quarantine_id: 'q1' } } }),
    ]);
    const mts = await asTenant(tA, ({ ti }) => ti.matches(P(tA), { days: 7 }));
    expect(mts.device_events.map((e: any) => e.layer).sort()).toEqual(['domain', 'hash', 'ip']);
    expect(mts.device_counts).toMatchObject({ blocked: 1, audited: 1, quarantined: 1 });
    expect(mts.server_matches.length).toBeGreaterThan(0);

    await asTenant(tA, ({ ti }) => rejects(ti.bulk(P(tA), { action: 'expire', reason: 'no filter given (spec)', filter: {} }), /at least one filter/));
    const bulk = await asTenant(tA, ({ ti }) => ti.bulk(P(tA), { action: 'expire', reason: 'retire the OSINT domain feed (spec)', filter: { source: 'digitalside-domains' } }));
    expect(bulk.changed).toBe(2);
    const live = await asTenant(tA, ({ ti }) => ti.search(P(tA), { source: 'digitalside-domains' }));
    expect(live.total).toBe(0);
    const expired = await asTenant(tA, ({ ti }) => ti.search(P(tA), { source: 'digitalside-domains', state: 'expired' }));
    expect(expired.total).toBe(2);

    const status = await asTenant(tA, ({ store }) => store.status(P(tA)));
    expect(status.agent_side_blocking.available).toBe(true);
    const ov = await asTenant(tA, ({ ti }) => ti.overview(P(tA)));
    expect(ov.protection.devices.current).toBe(1);
    expect(ov.curation.false_positives).toBe(1);
    // Allow-list removal is audited and reversible.
    const al = await asTenant(tA, ({ ti }) => ti.allowList(P(tA), {}));
    const rm = await asTenant(tA, ({ ti }) => ti.removeAllow(P(tA), al.items[0].id, { reason: 'no longer trusted (spec)' }));
    expect(rm.removed).toBe(true);
  });
});
