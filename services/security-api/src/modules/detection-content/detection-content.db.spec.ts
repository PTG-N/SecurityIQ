/**
 * Detection content (decision 17, SME EDR-02 / NFR-11) against a real
 * Postgres 16 with forced RLS, as the application role. Runs only when
 * DATABASE_URL is set (CI: .github/workflows/api.yml); otherwise skipped.
 *
 * Proves: library rules arrive as draft; shadow hits never alert; two-person
 * activation (requester refused, small-sample confirmation, FP gate); an
 * active hit from the server engine and the same hit from the device are ONE
 * detection and ONE alert with technique, severity, confidence, criticality
 * and risk score; exceptions suppress; the published rule set is valid for
 * the agent; dispositions feed the weekly review; simulations are scored by
 * the server; tenant isolation.
 */
import { randomUUID } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DataSource, EntityManager } from 'typeorm';
import { capabilitiesFor } from '../../common/auth/capabilities';
import { Principal } from '../../common/auth/principal';
import { toSecurityEventRow } from '../agent-control/wire/events';
import { AlertsService } from '../alerts/alerts.service';
import { PostgresEventStore } from '../event-store/event-store';
import { DetectionContentEngine } from './content-engine.service';
import { DetectionContentService } from './content.service';
import { parseRuleSet } from './engine';
import { DetectionLibrary } from './library.provider';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

const enc = (s: string) => Buffer.from(s, 'utf16le').toString('base64');

describeDb('detection content (Postgres, forced RLS)', () => {
  jest.setTimeout(180_000);
  const A = randomUUID(), B = randomUUID();
  const DEV = `DC-${randomUUID().slice(0, 8).toUpperCase()}`;
  const who = (id: string, roles: string[], t = A): Principal => ({ userId: id, email: `${id}@qg.test`, tenantId: t, roles, capabilities: capabilitiesFor(roles) });
  const det1 = who('det1', ['DETECTION_ENGINEER']), det2 = who('det2', ['DETECTION_ENGINEER']), analyst = who('ana', ['SOC_ANALYST', 'ENDPOINT_SECURITY']);
  let owner: DataSource, ds: DataSource;
  const ctx: { manager: EntityManager | null } = { manager: null };
  const audit = { append: jest.fn(async () => ({})) } as any;
  const published: any[] = [];
  const releases = { publish: jest.fn(async (_m: any, _t: string, _a: string, input: any) => {
    const chunks: Buffer[] = [];
    for await (const c of input.body) chunks.push(Buffer.from(c));
    published.push({ ...input, text: Buffer.concat(chunks).toString('utf8') });
    return { sha256: 'a'.repeat(64) };
  }) } as any;
  let svc: DetectionContentService, engine: DetectionContentEngine;

  function as<T>(t: string, fn: (m: EntityManager) => Promise<T>): Promise<T> {
    return ds.transaction(async (m) => {
      await m.query(`SELECT set_config('app.tenant_id', $1, true)`, [t]);
      ctx.manager = m;
      try { return await fn(m); } finally { ctx.manager = null; }
    });
  }

  async function addEvent(e: any, receivedAgo = 0) {
    const ev = { event_key: e.event_key ?? randomUUID().replace(/-/g, ''), severity: 'info', occurred_at: new Date(Date.now() - receivedAgo * 1000 - 5000).toISOString(),
      device_id: DEV, module: 'telemetry', ...e };
    const row: any = toSecurityEventRow(ev, { tenantId: A, schemaVersion: '2.11.0', agentVersion: 'test' });
    row.received_at = new Date(Date.now() - receivedAgo * 1000);
    const cols = Object.keys(row);
    await as(A, (m) => m.query(`INSERT INTO security_event (${cols.join(', ')}) VALUES (${cols.map((c, i) => (c === 'raw_event' || c === 'metadata' ? `$${i + 1}::jsonb` : `$${i + 1}`)).join(', ')})`,
      cols.map((c) => (c === 'raw_event' || c === 'metadata' ? JSON.stringify(row[c]) : row[c]))));
    return ev;
  }
  const ps = (cmd: string, parent = 'explorer.exe') => ({ event_type: 'process_start', user_name: 'QG\\alice',
    process: { pid: 4100, process_name: 'powershell.exe', command_line: cmd, parent_name: parent } });

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const t of [A, B]) await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [t, `dc-${t.slice(0, 8)}`, 'detection content spec']);
    ds = new DataSource({ type: 'postgres', url: DATABASE_URL, logging: ['error'],
      entities: Object.values(require('../../entities')).filter((e: any) => typeof e === 'function') as any });
    await ds.initialize();
    const lib = new DetectionLibrary();
    expect(lib.loaded).toBe(true);
    svc = new DetectionContentService(ds, ctx as any, audit, lib, releases);
    engine = new DetectionContentEngine(ds, new AlertsService(ctx as any), new PostgresEventStore(), lib, svc);
    engine.settleOverrideMs = 0;
    await as(A, (m) => m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status)
      VALUES ($1, $2, 'pk', 'pilot-laptop-1', 'windows', '1.0.0', now(), now(), 'active')`, [A, DEV]));
    // The engine reads from the cursor start; place it before the test events.
    await engine.runTenant(A);
  });

  afterAll(async () => { await ds?.destroy(); await owner?.destroy(); });

  it('lists the library as draft, with tests passing and ATT&CK coverage', async () => {
    const l = await as(A, () => svc.list(det1, {}));
    expect(l.total).toBeGreaterThanOrEqual(60);
    expect(l.lifecycle_counts.draft).toBe(l.total);
    expect(l.items.every((r: any) => r.test.status === 'passed')).toBe(true);
    const c = await as(A, () => svc.coverage(det1));
    expect(c.totals.active_tested).toBe(0);
    expect(c.tactics.find((t: any) => t.tactic === 'credential_access')!.counts.rules).toBeGreaterThan(5);
    await expect(as(A, () => svc.list(det1, { tactic: 'pwnage' }))).rejects.toThrow();
  });

  it('shadow hits are recorded, never alerted; one anchor seen by device and server is one hit per source', async () => {
    const r = await as(A, () => svc.bulk(det1, { rule_ids: ['SIQ-WIN-EXEC-001', 'SIQ-WIN-PERS-002', 'SIQ-WIN-CRED-010'], to: 'shadow', reason: 'pilot shadow week 1' }));
    expect(r.done).toBe(3);
    const e1 = await addEvent(ps(`powershell -enc ${enc("Write-Output 'shadow'")}`));
    await addEvent({ event_type: 'detection', module: 'detect', severity: 'high', process: e1.process, user_name: e1.user_name,
      rule: { rule_id: 'SIQ-WIN-EXEC-001', rule_description: 'Encoded PowerShell command line', mitre_technique: 'T1059.001', mitre_tactic: 'execution' },
      raw_event: { engine: 'sdr', lifecycle: 'shadow', rule_version: 1, ruleset_version: '1.1', confidence: 0.8, anchor_event_key: e1.event_key,
        anchor_event_type: 'process_start', anchor_occurred_at: e1.occurred_at } });
    for (let i = 0; i < 11; i++) await addEvent({ event_type: 'logon', severity: 'low', user_name: 'administrator',
      network: { direction: 'inbound', source_ip: '203.0.113.7' }, raw_event: { outcome: 'failure' }, occurred_at: new Date(Date.now() - 30_000 + i * 1000).toISOString() });
    const out = await engine.runTenant(A);
    expect(out.hits).toBe(3); // EXEC-001 from server and agent, CRED-010 from server
    const hits = await as(A, () => svc.hits(det1, {}));
    expect(hits.items.map((h: any) => `${h.rule_id}:${h.source}:${h.outcome}`).sort()).toEqual(
      ['SIQ-WIN-CRED-010:server:shadow', 'SIQ-WIN-EXEC-001:agent:shadow', 'SIQ-WIN-EXEC-001:server:shadow']);
    expect((await as(A, () => svc.alerts(det1, {}))).items).toHaveLength(0);
    expect((await engine.runTenant(A)).hits).toBe(0); // nothing read twice
    // A false positive on PERS-002's shadow hit blocks its activation later.
    await addEvent({ event_type: 'process_start', user_name: 'QG\\it', process: { pid: 7, process_name: 'reg.exe', command_line: 'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Tray /d x /f' } });
    await engine.runTenant(A);
    const regHit = (await as(A, () => svc.hits(det1, { rule_id: 'SIQ-WIN-PERS-002' }))).items[0];
    await as(A, () => svc.dispositionHit(analyst, regHit.id, { disposition: 'false_positive', note: 'IT tray deployment' }));
  });

  it('activation takes a second detection engineer, a passing test and a shadow FP rate under 5%', async () => {
    const req = await as(A, () => svc.transition(det1, 'SIQ-WIN-EXEC-001', { to: 'active', reason: 'one clean week in shadow' }));
    expect(req.status).toBe('pending_approval');
    await expect(as(A, () => svc.decide(det1, req.request.id, true, {}))).rejects.toThrow(/separation of duties/);
    await expect(as(A, () => svc.decide(det2, req.request.id, true, {}))).rejects.toThrow(/small_sample/);
    const ok = await as(A, () => svc.decide(det2, req.request.id, true, { small_sample: true, note: 'pilot sample' }));
    expect(ok).toMatchObject({ status: 'approved', lifecycle: 'active', small_sample: true });
    const r2 = await as(A, () => svc.transition(det1, 'SIQ-WIN-PERS-002', { to: 'active', reason: 'try to activate a noisy rule' }));
    await expect(as(A, () => svc.decide(det2, r2.request.id, true, { small_sample: true }))).rejects.toThrow(/false-positive rate 100\.0%/);
    // The database refuses a self-approval even outside the service.
    await expect(as(A, (m) => m.query(`UPDATE detection_content_lifecycle_request SET decided_by = requested_by, status = 'approved' WHERE id = $1`, [r2.request.id])))
      .rejects.toThrow(/detection_content_lr_sod_ck/);
  });

  it('an active hit is one detection and one alert with technique, severity, confidence, criticality and risk', async () => {
    await as(A, () => svc.setCriticality(analyst, DEV, { criticality: 'high', reason: 'finance laptop' }));
    const e = await addEvent(ps(`powershell -NoProfile -EncodedCommand ${enc("Write-Output 'active'")}`));
    await addEvent({ event_type: 'detection', module: 'detect', severity: 'high', process: e.process,
      rule: { rule_id: 'SIQ-WIN-EXEC-001', rule_description: 'Encoded PowerShell command line', mitre_technique: 'T1059.001', mitre_tactic: 'execution' },
      raw_event: { engine: 'sdr', lifecycle: 'active', rule_version: 1, confidence: 0.8, anchor_event_key: e.event_key, anchor_event_type: 'process_start', anchor_occurred_at: e.occurred_at } });
    await engine.runTenant(A);
    const alerts = (await as(A, () => svc.alerts(det1, {}))).items;
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ rule_id: 'SIQ-WIN-EXEC-001', mitre_technique: 'T1059.001', mitre_tactic: 'execution', severity: 'high', confidence: 0.8 });
    expect(alerts[0].detection_content).toMatchObject({ criticality: 'high', risk_score: 80, technique: 'T1059.001', severity: 'high', confidence: 0.8 });
    const dets = await as(A, (m) => m.query(`SELECT detection_key FROM detection WHERE tenant_id = $1 AND rule_id = 'SIQ-WIN-EXEC-001'`, [A]));
    expect(dets).toHaveLength(1);
    expect(dets[0].detection_key).toMatch(new RegExp(`^sdr:${DEV}:SIQ-WIN-EXEC-001:\\d{4}-\\d{2}-\\d{2}T\\d{2}$`));
    const d = await as(A, () => svc.dispositionAlert(analyst, alerts[0].id, { disposition: 'true_positive' }));
    expect(d.disposition).toBe('true_positive');
    const fp = await as(A, () => svc.fpReview(det1, { weeks: 2 }));
    expect(fp.overall.dispositioned).toBe(2);
    expect(fp.items[0].rules.find((r: any) => r.rule_id === 'SIQ-WIN-PERS-002').over_target).toBe(true);
  });

  it('exceptions suppress, and the published rule set is one the agent accepts', async () => {
    await expect(as(A, () => svc.addException(det1, { rule_id: 'SIQ-WIN-EXEC-001', field: 'process.pid', op: 'equals', value: '1', reason: 'not a text field' }))).rejects.toThrow();
    await expect(as(A, () => svc.addException(det1, { rule_id: 'SIQ-WIN-EXEC-001', field: 'process.parent_name', op: 'equals', value: 'x', reason: 'too long', expires_in_days: 120 }))).rejects.toThrow();
    const x = await as(A, () => svc.addException(det1, { rule_id: 'SIQ-WIN-EXEC-001', field: 'process.parent_name', op: 'equals', value: 'mgmtagent.exe', reason: 'management agent runs encoded health checks' }));
    await addEvent(ps(`powershell -enc ${enc("Write-Output 'health'")}`, 'MgmtAgent.exe'));
    await engine.runTenant(A);
    const hits = (await as(A, () => svc.hits(det1, { rule_id: 'SIQ-WIN-EXEC-001' }))).items;
    expect(hits.some((h: any) => h.outcome === 'suppressed' && h.exception_id === x.id)).toBe(true);
    expect((await as(A, () => svc.alerts(det1, {}))).items).toHaveLength(1);
    const pub = await as(A, () => svc.publish(det1, { reason: 'spec publish' }));
    expect(pub).toMatchObject({ published: true, rules_active: 1, rules_shadow: 2, exceptions: 1 });
    const set = parseRuleSet(published[published.length - 1].text);
    expect(set.doc.version).toBe(pub.version);
    expect(set.compiled.map((c) => `${c.rule.id}:${c.rule.lifecycle}`).sort()).toEqual(
      ['SIQ-WIN-CRED-010:shadow', 'SIQ-WIN-EXEC-001:active', 'SIQ-WIN-PERS-002:shadow']);
    expect(published[published.length - 1].kind).toBe('ARTIFACT_KIND_DETECTION_RULES');
    expect((await as(A, () => svc.publish(det1, { reason: 'again' }))).reason).toBe('unchanged');
  });

  it('simulation results are computed by the server from hits; other tenants see nothing', async () => {
    const started = new Date(Date.now() - 5 * 60_000).toISOString(), finished = new Date().toISOString();
    const sim = await as(A, () => svc.addSimulation(analyst, { device_id: DEV, platform: 'windows', label: 'spec run', started_at: started, finished_at: finished,
      scenarios: [{ id: 't1059-001-encoded', technique: 'T1059.001', expected_rules: ['SIQ-WIN-EXEC-001'] },
        { id: 't1003-001-comsvcs', technique: 'T1003.001', expected_rules: ['SIQ-WIN-CRED-001'] }] }));
    expect(sim.detected).toBe(1);
    expect(sim.detection_rate).toBe(0.5);
    expect(sim.by_technique).toEqual([{ technique: 'T1003.001', total: 1, detected: 0, rate: 0 }, { technique: 'T1059.001', total: 1, detected: 1, rate: 1 }]);
    const other = who('det1', ['DETECTION_ENGINEER'], B);
    expect((await as(B, () => svc.hits(other, {}))).items).toHaveLength(0);
    expect((await as(B, () => svc.alerts(other, {}))).items).toHaveLength(0);
    expect((await as(B, () => svc.list(other, {}))).lifecycle_counts.active).toBe(0);
  });
});
