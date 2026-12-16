/**
 * Detect lane (decision 15) against a REAL Postgres with forced RLS: every
 * view reads the seeded agent data, scans and live queries create signed
 * command rows and read their results, telemetry profiles publish signed
 * policy and report per-device state, response actions are rejected,
 * cancelled and resolved, and nothing leaks across tenants. Runs only when
 * DATABASE_URL is set (CI: .github/workflows/api.yml).
 */
import { generateKeyPairSync, randomUUID, sign as nodeSign } from 'crypto';
import { readdirSync } from 'fs';
import { join } from 'path';
import { DataSource, EntityManager } from 'typeorm';
import { BadRequestException } from '@nestjs/common';
import { bindTenant } from '../agent-control/agent-tenancy';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { AgentPolicy } from '../../entities';
import { AvService } from './av.service';
import { InvestigationService } from './investigation.service';
import { LiveQueryService } from './live-query.service';
import { ProtectionService } from './protection.service';
import { ResponseLifecycleService } from './response-lifecycle.service';
import { TelemetryProfileService } from './telemetry-profile.service';
import { readZip } from './zip';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts')).sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

describeDb('detect lane on Postgres (forced RLS)', () => {
  let owner: DataSource;
  let app: DataSource;
  const tenantA = randomUUID();
  const tenantB = randomUUID();
  const dev = `DEV-DET${randomUUID().replace(/-/g, '').slice(0, 13).toUpperCase()}`;
  const devB = `${dev}B`;
  const audits: any[] = [];
  const audit = { append: async (_m: unknown, a: any) => { audits.push(a); } } as any;
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubRaw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const signer = { sign: async (b: Buffer) => nodeSign(null, b, privateKey), publicKeyBytes: () => pubRaw };
  const keys = { tenantSigner: async () => signer } as any;
  // Stands in for AgentCommandService: writes the command row the real one would (minus the signature).
  const commands = {
    issueOperatorCommand: async (m: EntityManager, i: any) => {
      const [agent] = await m.query(`SELECT status FROM device_agent WHERE tenant_id = $1 AND device_id = $2`, [i.tenantId, i.deviceId]);
      if (!agent || agent.status !== 'active') throw new BadRequestException(`Device ${i.deviceId} has no active enrolled agent.`);
      const id = randomUUID();
      await m.query(`INSERT INTO agent_command (id, tenant_id, device_id, type, params, issued_by, issued_at, expires_at, signature, status)
                     VALUES ($1, $2, $3, $4, $5::jsonb, $6, now(), now() + interval '15 minutes', 'sig', 'queued')`,
      [id, i.tenantId, i.deviceId, i.type, JSON.stringify(i.params ?? {}), i.actor]);
      return { id, type: i.type, params: i.params, status: 'queued', expiresAt: new Date() };
    },
    listForDevice: async () => [],
  } as any;
  const av = new AvService(commands, audit);
  const prot = new ProtectionService();
  const inv = new InvestigationService(audit);
  const lq = new LiveQueryService(commands, audit);
  const policies = new AgentPolicyService(keys, audit);
  const tp = new TelemetryProfileService(policies, keys, commands, audit);
  const rl = new ResponseLifecycleService(audit);
  const inTenant = <T>(t: string, fn: (m: EntityManager) => Promise<T>) => app.transaction(async (m) => { await bindTenant(m, t); return fn(m); });
  const sha = (c: string) => c.repeat(64);
  let n = 0;
  const ev = (m: EntityManager, type: string, cols: Record<string, unknown> = {}, minutesAgo = 5) => {
    const base: Record<string, unknown> = { tenant_id: tenantA, event_key: `${dev}-${n++}`, source: 'AGENT', event_type: type, severity: 'info',
      occurred_at: new Date(Date.now() - minutesAgo * 60_000), device_id: dev, hostname: 'det-host', metadata: { agent: { module: 'telemetry' } }, ...cols };
    const keysOf = Object.keys(base);
    return m.query(`INSERT INTO security_event (${keysOf.join(', ')}) VALUES (${keysOf.map((k, i) => (['metadata', 'raw_event'].includes(k) ? `$${i + 1}::jsonb` : `$${i + 1}`)).join(', ')})`,
      keysOf.map((k) => (['metadata', 'raw_event'].includes(k) ? JSON.stringify(base[k]) : base[k])));
  };

  beforeAll(async () => {
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    for (const [t, d] of [[tenantA, dev], [tenantB, devB]] as const) {
      await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [t, `det-${t.slice(0, 8)}`, 'detect spec']);
      await owner.transaction(async (m) => {
        await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', t]);
        await m.query(`INSERT INTO device_agent (tenant_id, device_id, public_key, hostname, platform, agent_version, enrolled_at, last_heartbeat_at, status)
                       VALUES ($1, $2, 'k', 'det-host', 'linux', '1.0.0', now(), now(), 'active')`, [t, d]);
        await m.query(`INSERT INTO agent_heartbeat (tenant_id, device_id, received_at, module_health, supported_commands, artifacts_held, policy_version_applied)
                       VALUES ($1, $2, now(), $3::jsonb, $4, $5::jsonb, NULL)`, [t, d,
          JSON.stringify([{ module: 'prevent', state: 'healthy' }, { module: 'telemetry', state: 'healthy' }, { module: 'respond', state: 'healthy' },
            { module: 'collect', state: 'healthy' }]),
          ['SCAN_PATH', 'SCAN_DEVICE', 'RUN_APPROVED_QUERY', 'ISOLATE_ENDPOINT', 'REFRESH_POLICY'],
          JSON.stringify({ ARTIFACT_KIND_YARA_SET: { version: '2026.12.11.1', at: new Date(Date.now() - 2 * 3600_000).toISOString() } })]);
      });
    }
    app = new DataSource({ type: 'postgres', url: DATABASE_URL, entities: [AgentPolicy], logging: ['error'] });
    await app.initialize();
    await inTenant(tenantA, async (m) => {
      await ev(m, 'process_start', { process_name: 'bash', process_path: '/bin/bash', command_line: 'bash -c id', user_name: 'alice',
        metadata: { agent: { module: 'telemetry', process: { pid: 4242, ppid: 1, process_name: 'bash' } } } });
      await ev(m, 'process_start', { process_name: 'curl', process_path: '/usr/bin/curl', command_line: 'curl http://x',
        metadata: { agent: { module: 'telemetry', process: { pid: 4243, ppid: 4242 } } } });
      await ev(m, 'network_connect', { destination_ip: '203.0.113.7', destination_port: 443, process_name: 'curl',
        metadata: { agent: { module: 'telemetry', network: { protocol: 'tcp', destination_ip: '203.0.113.7', destination_port: 443 } } } });
      await ev(m, 'dns_query', { metadata: { agent: { module: 'telemetry', network: { domain: 'evil.example' } } } });
      await ev(m, 'logon', { user_name: 'alice', raw_event: { outcome: 'failure' }, severity: 'low' });
      await ev(m, 'logon', { user_name: 'alice', raw_event: { outcome: 'success' } });
      await ev(m, 'file_create', { file_path: '/etc/cron.d/persist', metadata: { agent: { module: 'telemetry' } } });
      await ev(m, 'detection', { severity: 'critical', rule_id: 'Test.HashBlock', file_path: '/tmp/x.bin', file_hash: sha('a'),
        mitre_technique: 'T1486', metadata: { agent: { module: 'prevent' } },
        raw_event: { verdict: 'malicious', trigger: 'on_demand', findings: [{ source: 'hash', rule: 'Test.HashBlock', severity: 'critical' }] } });
      await ev(m, 'detection', { severity: 'high', rule_id: 'prevent.ransomware.canary', metadata: { agent: { module: 'prevent' } } });
      await ev(m, 'scan_result', { raw_event: { summary: true, trigger: 'scheduled_quick', scan_kind: 'quick', files_scanned: 120, malicious: 1, suspicious: 0 },
        metadata: { agent: { module: 'prevent' } } });
      await m.query(`INSERT INTO ioc (tenant_id, ioc_type, value, value_hash, source, confidence, severity, active, first_seen, last_seen)
                     VALUES ($1, 'domain', 'evil.example', $2, 'MANUAL', 0.9, 'high', true, now(), now())`, [tenantA, sha('d')]);
      await m.query(`INSERT INTO rule_result (tenant_id, device_id, rule_id, rule_version, rule_status, name, severity, domain, state, evaluated_at)
                     VALUES ($1, $2, 'EP-CFG-L-SYSCTL-ASLR', '1', 'active', 'ASLR', 'medium', 'hardening', 'fail', now())`, [tenantA, dev]);
    });
  }, 120_000);

  afterAll(async () => {
    await app?.destroy();
    await owner?.destroy();
  });

  it('AV overview, endpoints and detections read the agent', async () => {
    const ov = await inTenant(tenantA, (m) => av.overview(m, tenantA));
    expect(ov.service).toMatchObject({ devicesEnrolled: 1, preventHealthy: 1 });
    expect(ov.last7d).toMatchObject({ scans: 1, filesScanned: 120, detections: 2 });
    const eps = await inTenant(tenantA, (m) => av.endpoints(m, tenantA));
    expect(eps.items[0]).toMatchObject({ deviceId: dev, installed: true, online: true, prevent: { state: 'healthy' },
      ruleSets: { yara: { version: '2026.12.11.1' } }, lastScan: { kind: 'quick', filesScanned: 120 } });
    expect(eps.items[0].ruleSets.yara.ageHours).toBeGreaterThanOrEqual(1.9);
    const dets = await inTenant(tenantA, (m) => av.detections(m, tenantA, {}));
    expect(dets.items.find((d: any) => d.rule === 'Test.HashBlock')).toMatchObject({ remediation: 'not_remediated', sha256: sha('a') });
    // Tenant B sees only its own device and nothing of A's events.
    const evB = await inTenant(tenantB, (m) => av.detections(m, tenantB, {}));
    expect(evB.items).toEqual([]);
  });

  it('scans: quick and full are SCAN_DEVICE, custom only from approved locations, queued ones cancel', async () => {
    const quick = await inTenant(tenantA, (m) => av.createScan(m, tenantA, 'u1', { deviceId: dev, kind: 'quick', reason: 'spec' }));
    expect(quick.commands).toEqual([expect.objectContaining({ type: 'SCAN_DEVICE', params: { scope: 'quick' }, status: 'queued' })]);
    expect(quick.status).toBe('pending');
    await expect(inTenant(tenantA, (m) => av.createScan(m, tenantA, 'u1', { deviceId: dev, kind: 'custom', path: '/etc', reason: 'x' })))
      .rejects.toThrow(/never accepted/);
    await expect(inTenant(tenantA, (m) => av.createScan(m, tenantA, 'u1', { deviceId: dev, kind: 'custom', locationIds: ['srv'], reason: 'x' })))
      .rejects.toThrow(/not an approved scan location/);
    await inTenant(tenantA, (m) => av.addLocation(m, tenantA, 'admin', { locationId: 'srv', label: 'Server data', platform: 'linux', path: '/srv' }));
    await inTenant(tenantA, (m) => av.addLocation(m, tenantA, 'admin', { locationId: 'win-pub', label: 'Public', platform: 'windows', path: 'C:\\Users\\Public' }));
    await expect(inTenant(tenantA, (m) => av.addLocation(m, tenantA, 'admin', { locationId: 'unc', label: 'x', platform: 'windows', path: '\\\\fs\\share' })))
      .rejects.toThrow(BadRequestException);
    await expect(inTenant(tenantA, (m) => av.createScan(m, tenantA, 'u1', { deviceId: dev, kind: 'custom', locationIds: ['win-pub'], reason: 'x' })))
      .rejects.toThrow(/windows location/);
    const custom = await inTenant(tenantA, (m) => av.createScan(m, tenantA, 'u1', { deviceId: dev, kind: 'custom', locationIds: ['srv'], reason: 'spec' }));
    expect(custom.commands[0]).toMatchObject({ type: 'SCAN_PATH', params: { path: '/srv' } });
    // The agent's summary for that command shows up in the scan.
    await inTenant(tenantA, (m) => ev(m, 'scan_result', { raw_event: { summary: true, trigger: 'on_demand', files_scanned: 7, malicious: 0 },
      metadata: { agent: { module: 'prevent', command_id: custom.commands[0].commandId } } }, 0));
    const detail = await inTenant(tenantA, (m) => av.scan(m, tenantA, custom.scanId));
    expect(detail.totals).toMatchObject({ roots: 1, filesScanned: 7 });
    const cancelled = await inTenant(tenantA, (m) => av.cancelScan(m, tenantA, 'u1', quick.scanId, { reason: 'wrong device' }));
    expect(cancelled).toMatchObject({ status: 'cancelled', withdrawn: [quick.commands[0].commandId] });
    // A delivered command cannot be recalled.
    await inTenant(tenantA, (m) => m.query(`UPDATE agent_command SET status = 'delivered', delivered_at = now() WHERE id = $1`, [custom.commands[0].commandId]));
    await expect(inTenant(tenantA, (m) => av.cancelScan(m, tenantA, 'u1', custom.scanId, {}))).rejects.toThrow(/cannot be recalled/);
    const list = await inTenant(tenantA, (m) => av.listScans(m, tenantA, {}));
    expect(list.items.map((s: any) => s.scanId)).toEqual(expect.arrayContaining([quick.scanId, custom.scanId]));
    expect((await inTenant(tenantB, (m) => av.listScans(m, tenantB, {}))).items).toEqual([]);
  });

  it('protection views', async () => {
    const ngav = await inTenant(tenantA, (m) => prot.ngav(m, tenantA));
    expect(ngav.scanner.detections).toBe(1);
    expect(ngav.ioc.detections).toBe(1);
    const rw = await inTenant(tenantA, (m) => prot.ransomware(m, tenantA));
    expect(rw.detections.total).toBe(1);
    const ep = await inTenant(tenantA, (m) => prot.exploitProtection(m, tenantA));
    expect(ep.attackSurfaceReduction.find((r: any) => r.ruleId === 'EP-CFG-L-SYSCTL-ASLR')).toMatchObject({ fail: 1, reported: true });
    const ps = await inTenant(tenantA, (m) => prot.protectionStatus(m, tenantA));
    expect(ps.items[0]).toMatchObject({ protection: 'protected' });
    await inTenant(tenantA, (m) => m.query(`UPDATE device_agent SET last_heartbeat_at = now() - interval '3 days' WHERE device_id = $1`, [dev]));
    const si = await inTenant(tenantA, (m) => prot.sensorIntegrity(m, tenantA));
    expect(si.items[0]).toMatchObject({ deviceId: dev, integrity: 'compromised_or_silent' });
    expect(si.items[0].findings[0].code).toBe('silent');
    await inTenant(tenantA, (m) => m.query(`UPDATE device_agent SET last_heartbeat_at = now() WHERE device_id = $1`, [dev]));
  });

  it('device investigation views', async () => {
    const q = {};
    const d = await inTenant(tenantA, (m) => inv.detections(m, tenantA, dev, q));
    expect(d.items.map((x: any) => x.rule)).toEqual(expect.arrayContaining(['Test.HashBlock', 'prevent.ransomware.canary']));
    const iocs = await inTenant(tenantA, (m) => inv.iocs(m, tenantA, dev, q));
    expect(iocs.hashSetMatches).toHaveLength(1);
    expect(iocs.observed.domains).toBe(1);
    const net = await inTenant(tenantA, (m) => inv.network(m, tenantA, dev, q));
    expect(net.remotes[0]).toMatchObject({ address: '203.0.113.7', port: 443, processes: ['curl'] });
    expect(net.domains[0]).toMatchObject({ domain: 'evil.example' });
    const procs = await inTenant(tenantA, (m) => inv.processes(m, tenantA, dev, q));
    expect(procs.running.map((p: any) => p.pid).sort()).toEqual([4242, 4243]);
    const users = await inTenant(tenantA, (m) => inv.users(m, tenantA, dev, q));
    expect(users.users[0]).toMatchObject({ user: 'alice', logons: 1, failures: 1 });
    const per = await inTenant(tenantA, (m) => inv.persistence(m, tenantA, dev, q));
    expect(per.telemetry[0].file.path).toBe('/etc/cron.d/persist');
    const mitre = await inTenant(tenantA, (m) => inv.mitre(m, tenantA, dev, q));
    expect(mitre.techniques[0]).toMatchObject({ techniqueId: 'T1486' });
    const tl = await inTenant(tenantA, (m) => inv.timeline(m, tenantA, dev, q));
    expect(tl.items.some((i: any) => i.kind === 'command')).toBe(true);
    const caps = await inTenant(tenantA, (m) => inv.responseCapabilities(m, tenantA, dev));
    expect(caps.items.find((i: any) => i.type === 'ISOLATE_ENDPOINT')).toMatchObject({ enforceable: true, needsApproval: true });
    expect(caps.items.find((i: any) => i.type === 'INSTALL_PATCHES')).toMatchObject({ enforceable: false });
    const cov = await inTenant(tenantA, (m) => inv.coverage(m, tenantA, dev));
    expect(cov.coverage.healthy).toBe(4);
    const pos = await inTenant(tenantA, (m) => inv.posture(m, tenantA, dev));
    expect(pos.security.fail).toBe(1);
    const risk = await inTenant(tenantA, (m) => inv.risk(m, tenantA, dev));
    expect(risk).toMatchObject({ assessed: false, drivers: { agentDetections7d: 2, failingPostureRules: 1 } });
    await expect(inTenant(tenantB, (m) => inv.eventsView(m, tenantB, dev, q))).rejects.toThrow(/No SecurityIQ agent/);
    const exp = await inTenant(tenantA, (m) => inv.export(m, tenantA, 'u1', dev, q));
    const files = readZip(exp.zip);
    expect(files.map((f) => f.name)).toEqual(['device.json', 'events.ndjson', 'detections.json', 'commands.json', 'artefacts.json',
      'quarantines.json', 'posture.json', 'manifest.json']);
    expect(files[1].data.toString().trim().split('\n').length).toBe(exp.manifest.events);
    expect(audits.some((a) => a.action === 'detect.device_export' && a.targetId === dev)).toBe(true);
  });

  it('live query: catalogue run, result filtered on the server', async () => {
    await expect(inTenant(tenantA, (m) => lq.run(m, tenantA, 'u1', { deviceId: dev, queryId: 'processes', sql: 'select 1', reason: 'x' })))
      .rejects.toThrow(/no query text/);
    await expect(inTenant(tenantA, (m) => lq.run(m, tenantA, 'u1', { deviceId: dev, queryId: 'dns_cache', reason: 'x' })))
      .rejects.toThrow(/not available on linux/);
    const run = await inTenant(tenantA, (m) => lq.run(m, tenantA, 'u1', { deviceId: dev, queryId: 'processes', filters: { name_contains: 'agent' }, reason: 'triage' }));
    expect(run).toMatchObject({ status: 'pending', rows: null });
    await inTenant(tenantA, (m) => m.query(`UPDATE agent_command SET status = 'succeeded', finished_at = now(), result = $2::jsonb WHERE id = $1`,
      [run.commandId, JSON.stringify({ status: 'succeeded', detail: '2 rows', output: { rows: [{ pid: 1, name: 'systemd' }, { pid: 9, name: 'securityiq-agent' }] } })]));
    const done = await inTenant(tenantA, (m) => lq.get(m, tenantA, run.runKey));
    expect(done).toMatchObject({ status: 'completed', rowCount: 2, matchedRows: 1, rows: [{ pid: 9, name: 'securityiq-agent' }] });
    expect((await inTenant(tenantA, (m) => lq.list(m, tenantA, {}))).items[0].runKey).toBe(run.runKey);
  });

  it('telemetry profiles: publish, activate, state, roll back', async () => {
    await expect(inTenant(tenantA, (m) => tp.publish(m, tenantA, 'u1', { name: 'bad', document: { event_types: ['detection'] } })))
      .rejects.toThrow(BadRequestException);
    const v1 = await inTenant(tenantA, (m) => tp.publish(m, tenantA, 'u1', { name: 'baseline', document: { event_types: ['process_start', 'logon'] } }));
    expect(v1).toMatchObject({ version: 1, integrity: { documentMatchesSha256: true, signatureValid: true } });
    const v2 = await inTenant(tenantA, (m) => tp.publish(m, tenantA, 'u1', { name: 'verbose', document: { event_types: ['process_start', 'logon', 'dns_query'] } }));
    const act = await inTenant(tenantA, (m) => tp.activate(m, tenantA, 'u1', String(v2.version), { reason: 'pilot' }));
    expect(act).toMatchObject({ profileVersion: 2, deviceGroup: null, refreshCommands: 1 });
    let st = await inTenant(tenantA, (m) => tp.deviceState(m, tenantA, dev));
    expect(st).toMatchObject({ state: 'unknown', activeProfile: { version: 2 }, targetPolicy: { matchesActiveProfile: true } });
    await inTenant(tenantA, (m) => m.query(`UPDATE agent_heartbeat SET policy_version_applied = $2 WHERE device_id = $1`, [dev, act.policyVersion]));
    st = await inTenant(tenantA, (m) => tp.deviceState(m, tenantA, dev));
    expect(st).toMatchObject({ state: 'in_sync', collecting: ['process_start', 'logon', 'dns_query'] });
    const back = await inTenant(tenantA, (m) => tp.activate(m, tenantA, 'u2', '1', { reason: 'roll back: too noisy' }));
    st = await inTenant(tenantA, (m) => tp.deviceState(m, tenantA, dev));
    expect(st).toMatchObject({ state: 'pending', activeProfile: { version: 1 } });
    await inTenant(tenantA, (m) => m.query(`UPDATE agent_heartbeat SET policy_version_applied = $2, policy_errors = '{"telemetry":"refused"}'::jsonb
                                             WHERE device_id = $1`, [dev, back.policyVersion]));
    expect((await inTenant(tenantA, (m) => tp.deviceState(m, tenantA, dev))).state).toBe('error');
    const fleet = await inTenant(tenantA, (m) => tp.devices(m, tenantA));
    expect(fleet.summary.error).toBe(1);
    const listed = await inTenant(tenantA, (m) => tp.list(m, tenantA));
    expect(listed.items.find((i: any) => i.version === 1).activeFor).toEqual(['default']);
    expect((await inTenant(tenantB, (m) => tp.list(m, tenantB))).items).toEqual([]);
  });

  it('response actions: reject, cancel before delivery, resolve an unknown outcome', async () => {
    const mk = (m: EntityManager, key: string, status: string, by = 'alice') => m.query(
      `INSERT INTO response_action (tenant_id, action_key, action_type, target_type, target_id, mode, status, requested_by, parameters)
       VALUES ($1, $2, 'ISOLATE_ENDPOINT', 'endpoint', $3, 'edr_delegate', $4, $5, '{}'::jsonb) RETURNING id`, [tenantA, key, dev, status, by]);
    const p = (userId: string) => ({ tenantId: tenantA, userId, capabilities: [] } as any);
    await inTenant(tenantA, (m) => mk(m, 'RESP-REJ', 'proposed'));
    await expect(inTenant(tenantA, (m) => rl.reject(m, p('alice'), 'RESP-REJ', { reason: 'no' }))).rejects.toThrow(/own action/);
    expect(await inTenant(tenantA, (m) => rl.reject(m, p('bob'), 'RESP-REJ', { reason: 'not justified' }))).toMatchObject({ status: 'rejected' });
    await expect(inTenant(tenantA, (m) => rl.reject(m, p('bob'), 'RESP-REJ', { reason: 'again' }))).rejects.toThrow(/only a proposed/);

    const [{ id: execId }] = await inTenant(tenantA, (m) => mk(m, 'RESP-EXE', 'executing'));
    const cmdId = randomUUID();
    await inTenant(tenantA, (m) => m.query(`INSERT INTO agent_command (id, tenant_id, device_id, type, params, approval_ref, response_action_id, issued_by,
                      issued_at, expires_at, signature, status) VALUES ($1, $2, $3, 'ISOLATE_ENDPOINT', '{}'::jsonb, $5, $4, 'dispatcher', now(),
                      now() + interval '15 minutes', 'sig', 'queued')`, [cmdId, tenantA, dev, execId, randomUUID()]));
    const c = await inTenant(tenantA, (m) => rl.cancel(m, p('alice'), 'RESP-EXE', { reason: 'wrong host' }));
    expect(c).toMatchObject({ status: 'cancelled', withdrawnCommands: [cmdId] });
    const [cmd] = await inTenant(tenantA, (m) => m.query(`SELECT status FROM agent_command WHERE id = $1`, [cmdId]));
    expect(cmd.status).toBe('cancelled');

    const [{ id: unkId }] = await inTenant(tenantA, (m) => mk(m, 'RESP-UNK', 'executing'));
    await inTenant(tenantA, (m) => m.query(`INSERT INTO agent_command (id, tenant_id, device_id, type, params, approval_ref, response_action_id, issued_by,
                      issued_at, expires_at, delivered_at, signature, status) VALUES ($1, $2, $3, 'ISOLATE_ENDPOINT', '{}'::jsonb, $5, $4, 'dispatcher',
                      now() - interval '20 minutes', now() - interval '5 minutes', now() - interval '19 minutes', 'sig', 'delivered')`,
    [randomUUID(), tenantA, dev, unkId, randomUUID()]));
    await expect(inTenant(tenantA, (m) => rl.cancel(m, p('alice'), 'RESP-UNK', { reason: 'x' }))).rejects.toThrow(/cannot be recalled/);
    expect(await inTenant(tenantA, (m) => rl.dispatchState(m, tenantA, 'RESP-UNK'))).toMatchObject({ unknown: true });
    await expect(inTenant(tenantA, (m) => rl.resolveDispatch(m, p('alice'), 'RESP-UNK', { outcome: 'took_effect', reason: 'x' })))
      .rejects.toThrow(/requester/);
    const res = await inTenant(tenantA, (m) => rl.resolveDispatch(m, p('bob'), 'RESP-UNK', { outcome: 'took_effect', reason: 'confirmed on console',
      evidence: 'host unreachable from LAN at 10:02' }));
    expect(res).toMatchObject({ status: 'completed', verificationStatus: 'verified' });
    await expect(inTenant(tenantA, (m) => rl.resolveDispatch(m, p('bob'), 'RESP-UNK', { outcome: 'took_effect', reason: 'x' })))
      .rejects.toThrow(/not unknown/);
    expect(audits.filter((a) => /^response\./.test(a.action)).map((a) => a.action))
      .toEqual(expect.arrayContaining(['response.rejected', 'response.cancelled', 'response.dispatch_resolved']));
  });
});
