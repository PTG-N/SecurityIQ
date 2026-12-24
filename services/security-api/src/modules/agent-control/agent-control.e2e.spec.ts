/**
 * agent-control end to end against a REAL Postgres (docs/agent/WIRE.md).
 *
 * Runs only when DATABASE_URL is set (CI: .github/workflows/api.yml starts
 * Postgres and sets it, as in .env.example); otherwise every test is skipped.
 * Migrations run with DATABASE_OWNER_URL when set (they create the
 * non-owner role and force RLS), else DATABASE_URL. The Nest app itself
 * connects with DATABASE_URL — with the .env.example values that is the
 * non-owner `securityiq_app` role, so row-level security is in force.
 *
 * Named *.e2e.spec.ts so the package's jest testRegex (`.*\.spec\.ts$`)
 * picks it up; there is no separate e2e jest config.
 *
 * Walks the protocol as a real agent would, over HTTP with the raw-body
 * parser main.ts installs:
 *   enrolment token → enrol (real Ed25519 CSR from node:crypto) → session
 *   long poll gets the signed policy → response action dispatched through
 *   DispatcherService (decision 7: explicit approval reference) → command
 *   delivered, signature checked → agent result settles the action → events
 *   (telemetry + inventory_change) → signed artefact GET → certificate renewal
 *   → revoke-on-supersede; and an agent_operation (INSTALL_PATCHES) from gates
 *   to a completed response action through accepted (decision 3).
 * The console's routes (decision 12) and the restore of an automatic
 * quarantine (decision 10) run over HTTP as a user would call them: dev
 * token → PrincipalMiddleware → CapabilitiesGuard → TenancyInterceptor, as in
 * main.ts. Twenty concurrent enrolments check the audit chain under load.
 */
import { EventStoreModule } from '../event-store/event-store.module';
import { INestApplication, Logger } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { TypeOrmModule, getDataSourceToken } from '@nestjs/typeorm';
import { X509Certificate, createHash, generateKeyPairSync, randomUUID } from 'crypto';
import * as express from 'express';
import { installBodyLimits } from '../../body-limits';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import request from 'supertest';
import { DataSource } from 'typeorm';
import { AuthModule } from '../../common/auth/auth.module';
import { PrincipalMiddleware } from '../../common/auth/principal.middleware';
import { CommonModule } from '../../common/common.module';
import { TenancyInterceptor } from '../../common/tenancy/tenancy.interceptor';
import { TenancyModule } from '../../common/tenancy/tenancy.module';
import appConfig from '../../config';
import * as entities from '../../entities';
import { PolicyEngineModule } from '../policy-engine/policy-engine.module';
import { DispatcherService } from '../response/dispatcher.service';
import { AgentCommandService } from './agent-command.service';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { Readable } from 'stream';
import { AgentControlModule } from './agent-control.module';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { ConfigEnforcementService } from './config/config.service';
import { AgentPolicyService } from './agent-policy.service';
import { bindTenant } from './agent-tenancy';
import { artifactSigningBytes, commandSigningBytes, policySigningBytes } from './wire/canonical';
import { RECORD_SOFTWARE_SQL } from './wire/software-registry-sql';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';
import { manifestSigningBytes } from './wire/software-manifest';
import { buildCsr, buildSelfSignedCa } from './wire/x509';
import { generateEnrolmentToken } from './wire/tokens';

const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_URL = process.env.DATABASE_OWNER_URL || DATABASE_URL;
const describeDb = DATABASE_URL ? describe : describe.skip;
const API = '/api/v1/agent-control';
const E2E_PACKAGE = Buffer.alloc(5 * 1024 * 1024 + 11, 0x42);

function migrationClasses(): Function[] {
  const dir = join(__dirname, '../../migrations');
  return readdirSync(dir)
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts'))
    .sort()
    .map((f) => Object.values(require(join(dir, f))).find((v) => typeof v === 'function') as Function);
}

function firstCertificate(chainPem: string): X509Certificate {
  const m = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/);
  if (!m) throw new Error('no certificate in chain');
  return new X509Certificate(m[0]);
}

describeDb('agent-control e2e (Postgres)', () => {
  jest.setTimeout(120_000);

  const tenantId = randomUUID();
  const savedEnv = { ...process.env };
  let work: string;
  let owner: DataSource;
  let app: INestApplication;
  let ds: DataSource;
  let http: any;

  // The "agent".
  const device = generateKeyPairSync('ed25519').privateKey;
  const devicePub = rawPublicKey(device);
  const deviceId = deviceIdFromPublicKey(devicePub);
  let commandKey: Buffer;
  let certFingerprint = '';

  /** A signed agent POST: the signature covers exactly the bytes sent. */
  function post(path: string, body: unknown, opts: { fingerprint?: string; tamper?: boolean } = {}) {
    const raw = Buffer.from(JSON.stringify(body));
    const sig = signEd25519(device, raw).toString('hex');
    const sent = opts.tamper ? Buffer.concat([raw.subarray(0, raw.length - 1), Buffer.from(' }')]) : raw;
    let r = request(http).post(`${API}/${path}`)
      .set('Content-Type', 'application/json')
      .set('X-SecurityIQ-Device', deviceId)
      .set('X-SecurityIQ-PublicKey', devicePub.toString('hex'))
      .set('X-SecurityIQ-Signature', sig);
    const fp = opts.fingerprint ?? certFingerprint;
    if (fp) r = r.set('X-Client-Cert-Sha256', fp);
    return r.send(sent.toString('utf8'));
  }

  /**
   * Owner-side test setup inside the tenant (FORCE RLS applies to a table
   * owner that is not a superuser, so bind the tenant here too).
   */
  function asOwner(sql: string, params: unknown[]) {
    return owner.transaction(async (m) => {
      await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      return m.query(sql, params);
    });
  }

  /** Run fn in a transaction bound to the test tenant (RLS), as the app does. */
  function inTenant<T = any>(fn: (m: any) => Promise<T>): Promise<T> {
    return ds.transaction(async (m: any) => {
      await bindTenant(m, tenantId);
      return fn(m);
    }) as Promise<T>;
  }

  beforeAll(async () => {
    // ── Development key material (file providers; never production) ──
    work = mkdtempSync(join(tmpdir(), 'siq-e2e-'));
    const cmd = generateKeyPairSync('ed25519').privateKey;
    commandKey = rawPublicKey(cmd);
    writeFileSync(join(work, 'command.pem'), cmd.export({ format: 'pem', type: 'pkcs8' }) as string);
    // A P-256 CA: the same issuance path as the Azure Key Vault EC-HSM provider.
    const ca = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    writeFileSync(join(work, 'ca.key'), ca.export({ format: 'pem', type: 'pkcs8' }) as string);
    writeFileSync(join(work, 'ca.crt'), buildSelfSignedCa(ca, 'SecurityIQ Device CA (e2e)', new Date(), 86400));
    // A rule bundle in the SHARED layout: never served for a pushed kind
    // (only the tenant's own registry releases are, step 7).
    mkdirSync(join(work, 'artifacts/ARTIFACT_KIND_RULE_BUNDLE/2'), { recursive: true });
    writeFileSync(join(work, 'artifacts/ARTIFACT_KIND_RULE_BUNDLE/2/any-any'), '{"bundle_id":"shared","rules":[]}');
    // A streamed software package (kind 6) and its manifest (kind 7).
    mkdirSync(join(work, 'artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/e2e-tool'), { recursive: true });
    mkdirSync(join(work, 'artifacts/ARTIFACT_KIND_SOFTWARE_MANIFEST/e2e-tool'), { recursive: true });
    writeFileSync(join(work, 'artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/e2e-tool/linux-any'), E2E_PACKAGE);
    writeFileSync(join(work, 'artifacts/ARTIFACT_KIND_SOFTWARE_MANIFEST/e2e-tool/linux-any'), JSON.stringify({
      id: 'e2e-tool', platform: 'linux', format: 'deb', sha256: createHash('sha256').update(E2E_PACKAGE).digest('hex'),
      size: E2E_PACKAGE.length, product: { name: 'E2E Tool' }, uninstall: {} }));

    Object.assign(process.env, {
      NODE_ENV: 'test',
      AGENT_COMMAND_KEY_PROVIDER: 'file', AGENT_COMMAND_KEY_FILE: join(work, 'command.pem'),
      AGENT_DEVICE_CA_PROVIDER: 'file', AGENT_DEVICE_CA_KEY_FILE: join(work, 'ca.key'), AGENT_DEVICE_CA_CERT_FILE: join(work, 'ca.crt'),
      AGENT_REQUIRE_CLIENT_CERT: 'false',
      AGENT_TRUSTED_PROXY_ADDRESSES: '127.0.0.1,::1',
      AGENT_SESSION_HOLD_SECONDS: '1', AGENT_SESSION_POLL_INTERVAL_MS: '100',
      AGENT_ARTIFACT_DIR: join(work, 'artifacts'),
      AUTH_MODE: 'dev', JWT_DEV_SECRET: randomUUID(),
      AGENT_RATE_SESSION_BURST: '100', AGENT_RATE_OTHER_BURST: '100', AGENT_RATE_EVENTS_BURST: '100', AGENT_RATE_ENROL_BURST: '100',
    });

    // ── Schema ──
    owner = new DataSource({ type: 'postgres', url: OWNER_URL, migrations: migrationClasses() as any, logging: ['error'] });
    await owner.initialize();
    await owner.runMigrations({ transaction: 'each' });
    await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [tenantId, `e2e-${tenantId.slice(0, 8)}`, 'agent-control e2e']);

    // ── App, wired like main.ts for the parts agent-control depends on ──
    const moduleRef = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({ isGlobal: true, load: [appConfig], ignoreEnvFile: true }),
        TypeOrmModule.forRoot({
          type: 'postgres', url: DATABASE_URL, synchronize: false, logging: ['error'],
          entities: Object.values(entities).filter((e: any) => typeof e === 'function') as any,
        }),
        TenancyModule,
        CommonModule,
        // The global CapabilitiesGuard (agent routes are @Public), for the console routes.
        AuthModule,
        // Global in AppModule; the response module's DataSecurityModule needs it.
        PolicyEngineModule,
        // Global in AppModule: every reader of agent events (AGENT_EVENT_STORE unset: PostgreSQL).
        EventStoreModule,
        AgentControlModule,
      ],
    }).compile();
    app = moduleRef.createNestApplication({ bodyParser: false });
    // The same parsers and limits as main.ts (SR-15): agent routes are read
    // by AgentRequestGuard after authentication, enrolment keeps raw bytes.
    installBodyLimits(app, { json: express.json, urlencoded: express.urlencoded }, { v1AgentReportEnabled: false });
    // As AppModule and main.ts: the principal from the bearer token, then one
    // tenant-bound transaction per user request.
    const principals = moduleRef.get(PrincipalMiddleware);
    app.use((req: any, res: any, next: any) => principals.use(req, res, next));
    app.useGlobalInterceptors(new TenancyInterceptor(moduleRef.get<DataSource>(getDataSourceToken())));
    await app.init();
    http = app.getHttpServer();
    // Listen once: given a server that is not listening, supertest listens and
    // closes it per request, which resets requests still in flight when many
    // run at once (the concurrent-enrolment test).
    await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', () => resolve()));
    ds = app.get<DataSource>(getDataSourceToken());
  });

  afterAll(async () => {
    await app?.close();
    await owner?.destroy();
    process.env = savedEnv;
    if (work) rmSync(work, { recursive: true, force: true });
  });

  it('walks enrol → policy → command → result → events → artefact → renew', async () => {
    const enrolment = app.get(AgentEnrolmentService);
    const policies = app.get(AgentPolicyService);

    // 1. Operator creates a single-use enrolment token.
    const { token } = await inTenant((m) => enrolment.createToken(m, tenantId, 'e2e-operator', { label: 'e2e', ttl_hours: 1 }));

    // 2. Enrol with a real Ed25519 CSR, CN = device id, body signed by the device key.
    const enrolBody = {
      device_id: deviceId, public_key: devicePub.toString('base64'),
      csr: buildCsr(device, deviceId).toString('base64'),
      hostname: 'e2e-host', platform: 'linux', os_version: 'Ubuntu 24.04', agent_version: '1.0.0',
      enrolment_token: token, key_backend: 'KEY_BACKEND_SOFTWARE',
    };
    const enrol = await post('enrol', enrolBody, { fingerprint: '' }).expect(200);
    expect(enrol.body).toMatchObject({ accepted: true, tenant_id: tenantId });
    expect(Buffer.from(enrol.body.command_public_key, 'base64')).toEqual(commandKey);
    const leaf = firstCertificate(Buffer.from(enrol.body.client_certificate, 'base64').toString('utf8'));
    expect(leaf.subject).toContain(`CN=${deviceId}`);
    expect(leaf.publicKey.asymmetricKeyType).toBe('ed25519');
    certFingerprint = createHash('sha256').update(leaf.raw).digest('hex');
    // Single use.
    await post('enrol', enrolBody, { fingerprint: '' }).expect(403);

    // 3. Publish a policy; the first poll (hello + healthy respond) gets it, signed.
    await inTenant((m) => policies.publish(m, tenantId, 'e2e-operator', { posture: { interval_minutes: 60 } }));
    const hello = {
      hello: { device_id: deviceId, agent_version: '1.0.0', event_schema_version: '2.1.0', policy_version: '0',
        modules: ['respond', 'posture'], supported_commands: ['ISOLATE_ENDPOINT', 'REFRESH_POLICY'] },
      heartbeat: { sent_at: new Date().toISOString(), modules: [{ module: 'respond', state: 'HEALTH_STATE_HEALTHY', since: new Date().toISOString() }],
        spool_depth: 0, events_dropped: 0, cpu_percent: 0.4, rss_bytes: 20_000_000, isolated: false, clock_skew_ms: 0 },
      command_results: [], update_status: [],
    };
    const first = await post('session', hello).expect(200);
    const policyMsg = first.body.messages.find((m: any) => m.policy)?.policy;
    expect(policyMsg).toBeDefined();
    const sections: Record<string, Buffer> = {};
    for (const [k, v] of Object.entries(policyMsg.sections)) sections[k] = Buffer.from(v as string, 'base64');
    expect(verifyEd25519(commandKey, policySigningBytes(policyMsg.version, sections), Buffer.from(policyMsg.signature, 'base64'))).toBe(true);

    // The signature covers the raw body: one changed byte is a 401.
    await post('session', { ...hello, hello: undefined }, { tamper: true }).expect(401);
    // A forwarded certificate fingerprint the device does not own is a 401.
    await post('session', { heartbeat: hello.heartbeat }, { fingerprint: 'ab'.repeat(32) }).expect(401);

    // 4. An approved response action goes through the dispatcher with the
    //    gate evaluation id passed explicitly (decision 7).
    const actionId = randomUUID();
    const gateId = await inTenant(async (m) => {
      await m.query(
        `INSERT INTO response_action (id, tenant_id, action_key, action_type, target_type, target_id, mode, automation_level, status, requested_by, approved_by)
         VALUES ($1, $2, $3, 'ISOLATE_ENDPOINT', 'endpoint', $4, 'edr_delegate', 'one_click_approve', 'approved', 'e2e', '{e2e-approver}')`,
        [actionId, tenantId, `RESP-E2E-${actionId.slice(0, 6)}`, deviceId]);
      let last = '';
      for (const gate of ['identity_confidence', 'blast_radius', 'owner_review']) {
        const [row] = await m.query(
          `INSERT INTO decision_gate_evaluation (tenant_id, response_action_id, gate, passed, detail) VALUES ($1, $2, $3, true, 'e2e') RETURNING id`,
          [tenantId, actionId, gate]);
        last = row.id;
      }
      return last;
    });
    const dispatcher = new DispatcherService({ get: () => undefined } as any, app.get(ConfigService), ds, undefined, app.get(AgentCommandService));
    const dispatched = await inTenant(async (m) => {
      const action = await m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } });
      const r = await dispatcher.dispatch(action, { approvalRef: gateId, manager: m });
      // What ResponseService.execute does with a dispatched action.
      await m.update(entities.ResponseAction, { id: actionId, tenantId }, { status: 'executing', executedAt: new Date() });
      return r;
    });
    expect(dispatched).toMatchObject({ dispatched: true, target: 'securityiq-agent' });

    // A reference that is not an evaluation of THIS action is refused.
    const refused = await inTenant(async (m) => {
      const action = await m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } });
      return dispatcher.dispatch(action, { approvalRef: randomUUID(), manager: m });
    });
    expect(refused).toMatchObject({ dispatched: false });

    // 5. The next poll delivers the signed command; the agent reports success.
    const second = await post('session', { heartbeat: hello.heartbeat, command_results: [], update_status: [] }).expect(200);
    const cmd = second.body.messages.find((m: any) => m.command)?.command;
    expect(cmd).toMatchObject({ id: dispatched.reference, type: 'ISOLATE_ENDPOINT', device_id: deviceId, approval_ref: gateId });
    expect(verifyEd25519(commandKey, commandSigningBytes({
      id: cmd.id, type: cmd.type, device_id: cmd.device_id, approval_ref: cmd.approval_ref,
      issued_at: new Date(cmd.issued_at), expires_at: new Date(cmd.expires_at), params: cmd.params,
    }), Buffer.from(cmd.signature, 'base64'))).toBe(true);
    expect(Date.parse(cmd.expires_at) - Date.parse(cmd.issued_at)).toBeLessThanOrEqual(15 * 60_000);

    await post('session', {
      heartbeat: hello.heartbeat, update_status: [], policy_ack: { version: policyMsg.version },
      command_results: [{ command_id: cmd.id, type: cmd.type, status: 'COMMAND_STATUS_SUCCEEDED', detail: 'isolated', module: 'respond',
        finished_at: new Date().toISOString() }],
    }).expect(200);
    const settled = await inTenant((m) => m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } }));
    expect(settled.status).toBe('completed');
    const [stored] = await inTenant((m) => m.query('SELECT status FROM agent_command WHERE id = $1', [cmd.id]));
    expect(stored.status).toBe('succeeded');

    // 6. Events: telemetry to security_event, inventory_change to change_event; re-send is idempotent.
    const now = new Date().toISOString();
    const batch = {
      device_id: deviceId, schema_version: '2.1.0', agent_version: '1.0.0',
      events: [
        { event_key: `e2e-${randomUUID()}`, event_type: 'process_start', severity: 'info', occurred_at: now, device_id: deviceId,
          module: 'telemetry', process: { pid: 42, process_name: 'bash' } },
        { event_key: `e2e-${randomUUID()}`, event_type: 'inventory_change', severity: 'low', occurred_at: now, device_id: deviceId,
          module: 'inventory', raw_event: { table: 'installed_software', change: 'changed', key: 'openssl',
            before: { version: '3.0.1' }, after: { version: '3.0.2' } } },
        { event_key: `e2e-${randomUUID()}`, event_type: 'not_a_type', severity: 'info', occurred_at: now, device_id: deviceId, module: 'x' },
      ],
    };
    const ack = await post('events', batch).expect(200);
    expect(ack.body).toMatchObject({ accepted: 2, rejected: 1 });
    await post('events', batch).expect(200);
    const counts = await inTenant(async (m) => ({
      security: (await m.query(`SELECT count(*)::int AS n FROM security_event WHERE device_id = $1 AND source = 'AGENT'`, [deviceId]))[0].n,
      changes: (await m.query(`SELECT count(*)::int AS n, max(change_type) AS t FROM change_event WHERE subject_id = $1`, [deviceId]))[0],
    }));
    expect(counts.security).toBe(1);
    expect(counts.changes).toMatchObject({ n: 1, t: 'inventory.changed' });

    // 7. SR-07: releases are published per tenant with increasing versions;
    //    the next poll announces them; a lower version is refused (409).
    const releases = app.get(AgentArtifactReleaseService);
    const bundle = Buffer.from('{"bundle_id":"e2e","rules":[{"id":"r1"}]}');
    const hashSet = Buffer.from('{"entries":[]}');
    await inTenant((m) => releases.publish(m, tenantId, 'e2e-operator', { kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '2', body: Readable.from([bundle]) }));
    await inTenant((m) => releases.publish(m, tenantId, 'e2e-operator', { kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.10.1', body: Readable.from([hashSet]) }));
    await expect(inTenant((m) => releases.publish(m, tenantId, 'e2e-operator', { kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '1.9', body: Readable.from([bundle]) })))
      .rejects.toMatchObject({ status: 409 });
    const notified = await post('session', { heartbeat: hello.heartbeat, command_results: [], update_status: [] }).expect(200);
    expect(notified.body.messages.filter((m: any) => m.update).map((m: any) => [m.update.kind, m.update.version, Buffer.from(m.update.sha256, 'base64').toString('hex')]))
      .toEqual([['ARTIFACT_KIND_RULE_BUNDLE', '2', createHash('sha256').update(bundle).digest('hex')],
        ['ARTIFACT_KIND_HASH_SET', '2026.12.10.1', createHash('sha256').update(hashSet).digest('hex')]]);
    await post('session', { heartbeat: hello.heartbeat, command_results: [],
      update_status: [{ kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '2', state: 'applied' }, { kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.10.1', state: 'applied' }] }).expect(200);

    // Artefact GET, signed over the URI; the bytes carry the command key's signature.
    const uri = `${API}/artifacts/ARTIFACT_KIND_RULE_BUNDLE/2?platform=linux&arch=amd64`;
    const art = await request(http).get(uri)
      .set('X-SecurityIQ-Device', deviceId)
      .set('X-SecurityIQ-PublicKey', devicePub.toString('hex'))
      .set('X-SecurityIQ-Signature', signEd25519(device, Buffer.from(uri)).toString('hex'))
      .set('X-Client-Cert-Sha256', certFingerprint)
      .buffer(true).parse((res: any, cb: any) => { const c: Buffer[] = []; res.on('data', (d: Buffer) => c.push(d)); res.on('end', () => cb(null, Buffer.concat(c))); })
      .expect(200);
    // SR-07: signed over the domain-separated artefact signing bytes, never raw.
    const artSig = Buffer.from(art.headers['x-securityiq-artifact-signature'], 'base64');
    expect(verifyEd25519(commandKey, artifactSigningBytes({ kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '2', platform: 'linux', arch: 'amd64', body: art.body }), artSig)).toBe(true);
    expect(verifyEd25519(commandKey, art.body, artSig)).toBe(false);
    expect(art.body.equals(bundle)).toBe(true);
    await request(http).get(uri.replace('amd64', 'arm64'))
      .set('X-SecurityIQ-Device', deviceId).set('X-SecurityIQ-PublicKey', devicePub.toString('hex'))
      .set('X-SecurityIQ-Signature', signEd25519(device, Buffer.from(uri)).toString('hex'))
      .expect(401);

    // 7b. Software package (kind 6): streamed with Content-Length and NO
    //     signature header; its manifest (kind 7) signed over the
    //     domain-separated signing bytes.
    const binary = (res: any, cb: any) => { const c: Buffer[] = []; res.on('data', (d: Buffer) => c.push(d)); res.on('end', () => cb(null, Buffer.concat(c))); };
    const getSigned = (u: string) => request(http).get(u)
      .set('X-SecurityIQ-Device', deviceId)
      .set('X-SecurityIQ-PublicKey', devicePub.toString('hex'))
      .set('X-SecurityIQ-Signature', signEd25519(device, Buffer.from(u)).toString('hex'))
      .set('X-Client-Cert-Sha256', certFingerprint)
      .buffer(true).parse(binary);
    // SR-08: not published by this tenant yet → invisible; recorded → served.
    await getSigned(`${API}/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/e2e-tool?platform=linux&arch=amd64`).expect(404);
    await inTenant((m) => m.query(RECORD_SOFTWARE_SQL, [tenantId, 'e2e-tool', 'linux', 'any', 'deb',
      createHash('sha256').update(E2E_PACKAGE).digest('hex'), E2E_PACKAGE.length, '{"name":"E2E Tool"}', null, 'e2e-operator']));
    const pkgRes = await getSigned(`${API}/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/e2e-tool?platform=linux&arch=amd64`).expect(200);
    expect(pkgRes.headers['content-length']).toBe(String(E2E_PACKAGE.length));
    expect(pkgRes.headers['x-securityiq-artifact-signature']).toBeUndefined();
    expect(Buffer.compare(pkgRes.body, E2E_PACKAGE)).toBe(0);
    const manRes = await getSigned(`${API}/artifacts/ARTIFACT_KIND_SOFTWARE_MANIFEST/e2e-tool?platform=linux&arch=amd64`).expect(200);
    expect(verifyEd25519(commandKey, manifestSigningBytes(manRes.body), Buffer.from(manRes.headers['x-securityiq-artifact-signature'], 'base64'))).toBe(true);

    // 8. Renewal: not due yet (409); once 70% of the lifetime has passed, a new
    //    certificate with the same CN; the old one survives the grace period,
    //    then revoke-on-supersede retires it.
    const renewBody = { csr: buildCsr(device, deviceId).toString('base64') };
    await post('renew', renewBody).expect(409);
    await asOwner(
      `UPDATE agent_certificate SET not_before = now() - interval '25 days', not_after = now() + interval '5 days'
        WHERE tenant_id = $1 AND fingerprint_sha256 = $2`, [tenantId, certFingerprint]);
    await post('renew', { csr: buildCsr(generateKeyPairSync('ed25519').privateKey, deviceId).toString('base64') }).expect(400);
    const renewed = await post('renew', renewBody).expect(200);
    const newLeaf = firstCertificate(Buffer.from(renewed.body.client_certificate, 'base64').toString('utf8'));
    expect(newLeaf.subject).toContain(`CN=${deviceId}`);
    expect(newLeaf.publicKey.export({ format: 'der', type: 'spki' })).toEqual(leaf.publicKey.export({ format: 'der', type: 'spki' }));
    expect(newLeaf.verify(new X509Certificate(readFileSync(join(work, 'ca.crt'))).publicKey)).toBe(true);
    const newFingerprint = createHash('sha256').update(newLeaf.raw).digest('hex');
    expect(newFingerprint).not.toBe(certFingerprint);

    await post('session', { heartbeat: hello.heartbeat }, { fingerprint: certFingerprint }).expect(200); // grace
    // Make the renewal look older than the grace period, then sweep.
    await asOwner(`UPDATE agent_certificate SET created_at = created_at - interval '2 days' WHERE fingerprint_sha256 = $1`, [certFingerprint]);
    await asOwner(`UPDATE agent_certificate SET created_at = created_at - interval '1 day' WHERE fingerprint_sha256 = $1`, [newFingerprint]);
    const revoked = await inTenant((m) => enrolment.revokeSuperseded(m, tenantId));
    expect(revoked).toBe(1);
    await post('session', { heartbeat: hello.heartbeat }, { fingerprint: certFingerprint }).expect(401);
    await post('session', { heartbeat: hello.heartbeat }, { fingerprint: newFingerprint }).expect(200);
    // The old certificate is revoked now: later tests talk as the renewed agent.
    certFingerprint = newFingerprint;
  });

  it('fleet token (decision 9): concurrent enrolments never exceed max_devices; each use recorded', async () => {
    const enrolment = app.get(AgentEnrolmentService);
    const created = await inTenant((m) => enrolment.createToken(m, tenantId, 'e2e-operator',
      { kind: 'reusable', max_devices: 2, device_group: 'e2e-fleet', label: 'Intune wave e2e' }));
    expect(created).toMatchObject({ kind: 'reusable', max_devices: 2, device_group: 'e2e-fleet' });
    expect(Date.parse(created.expires_at) - Date.now()).toBeGreaterThan(29 * 86400_000);
    await expect(inTenant((m) => enrolment.createToken(m, tenantId, 'e2e-operator', { kind: 'reusable', expires_in_days: 91 })))
      .rejects.toMatchObject({ status: 400 });

    const enrolOne = () => {
      const key = generateKeyPairSync('ed25519').privateKey;
      const pub = rawPublicKey(key);
      const id = deviceIdFromPublicKey(pub);
      const raw = Buffer.from(JSON.stringify({
        device_id: id, public_key: pub.toString('base64'), csr: buildCsr(key, id).toString('base64'),
        hostname: `fleet-${id.slice(-4)}`, platform: 'windows', agent_version: '1.0.0',
        enrolment_token: created.token, key_backend: 'KEY_BACKEND_TPM2',
      }));
      return request(http).post(`${API}/enrol`).set('Content-Type', 'application/json')
        .set('X-SecurityIQ-Device', id).set('X-SecurityIQ-PublicKey', pub.toString('hex'))
        .set('X-SecurityIQ-Signature', signEd25519(key, raw).toString('hex'))
        .send(raw.toString('utf8')).then((r: any) => ({ status: r.status, id }));
    };
    // Eight devices at once against a limit of two.
    const results = await Promise.all(Array.from({ length: 8 }, enrolOne));
    const accepted = results.filter((r) => r.status === 200);
    expect(accepted).toHaveLength(2);
    expect(results.filter((r) => r.status === 403)).toHaveLength(6);

    const [row] = await inTenant((m) => m.query('SELECT use_count, used_at FROM agent_enrolment_token WHERE id = $1', [created.id]));
    expect(row).toMatchObject({ use_count: 2, used_at: null });
    const uses = await inTenant((m) => enrolment.listTokenUses(m, tenantId, created.id));
    expect(uses.map((u: any) => u.device_id).sort()).toEqual(accepted.map((r) => r.id).sort());
    expect(uses.every((u: any) => u.device_group === 'e2e-fleet' && /^[0-9a-f]{64}$/.test(u.command_key_sha256))).toBe(true);
    const listed = await inTenant((m) => enrolment.listTokens(m, tenantId, { includeInactive: true }));
    expect(listed.find((t: any) => t.id === created.id)).toMatchObject({ status: 'exhausted', use_count: 2 });
    expect(JSON.stringify(listed)).not.toContain(created.token.split('.')[2]);

    await inTenant((m) => enrolment.revokeToken(m, tenantId, 'e2e-operator', created.id));
    const afterRevoke = await enrolOne();
    expect(afterRevoke.status).toBe(403);
  });

  it('accepted (decision 3): open until the final result or the deadline sweep; a late result is ignored and audited', async () => {
    const commands = app.get(AgentCommandService);
    const heartbeat = { sent_at: new Date().toISOString(), modules: [], spool_depth: 0, events_dropped: 0, cpu_percent: 0, rss_bytes: 0, isolated: false, clock_skew_ms: 0 };
    const issue = () => inTenant((m) => commands.issueOperatorCommand(m, {
      tenantId, deviceId, type: 'SCAN_PATH', params: { path: '/tmp' }, actor: 'e2e-operator' }));
    const result = (id: string, status: string, detail: string) => post('session', {
      heartbeat, update_status: [], command_results: [{ command_id: id, type: 'SCAN_PATH', status, detail, module: 'prevent',
        finished_at: new Date().toISOString() }] }).expect(200);
    const row = async (id: string) => (await inTenant((m) => m.query(
      'SELECT status, accepted_at, final_deadline_at, expires_at, result FROM agent_command WHERE id = $1', [id])))[0];

    // Accepted, then the final result with the same id closes it.
    const a = await issue();
    await result(a.id, 'COMMAND_STATUS_ACCEPTED', 'scan started');
    let r = await row(a.id);
    expect(r.status).toBe('accepted');
    expect(new Date(r.final_deadline_at).getTime()).toBe(new Date(r.expires_at).getTime()); // not a long-running type
    await result(a.id, 'COMMAND_STATUS_SUCCEEDED', 'scan done');
    expect((await row(a.id)).status).toBe('succeeded');

    // Accepted, then nothing: the sweep fails it at the deadline; a late result is ignored and audited.
    const b = await issue();
    await result(b.id, 'COMMAND_STATUS_ACCEPTED', 'scan started');
    await asOwner(`UPDATE agent_command SET final_deadline_at = now() - interval '1 second' WHERE id = $1`, [b.id]);
    expect(await inTenant((m) => commands.failOverdueAccepted(m, tenantId))).toBe(1);
    r = await row(b.id);
    expect(r).toMatchObject({ status: 'failed' });
    expect(r.result).toMatchObject({ detail: 'no final result before deadline', deadline: true });
    await result(b.id, 'COMMAND_STATUS_SUCCEEDED', 'scan done late');
    expect((await row(b.id)).status).toBe('failed');
    const [ignored] = await inTenant((m) => m.query(
      `SELECT count(*)::int AS n FROM audit_log WHERE target_id = $1 AND action = 'agent.command_result_ignored'`, [b.id]));
    expect(ignored.n).toBe(1);
  });

  it('agent_operation: INSTALL_PATCHES approved by the gates → command with approval_ref → accepted → succeeded → action completed', async () => {
    const at = new Date().toISOString();
    // No certificate header: AGENT_REQUIRE_CLIENT_CERT is false here, and test 1 revoked the first certificate.
    const send = (body: object) => post('session', body, { fingerprint: '' }).expect(200);
    const heartbeat = { sent_at: at, modules: [{ module: 'patch', state: 'HEALTH_STATE_HEALTHY', since: at }],
      spool_depth: 0, events_dropped: 0, cpu_percent: 0.2, rss_bytes: 20_000_000, isolated: false, clock_skew_ms: 0 };
    await send({ hello: { device_id: deviceId, agent_version: '1.0.0', event_schema_version: '2.1.0', policy_version: '0',
      modules: ['patch'], supported_commands: ['INSTALL_PATCHES'] }, heartbeat, command_results: [], update_status: [] });

    const actionId = randomUUID();
    const gateId = await inTenant(async (m) => {
      await m.query(
        `INSERT INTO response_action (id, tenant_id, action_key, action_type, target_type, target_id, mode, automation_level, reversible, status, requested_by, approved_by, parameters)
         VALUES ($1, $2, $3, 'INSTALL_PATCHES', 'endpoint', $4, 'agent_operation', 'one_click_approve', false, 'approved', 'e2e', '{e2e-approver}', '{"patchIds":"kb5034441,kb5034122"}')`,
        [actionId, tenantId, `RESP-OP-${actionId.slice(0, 6)}`, deviceId]);
      const rows = await m.query(
        `INSERT INTO decision_gate_evaluation (tenant_id, response_action_id, gate, passed, detail)
         SELECT $1, $2, g, true, 'e2e' FROM unnest(ARRAY['identity_confidence','reversibility','owner_review']) AS g RETURNING id, gate`,
        [tenantId, actionId]);
      return rows.find((r: any) => r.gate === 'owner_review').id;
    });
    const dispatcher = new DispatcherService({ get: () => undefined } as any, app.get(ConfigService), ds, undefined, app.get(AgentCommandService));
    const dispatched = await inTenant(async (m) => {
      const action = await m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } });
      const r = await dispatcher.dispatch(action, { approvalRef: gateId, manager: m });
      await m.update(entities.ResponseAction, { id: actionId, tenantId }, { status: 'executing', executedAt: new Date() });
      return r;
    });
    expect(dispatched).toMatchObject({ dispatched: true, target: 'securityiq-agent' });

    const polled = await send({ heartbeat, command_results: [], update_status: [] });
    const cmd = polled.body.messages.map((m: any) => m.command).find((c: any) => c?.id === dispatched.reference);
    expect(cmd).toMatchObject({ type: 'INSTALL_PATCHES', device_id: deviceId, approval_ref: gateId, params: { patchIds: 'kb5034441,kb5034122' } });
    expect(verifyEd25519(commandKey, commandSigningBytes({
      id: cmd.id, type: cmd.type, device_id: cmd.device_id, approval_ref: cmd.approval_ref,
      issued_at: new Date(cmd.issued_at), expires_at: new Date(cmd.expires_at), params: cmd.params,
    }), Buffer.from(cmd.signature, 'base64'))).toBe(true);

    const result = (status: string, detail: string) => send({ heartbeat, update_status: [], command_results: [
      { command_id: cmd.id, type: cmd.type, status, detail, module: 'patch', finished_at: new Date().toISOString() }] });
    await result('COMMAND_STATUS_ACCEPTED', 'installing');
    const [accepted] = await inTenant((m) => m.query(
      `SELECT c.status, extract(epoch FROM c.final_deadline_at - c.issued_at)::int AS secs, a.status AS action FROM agent_command c
         JOIN response_action a ON a.id = c.response_action_id WHERE c.id = $1`, [cmd.id]));
    expect(accepted).toMatchObject({ status: 'accepted', secs: 86400, action: 'executing' });

    await result('COMMAND_STATUS_SUCCEEDED', '2 patches installed');
    const settled = await inTenant((m) => m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } }));
    expect(settled.status).toBe('completed');
    expect(settled.outcome).toMatchObject({ agentCommandId: cmd.id, agentStatus: 'succeeded' });
  });

  it('configuration enforcement (batch F3): baseline → assignment → APPLY_CONFIG_BASELINE → post-checked result → compliant; high impact needs approval; revert', async () => {
    const cfg = app.get(ConfigEnforcementService);
    const commands = app.get(AgentCommandService);
    const at = new Date().toISOString();
    const send = (body: object) => post('session', body, { fingerprint: '' }).expect(200);
    const heartbeat = { sent_at: at, modules: [{ module: 'config', state: 'HEALTH_STATE_HEALTHY', since: at }],
      spool_depth: 0, events_dropped: 0, cpu_percent: 0.2, rss_bytes: 20_000_000, isolated: false, clock_skew_ms: 0 };
    await asOwner(`UPDATE device_agent SET device_group = 'cfg-e2e' WHERE tenant_id = $1 AND device_id = $2`, [tenantId, deviceId]);

    const saved = await inTenant((m) => cfg.saveBaseline(m, tenantId, 'e2e-admin', { baseline_key: 'e2e-base', name: 'E2E',
      items: [{ id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous' }, { id: 'win.smb1.disabled', mode: 'enforce_once' }] }));
    expect(saved).toMatchObject({ baseline_key: 'e2e-base', version: 1, changed: true });
    const unchanged = await inTenant((m) => cfg.saveBaseline(m, tenantId, 'e2e-admin', { baseline_key: 'e2e-base', name: 'E2E',
      items: [{ id: 'win.smb1.disabled', mode: 'enforce_once' }, { id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous' }] }));
    expect(unchanged).toMatchObject({ version: 1, changed: false });

    const assigned = await inTenant((m) => cfg.assign(m, tenantId, 'e2e-admin', { device_group: 'cfg-e2e', baseline_key: 'e2e-base' }));
    expect(assigned.approval).toBe('not_required');
    const issued = assigned.dispatched.find((d: any) => d.device_id === deviceId);
    expect(issued).toMatchObject({ plan: 'issue' });
    expect(issued.command_id).toBeTruthy();
    // Open command: a second reconcile sends nothing.
    const again = await inTenant((m) => cfg.reconcileGroup(m, tenantId, 'cfg-e2e', 'e2e-admin'));
    expect(again.find((d) => d.device_id === deviceId)).toMatchObject({ plan: 'none' });
    // The requester cannot approve their own assignment.
    await expect(inTenant((m) => cfg.approveAssignment(m, tenantId, 'e2e-admin', 'cfg-e2e'))).rejects.toMatchObject({ status: 403 });
    // Neither config command can be issued through the generic operator route.
    await expect(inTenant((m) => commands.issueOperatorCommand(m, { tenantId, deviceId, type: 'APPLY_CONFIG_BASELINE', actor: 'e2e',
      params: { items: 'linux.sysctl.send_redirects=enforce_once' } }))).rejects.toMatchObject({ status: 400 });

    const polled = await send({ heartbeat, command_results: [], update_status: [] });
    const cmd = polled.body.messages.map((m: any) => m.command).find((c: any) => c?.id === issued.command_id);
    expect(cmd).toMatchObject({ type: 'APPLY_CONFIG_BASELINE', approval_ref: '',
      params: { items: 'linux.sysctl.send_redirects=enforce_continuous', baselineId: 'e2e-base', baselineVersion: '1' } });
    expect(verifyEd25519(commandKey, commandSigningBytes({
      id: cmd.id, type: cmd.type, device_id: cmd.device_id, approval_ref: cmd.approval_ref,
      issued_at: new Date(cmd.issued_at), expires_at: new Date(cmd.expires_at), params: cmd.params,
    }), Buffer.from(cmd.signature, 'base64'))).toBe(true);
    await send({ heartbeat, update_status: [], command_results: [
      { command_id: cmd.id, type: cmd.type, status: 'COMMAND_STATUS_SUCCEEDED', detail: '1 applied', module: 'config', finished_at: new Date().toISOString() }] });

    // Until the agent reports its post-check, the item is pending, not compliant.
    let view = await inTenant((m) => cfg.device(m, tenantId, deviceId));
    expect(view.items.map((i: any) => [i.id, i.status])).toEqual([['linux.sysctl.send_redirects', 'pending']]);
    const event = (type: string, raw: object) => ({ event_key: `e2e-${randomUUID()}`, event_type: type, severity: 'info',
      occurred_at: new Date().toISOString(), device_id: deviceId, module: 'config', rule: { rule_id: 'EP-CFG-L-SYSCTL-SR' }, raw_event: raw });
    const ack = await post('events', { device_id: deviceId, schema_version: '2.4.0', agent_version: '1.0.0', events: [
      event('config_change', { remediation_id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', outcome: 'applied', post_check: 'pass', command_id: cmd.id, trigger: 'command' }),
    ] }, { fingerprint: '' }).expect(200);
    expect(ack.body).toMatchObject({ accepted: 1, rejected: 0 });
    view = await inTenant((m) => cfg.device(m, tenantId, deviceId));
    expect(view).toMatchObject({ compliance_percent: 100, plan: { action: 'none' } });
    expect(view.items[0]).toMatchObject({ status: 'compliant', check_id: 'EP-CFG-L-SYSCTL-SR' });
    // A drift the agent could not re-apply makes it drifted (and the reconcile re-dispatches after 15 min).
    await new Promise((r) => setTimeout(r, 20));
    await post('events', { device_id: deviceId, schema_version: '2.4.0', agent_version: '1.0.0', events: [
      event('config_drift', { remediation_id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', reapplied: false, reason: 'rate_limited' }),
    ] }, { fingerprint: '' }).expect(200);
    view = await inTenant((m) => cfg.device(m, tenantId, deviceId));
    expect(view.items[0].status).toBe('drifted');
    const drift = await inTenant((m) => cfg.events(m, tenantId, 'drift', deviceId));
    expect(drift[0]).toMatchObject({ event_type: 'config_drift', rule_id: 'EP-CFG-L-SYSCTL-SR' });

    // A high-impact item: never dispatched directly; the plan asks for an approved response action.
    await inTenant((m) => cfg.saveBaseline(m, tenantId, 'e2e-admin', { baseline_key: 'e2e-base', name: 'E2E',
      items: [{ id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous' }, { id: 'linux.sshd.password_auth', mode: 'enforce_once' }] }));
    view = await inTenant((m) => cfg.device(m, tenantId, deviceId));
    expect(view.plan).toMatchObject({ action: 'needs_approval' });
    expect(view.approval_request).toMatchObject({ actionType: 'APPLY_CONFIG_BASELINE', targetId: deviceId,
      parameters: { items: 'linux.sshd.password_auth=enforce_once;linux.sysctl.send_redirects=enforce_continuous', baselineVersion: '2' } });
    await expect(inTenant((m) => commands.issue(m, { tenantId, deviceId, type: 'APPLY_CONFIG_BASELINE', actor: 'e2e',
      params: view.approval_request!.parameters }))).rejects.toThrow(/approval reference/);
    // Through the two-person route: an approved APPLY_CONFIG_BASELINE response action with exactly
    // those items, its gate evaluation, the dispatcher's agent_operation branch → a command bound to it.
    await send({ hello: { device_id: deviceId, agent_version: '1.0.0', event_schema_version: '2.5.0', policy_version: '0',
      modules: ['config'], supported_commands: ['APPLY_CONFIG_BASELINE', 'REVERT_CONFIG'] }, heartbeat, command_results: [], update_status: [] });
    const actionId = randomUUID();
    const gateId = await inTenant(async (m) => {
      await m.query(
        `INSERT INTO response_action (id, tenant_id, action_key, action_type, target_type, target_id, mode, automation_level, reversible, status, requested_by, approved_by, parameters)
         VALUES ($1, $2, $3, 'APPLY_CONFIG_BASELINE', 'endpoint', $4, 'agent_operation', 'one_click_approve', true, 'approved', 'e2e-admin', '{e2e-approver}', $5::jsonb)`,
        [actionId, tenantId, `RESP-CFG-${actionId.slice(0, 6)}`, deviceId, JSON.stringify(view.approval_request!.parameters)]);
      const rows = await m.query(
        `INSERT INTO decision_gate_evaluation (tenant_id, response_action_id, gate, passed, detail)
         SELECT $1, $2, g, true, 'e2e' FROM unnest(ARRAY['identity_confidence','reversibility','owner_review']) AS g RETURNING id, gate`,
        [tenantId, actionId]);
      return rows.find((r: any) => r.gate === 'owner_review').id;
    });
    const dispatcher = new DispatcherService({ get: () => undefined } as any, app.get(ConfigService), ds, undefined, commands);
    const viaGate = await inTenant(async (m) => {
      const action = await m.findOne(entities.ResponseAction, { where: { id: actionId, tenantId } });
      return dispatcher.dispatch(action, { approvalRef: gateId, manager: m });
    });
    expect(viaGate).toMatchObject({ dispatched: true, target: 'securityiq-agent' });
    const [gated] = await inTenant((m) => m.query(`SELECT type, approval_ref, params FROM agent_command WHERE id = $1`, [viaGate.reference]));
    expect(gated).toMatchObject({ type: 'APPLY_CONFIG_BASELINE', approval_ref: gateId, params: view.approval_request!.parameters });

    // Revert: a reason is required; REVERT_CONFIG is queued and audited.
    await expect(inTenant((m) => cfg.revert(m, tenantId, 'e2e-admin', deviceId, { reason: '' }))).rejects.toMatchObject({ status: 400 });
    const rv = await inTenant((m) => cfg.revert(m, tenantId, 'e2e-admin', deviceId, { reason: 'e2e: restore', remediation_ids: ['linux.sysctl.send_redirects'] }));
    const [row] = await inTenant((m) => m.query(`SELECT type, params, status FROM agent_command WHERE id = $1`, [rv.command_id]));
    expect(row).toMatchObject({ type: 'REVERT_CONFIG', params: { remediationIds: 'linux.sysctl.send_redirects' }, status: 'queued' });
    const audited = await inTenant((m) => m.query(`SELECT action FROM audit_log WHERE tenant_id = $1 AND action LIKE 'config.%' ORDER BY occurred_at`, [tenantId]));
    expect(audited.map((a: any) => a.action)).toEqual(expect.arrayContaining(['config.baseline_saved', 'config.assignment_saved', 'config.revert_issued']));
  });

  it('console (decision 12) and automatic quarantine (decision 10): fleet routes over HTTP, RESTORE_FILE to the agent and back', async () => {
    const ADMIN = `${API}/admin`;
    const bearer = (roles: string[], tid = tenantId) =>
      `Bearer ${PrincipalMiddleware.mintDevToken(process.env.JWT_DEV_SECRET!, { sub: `e2e-${roles[0].toLowerCase()}`, tid, roles })}`;
    const operator = bearer(['ENDPOINT_SECURITY']);
    const analyst = bearer(['SOC_ANALYST']);
    const get = (path: string, auth = operator) => request(http).get(`${ADMIN}/${path}`).set('Authorization', auth);
    const restore = (qid: string, body: object, auth = operator) =>
      request(http).post(`${ADMIN}/devices/${deviceId}/quarantines/${qid}/restore`).set('Authorization', auth).send(body);

    // No principal: the global guard refuses before any query runs.
    await request(http).get(`${ADMIN}/fleet/overview`).expect(401);

    // The agent declares RESTORE_FILE with a healthy respond module (reachability, wire/queue.ts).
    const at = new Date().toISOString();
    const heartbeat = { sent_at: at, modules: [{ module: 'respond', state: 'HEALTH_STATE_HEALTHY', since: at }, { module: 'prevent', state: 'HEALTH_STATE_HEALTHY', since: at }],
      spool_depth: 0, events_dropped: 0, cpu_percent: 0.1, rss_bytes: 20_000_000, isolated: false, clock_skew_ms: 0 };
    const send = (body: object) => post('session', body, { fingerprint: '' }).expect(200);
    await send({ hello: { device_id: deviceId, agent_version: '1.0.0', event_schema_version: '2.1.0',
      modules: ['respond', 'prevent'], supported_commands: ['QUARANTINE_FILE', 'RESTORE_FILE'] }, heartbeat, command_results: [], update_status: [] });

    // The agent quarantines a file by itself and reports it, plus a refused attempt.
    const qid = `q${randomUUID().replace(/-/g, '').slice(0, 24)}`;
    const sha = createHash('sha256').update(qid).digest('hex');
    const auto = (over: Record<string, any>, raw: Record<string, any>) => ({
      event_key: `e2e-aq-${randomUUID()}`, event_type: 'response_action', severity: 'critical', occurred_at: new Date().toISOString(),
      device_id: deviceId, hostname: 'e2e-host', module: 'respond', rule: { rule_id: 'SIQ.Hash.Blocklist' }, automatic: true,
      raw_event: { action: 'QUARANTINE_FILE', automatic: true, detection: 'SIQ.Hash.Blocklist', detection_severity: 'critical',
        detected_by: 'prevent', detection_event_key: 'e2e-det-1', ...raw }, ...over });
    const quarantined = auto({ file: { file_path: '/home/e2e/Downloads/evil.bin', file_hash: sha, file_size: 4096 },
      response_status: 'quarantined', command_id: `auto-${qid}` }, { quarantine_id: qid, sha256: sha });
    const failed = auto({ file: { file_path: '/etc/e2e-protected.conf' }, response_status: 'failed', command_id: `auto-${randomUUID().replace(/-/g, '')}` },
      { error: 'refused: protected path' });
    const ack = await post('events', { device_id: deviceId, schema_version: '2.1.0', agent_version: '1.0.0', events: [quarantined, failed] }).expect(200);
    expect(ack.body).toMatchObject({ accepted: 2, rejected: 0 });

    // §2 overview.
    const overview = (await get('fleet/overview').expect(200)).body;
    expect(overview.total).toBeGreaterThanOrEqual(1);
    expect(overview.states.online).toBeGreaterThanOrEqual(1);
    expect(overview.auto_quarantine_24h).toMatchObject({ quarantined: 1, failed: 1 });
    expect(overview.modules.map((m: any) => m.module)).toEqual(expect.arrayContaining(['respond', 'prevent']));
    expect(overview.agent_versions.some((v: any) => v.version === '1.0.0')).toBe(true);

    // §1 device list: search, state filter, refusal of an unknown state.
    const list = (await get('devices?q=E2E-HOST&state=online').expect(200)).body;
    expect(list.items.map((d: any) => d.device_id)).toContain(deviceId);
    expect(list).toMatchObject({ limit: 50, offset: 0 });
    await get('devices?state=bogus').expect(400);
    expect((await get('devices?state=revoked').expect(200)).body.items.map((d: any) => d.device_id)).not.toContain(deviceId);

    // One device: states, policy, recent commands with action keys (§7), automatic quarantines.
    const detail = (await get(`fleet/devices/${deviceId}`).expect(200)).body;
    expect(detail.device).toMatchObject({ device_id: deviceId, hostname: 'e2e-host', status: 'active' });
    expect(detail.policy.target_version).toMatch(/^\d+$/);
    expect(detail.recent_commands.find((c: any) => c.type === 'ISOLATE_ENDPOINT')?.response_action_key).toMatch(/^RESP-E2E-/);
    expect(detail.auto_quarantines.find((q: any) => q.quarantine_id === qid)).toMatchObject({ outcome: 'quarantined', restorable: true, file: { sha256: sha } });
    await get('fleet/devices/DEV-0000000000000000').expect(404);
    const cmds = (await get(`devices/${deviceId}/commands`).expect(200)).body.items;
    expect(cmds.find((c: any) => c.type === 'ISOLATE_ENDPOINT')?.response_action_key).toMatch(/^RESP-E2E-/);

    // Isolation (local-stack-heartbeat-isolated.md). This agent's heartbeats
    // carry no isolation report, so its succeeded ISOLATE_ENDPOINT (step 5)
    // decides: isolated, from command history.
    const isoOf = async () => (await get(`devices?q=E2E-HOST`).expect(200)).body.items.find((d: any) => d.device_id === deviceId);
    expect(await isoOf()).toMatchObject({ isolated: true, isolation: { isolated: true, source: 'commands', method: null } });
    expect((await get(`devices/${deviceId}`).expect(200)).body.isolation).toMatchObject({ isolated: true, source: 'commands' });
    // The heartbeat report replaces the derivation: not isolated ...
    await send({ heartbeat: { ...heartbeat, isolation: { isolated: false } }, command_results: [], update_status: [] });
    expect(await isoOf()).toMatchObject({ isolated: false, isolation: { isolated: false, source: 'heartbeat' } });
    expect((await isoOf()).states).not.toContain('isolated');
    expect((await get('devices?state=isolated').expect(200)).body.items.map((d: any) => d.device_id)).not.toContain(deviceId);
    // ... and isolated, with since and method, in the list, the count and one device.
    const isoSince = '2026-12-11T09:30:00.000Z';
    const before = (await get('fleet/overview').expect(200)).body.states.isolated;
    await send({ heartbeat: { ...heartbeat, isolated: true, isolation: { isolated: true, since: isoSince, method: 'nft' } }, command_results: [], update_status: [] });
    expect(await isoOf()).toMatchObject({ isolated: true, states: expect.arrayContaining(['isolated']), isolation: { isolated: true, source: 'heartbeat', since: isoSince, method: 'nft' } });
    expect((await get('devices?state=isolated').expect(200)).body.items.map((d: any) => d.device_id)).toContain(deviceId);
    expect((await get('fleet/overview').expect(200)).body.states.isolated).toBe(before + 1);
    expect((await get(`fleet/devices/${deviceId}`).expect(200)).body.device.isolation).toMatchObject({ isolated: true, method: 'nft' });
    expect((await get(`devices/${deviceId}`).expect(200)).body.isolation).toEqual({ isolated: true, source: 'heartbeat', since: isoSince, method: 'nft' });
    await send({ heartbeat: { ...heartbeat, isolation: { isolated: false } }, command_results: [], update_status: [] });

    // Quarantine lists: tenant-wide with filters, and per device.
    const q1 = (await get(`quarantines?device_id=${deviceId}&outcome=quarantined`).expect(200)).body;
    expect(q1).toMatchObject({ total: 1 });
    expect(q1.items[0]).toMatchObject({ quarantine_id: qid, automatic: true, restore: null, restorable: true, detection: { name: 'SIQ.Hash.Blocklist' } });
    expect((await get('quarantines?q=e2e-protected').expect(200)).body.items.map((q: any) => q.outcome)).toEqual(['failed']);
    expect((await get(`devices/${deviceId}/quarantines`).expect(200)).body.total).toBe(2);
    await get('quarantines?outcome=bogus').expect(400);

    // §3 policies, §4 releases, §5 software, §6 rotation.
    const target = (await get('policies/target').expect(200)).body;
    expect(target).toMatchObject({ device_group: null, inherited: false });
    expect((await get(`policies/${target.version}`).expect(200)).body.content).toHaveProperty('posture');
    await get('policies/not-a-number').expect(400);
    expect((await get('policy-groups').expect(200)).body.items.some((g: any) => g.device_group === null)).toBe(true);
    const releases = (await get('artifacts').expect(200)).body.items.map((r: any) => `${r.kind}/${r.version}`);
    expect(releases).toEqual(expect.arrayContaining(['ARTIFACT_KIND_RULE_BUNDLE/2', 'ARTIFACT_KIND_HASH_SET/2026.12.10.1']));
    expect((await get('artifacts?kind=ARTIFACT_KIND_HASH_SET').expect(200)).body.items.map((r: any) => r.kind)).toEqual(['ARTIFACT_KIND_HASH_SET']);
    expect((await get('software-packages').expect(200)).body.items.map((s: any) => s.software_id)).toContain('e2e-tool');
    await get('command-key/rotations/active/devices').expect(404);

    // Another tenant's operator sees nothing of this device and cannot restore its file.
    const stranger = bearer(['ENDPOINT_SECURITY'], randomUUID());
    expect((await get(`devices/${deviceId}/quarantines`, stranger).expect(200)).body.total).toBe(0);
    await get(`fleet/devices/${deviceId}`, stranger).expect(404);
    await restore(qid, { reason: 'not mine' }, stranger).expect(404);

    // Restore (decision 11): response:execute, a reason, a quarantine this device reported.
    await restore(qid, { reason: 'false positive' }, analyst).expect(403);
    await restore(qid, {}).expect(400);
    await restore('q-unknown-0000', { reason: 'false positive' }).expect(404);
    const issued = (await restore(qid, { reason: 'false positive: signed vendor tool' }).expect(201)).body;
    expect(issued).toMatchObject({ type: 'RESTORE_FILE', device_id: deviceId, status: 'queued', params: { quarantineId: qid },
      quarantine: { quarantine_id: qid } });
    await restore(qid, { reason: 'again' }).expect(409);
    expect((await get(`quarantines?device_id=${deviceId}&outcome=quarantined`).expect(200)).body.items[0])
      .toMatchObject({ restorable: false, restore: { command_id: issued.id, status: 'queued', issued_by: 'e2e-endpoint_security' } });

    // The agent receives it signed, with the agent_auto_quarantine row as approval reference, and succeeds.
    const polled = await send({ heartbeat, command_results: [], update_status: [] });
    const cmd = polled.body.messages.map((m: any) => m.command).find((c: any) => c?.id === issued.id);
    expect(cmd).toMatchObject({ type: 'RESTORE_FILE', device_id: deviceId, params: { quarantineId: qid }, approval_ref: issued.quarantine.id });
    expect(verifyEd25519(commandKey, commandSigningBytes({
      id: cmd.id, type: cmd.type, device_id: cmd.device_id, approval_ref: cmd.approval_ref,
      issued_at: new Date(cmd.issued_at), expires_at: new Date(cmd.expires_at), params: cmd.params,
    }), Buffer.from(cmd.signature, 'base64'))).toBe(true);
    await send({ heartbeat, update_status: [], command_results: [{ command_id: cmd.id, type: cmd.type, status: 'COMMAND_STATUS_SUCCEEDED',
      detail: 'restored', module: 'respond', finished_at: new Date().toISOString() }] });
    expect((await get(`devices/${deviceId}/quarantines?outcome=quarantined`).expect(200)).body.items[0])
      .toMatchObject({ restorable: false, restore: { command_id: cmd.id, status: 'succeeded' } });
    await restore(qid, { reason: 'once more' }).expect(409);
    const [audited] = await inTenant((m) => m.query(
      `SELECT count(*)::int AS n, max(actor) AS actor, max(payload ->> 'reason') AS reason FROM audit_log
        WHERE action = 'agent.auto_quarantine_restore_issued' AND target_id = $1`, [issued.quarantine.id]));
    expect(audited).toEqual({ n: 1, actor: 'e2e-endpoint_security', reason: 'false positive: signed vendor tool' });
  });

  it('audit chain: 20 concurrent enrolments and 20 concurrent refusals lose no record, fork nothing, fail no caller', async () => {
    const enrolment = app.get(AgentEnrolmentService);
    const logged = jest.spyOn(Logger.prototype, 'error');
    try {
      const N = 20;
      // Token creation is audited too: twenty at once.
      const tokens = await Promise.all(Array.from({ length: N }, (_, i) =>
        inTenant((m) => enrolment.createToken(m, tenantId, 'e2e-operator', { label: `race-${i}`, ttl_hours: 1 }))));
      const enrolWith = (token: string) => {
        const key = generateKeyPairSync('ed25519').privateKey;
        const pub = rawPublicKey(key);
        const id = deviceIdFromPublicKey(pub);
        const raw = Buffer.from(JSON.stringify({
          device_id: id, public_key: pub.toString('base64'), csr: buildCsr(key, id).toString('base64'),
          hostname: `race-${id.slice(-6).toLowerCase()}`, platform: 'linux', agent_version: '1.0.0',
          enrolment_token: token, key_backend: 'KEY_BACKEND_SOFTWARE',
        }));
        return request(http).post(`${API}/enrol`).set('Content-Type', 'application/json')
          .set('X-SecurityIQ-Device', id).set('X-SecurityIQ-PublicKey', pub.toString('hex'))
          .set('X-SecurityIQ-Signature', signEd25519(key, raw).toString('hex'))
          .send(raw.toString('utf8')).then((r: any) => ({ status: r.status, id, body: r.body }));
      };
      // Twenty valid single-use tokens, and twenty well-formed tokens of this
      // tenant that were never issued (refused; audited after the rollback).
      const results = await Promise.all([
        ...tokens.map((t) => enrolWith(t.token)),
        ...Array.from({ length: N }, () => enrolWith(generateEnrolmentToken(tenantId).token)),
      ]);
      const enrolled = results.slice(0, N);
      const refused = results.slice(N);
      expect(enrolled.map((r) => r.status)).toEqual(Array(N).fill(200));
      expect(refused.map((r) => r.status)).toEqual(Array(N).fill(403));

      // Refusals are audited after the response is sent: wait for all of them.
      const ids = results.map((r) => r.id);
      const counts = async () => Object.fromEntries((await inTenant((m) => m.query(
        `SELECT action, count(*)::int AS n FROM audit_log WHERE target_id = ANY($1) GROUP BY action`, [ids])))
        .map((r: any) => [r.action, r.n]));
      let seen: Record<string, number> = {};
      for (let i = 0; i < 100; i++) {
        seen = await counts();
        if ((seen['agent.enrolment_refused'] ?? 0) >= N) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(seen).toEqual({ 'agent.enrolled': N, 'agent.enrolment_refused': N });

      // One chain: sequences 1..n without a gap, each record on the previous one's hash.
      const chain: Array<{ sequence: number; previous_hash: string; hash: string }> = await inTenant((m) => m.query(
        'SELECT sequence::int AS sequence, previous_hash, hash FROM audit_log WHERE tenant_id = $1 ORDER BY sequence', [tenantId]));
      expect(chain.map((r) => r.sequence)).toEqual(chain.map((_, i) => i + 1));
      expect(chain.filter((r, i) => i > 0 && r.previous_hash !== chain[i - 1].hash).map((r) => r.sequence)).toEqual([]);

      // Nothing logged as an audit failure (AgentAuditService swallows and logs them).
      expect(logged.mock.calls.map((c) => String(c[0])).filter((msg) => /audit|duplicate key|audit_log_sequence_uk/i.test(msg))).toEqual([]);
    } finally {
      logged.mockRestore();
    }
  });

  it('isolates tenants: another tenant sees none of this device\'s rows', async () => {
    const other = randomUUID();
    await owner.query('INSERT INTO tenant (id, slug, name) VALUES ($1, $2, $3)', [other, `e2e-${other.slice(0, 8)}`, 'other']);
    const seen = await ds.transaction(async (m) => {
      await bindTenant(m, other);
      return (await m.query('SELECT (SELECT count(*) FROM agent_certificate)::int AS certs, (SELECT count(*) FROM agent_command)::int AS cmds'))[0];
    });
    const ownerRole = await owner.query('SELECT rolbypassrls OR rolsuper AS bypass FROM pg_roles WHERE rolname = current_user');
    const appRole = await ds.query('SELECT rolbypassrls OR rolsuper AS bypass FROM pg_roles WHERE rolname = current_user');
    if (appRole[0].bypass) {
      // CI connected the app as a superuser: RLS cannot be observed, say so rather than pass vacuously.
      console.warn(`DATABASE_URL role bypasses RLS (owner bypass=${ownerRole[0].bypass}); tenant isolation not asserted.`);
      return;
    }
    expect(seen).toEqual({ certs: 0, cmds: 0 });
  });
});
