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
 */
import { INestApplication } from '@nestjs/common';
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
import { CommonModule } from '../../common/common.module';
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
import { AgentPolicyService } from './agent-policy.service';
import { bindTenant } from './agent-tenancy';
import { artifactSigningBytes, commandSigningBytes, policySigningBytes } from './wire/canonical';
import { RECORD_SOFTWARE_SQL } from './wire/software-registry-sql';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';
import { manifestSigningBytes } from './wire/software-manifest';
import { buildCsr, buildSelfSignedCa } from './wire/x509';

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
        // Global in AppModule; the response module's DataSecurityModule needs it.
        PolicyEngineModule,
        AgentControlModule,
      ],
    }).compile();
    app = moduleRef.createNestApplication({ bodyParser: false });
    // The same parsers and limits as main.ts (SR-15): agent routes are read
    // by AgentRequestGuard after authentication, enrolment keeps raw bytes.
    installBodyLimits(app, { json: express.json, urlencoded: express.urlencoded }, { v1AgentReportEnabled: false });
    await app.init();
    http = app.getHttpServer();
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
