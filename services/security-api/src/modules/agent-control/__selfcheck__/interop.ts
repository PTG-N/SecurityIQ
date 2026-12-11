/**
 * Go <-> TypeScript interop check. Needs Node 22+ and Go only (no
 * node_modules, no database, no network):
 *
 *   node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/interop.ts
 *
 * 1. Go (real controlplane.Client) signs enrol, renew, session, events and
 *    artefact requests; TypeScript verifies them with the guard's own
 *    functions (wire/request-auth.ts), the CSR parser and the event validator,
 *    and refuses tampered copies.
 * 2. TypeScript signs commands (wire/command-wire.ts — the code
 *    AgentCommandService.issue uses), a policy and an artefact with every
 *    CommandKeyProvider: Ed25519 and P-256 files, and the Key Vault EC-HSM
 *    ES256 provider against a fake vault (decision 8); and issues client certificates from the
 *    Go CSR with an Ed25519 CA and a P-256 CA (the Azure Key Vault shape);
 *    Go verifies them with controlplane.Client.Enrol (key acceptance),
 *    sigkey, command.Verifier, policy.Verify, crypto/x509 and
 *    Client.SetClientCertificate, and refuses tampered copies.
 * 3. The REAL Go agent (agent.New + Run) enrols against a Node server that
 *    serves artefacts with the control plane's own code
 *    (artifacts/artifact-files.ts, artifact-serving.ts), and fetches a ~50 MB
 *    software package published through the streamed upload: signed
 *    manifest, unsigned streamed package with Content-Length, verified by
 *    size and SHA-256; agent heap and server RSS stay flat.
 * 4. Artefact upload (interop-upload.ts): the REAL agent uploads a bundle
 *    through Runtime.UploadArtefact, and the real controlplane.Client upload
 *    calls (the agent's request signing) drive another by hand, against the
 *    control plane's own upload code. Runs when the agent tree has the
 *    upload client (internal/controlplane/upload.go); INTEROP_AGENT_SRC may
 *    point at another agent module tree (default: this repository's).
 */
import { strict as assert } from 'node:assert';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { ArtifactFiles } from '../artifacts/artifact-files';
import { isPushedKind, parseArtifactRef } from '../artifacts/artifact-ref';
import { MemoryReleaseRegistry, publishRelease, releaseToServe } from '../artifacts/artifact-release';
import { selectUpdateNotices } from '../wire/artifact-version';
import type { ReportedUpdates, SentNotices } from '../wire/artifact-version';
import { isPostureRefusal, parsePostureBatch } from '../wire/posture';
import { artifactToSign, prepareSoftwarePackage, sendSoftwarePackage } from '../artifacts/artifact-serving';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { KeyVaultCommandKeyProvider } from '../keys/azure-key-vault';
import { FileCommandKeyProvider, FileDeviceCaProvider, generateDevCommandKeyPem } from '../keys/providers';
import type { CommandKeyProvider } from '../keys/providers';
import { verifyCommandSignature } from '../wire/sigkey';
import { manifestSigningBytes, parseSoftwareManifest } from '../wire/software-manifest';
import { fakeKeyVault } from './fake-key-vault';
import { artefactUpload } from './interop-upload';
import { pathsafeCrossCheck } from './interop-pathsafe';
import { keyRotationCrossCheck } from './interop-key-rotation';
import { keyResignCrossCheck } from './interop-key-resign';
import { createInteropServer, interopTls } from './interop-tls';
import type { InteropTls } from './interop-tls';
import { validateAgentParams } from '../wire/catalogue';
import { commandSigningBytes, policySigningBytes } from '../wire/canonical';
import { signCommand, toWireCommand } from '../wire/command-wire';
import { deviceIdFromPublicKey, fromBase64, rawPublicKey, verifyEd25519 } from '../wire/ed25519';
import { isInventoryHistory, validateEvent } from '../wire/events';
import { toAutoQuarantineRow } from '../wire/auto-quarantine';
import { precheckSignature, verifyRequestSignature } from '../wire/request-auth';
import type { SignatureInput } from '../wire/request-auth';
import { generateEnrolmentToken, hashEnrolmentToken, parseEnrolmentToken } from '../wire/tokens';
import { buildSelfSignedCa, parseAndVerifyCsr } from '../wire/x509';

const SELF = 'services/security-api/src/modules/agent-control/__selfcheck__';
function repoRoot(): string {
  let d = process.cwd();
  for (let i = 0; i < 12; i++) {
    if (existsSync(join(d, 'agent/securityiq-agent/go.mod'))) return d;
    d = dirname(d);
  }
  throw new Error('run from inside the repository');
}

let passed = 0;
function ok(msg: string) {
  passed++;
  console.log(`ok   ${msg}`);
}

const TENANT = '11111111-1111-4111-8111-111111111111';
const HOST_GOOS = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'darwin' : 'linux';
const HOST_PATH = HOST_GOOS === 'windows' ? 'C:\\Users\\x\\évil.exe' : '/tmp/x/évil.bin';

async function main() {
  const root = repoRoot();
  const work = mkdtempSync(join(tmpdir(), 'siq-interop-'));
  try {
    // ── Device identity (the seed goes to Go; the agent derives the same id) ──
    const { privateKey } = generateKeyPairSync('ed25519');
    const seed = (privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer).subarray(16);
    const pub = rawPublicKey(privateKey);
    const deviceId = deviceIdFromPublicKey(pub);
    const data = join(work, 'data');
    mkdirSync(data);
    writeFileSync(join(data, 'device-seed.hex'), seed.toString('hex'));
    const { token, hash } = generateEnrolmentToken(TENANT);

    // ── Go module copy with the test helper ──
    const mod = join(work, 'agent');
    cpSync(process.env.INTEROP_AGENT_SRC || join(root, 'agent/securityiq-agent'), mod, { recursive: true });
    mkdirSync(join(mod, 'internal/interop'));
    writeFileSync(join(mod, 'internal/interop/interop_test.go'), readFileSync(join(root, SELF, 'interop/interop_test.go.tmpl')));
    const hasUploadClient = existsSync(join(mod, 'internal/controlplane/upload.go'));
    if (hasUploadClient) writeFileSync(join(mod, 'internal/interop/upload_test.go'), readFileSync(join(root, SELF, 'interop/upload_test.go.tmpl')));
    const go = (test: string) => {
      try {
        return execFileSync('go', ['test', '-count=1', '-v', '-run', `^${test}$`, './internal/interop/'], {
          cwd: mod, encoding: 'utf8',
          env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_DIR: data, INTEROP_DEVICE_ID: deviceId, INTEROP_TOKEN: token },
        });
      } catch (err: any) {
        throw new Error(`go test ${test} failed:\n${err?.stdout ?? ''}\n${err?.stderr ?? ''}`);
      }
    };

    // ── 0. SR-04: the TS path rules against the real Go pathsafe ──
    pathsafeCrossCheck(mod, work, join(root, SELF, 'interop/pathsafe_vectors_test.go.tmpl'), ok);
    // ── 0b. SR-22: key_rotation signing bytes and notices against Go ──
    await keyRotationCrossCheck(mod, work, join(root, SELF, 'interop/keyrotation_test.go.tmpl'), ok);
    const tls = interopTls(work);
    // ── 0c. SR-22: the real agent rotates through the server code path and still verifies everything after the grace period ──
    await keyResignCrossCheck(mod, work, join(root, SELF, 'interop/keyresign_test.go.tmpl'), tls, ok);

    // ── 1. Go signs, TypeScript verifies ──
    const log1 = go('TestAgentRequests');
    if (!/--- PASS: TestAgentRequests/.test(log1)) throw new Error(log1);
    const reqs: Array<{ method: string; uri: string; device: string; public_key: string; signature: string; body_b64: string }> =
      JSON.parse(readFileSync(join(data, 'requests.json'), 'utf8'));
    assert.equal(reqs.length, 5);
    const enrolledHex = pub.toString('hex');
    const csrs: Buffer[] = [];
    for (const r of reqs) {
      const body = Buffer.from(r.body_b64, 'base64');
      const input: SignatureInput = {
        method: r.method, pathWithQuery: r.uri, rawBody: r.method === 'GET' ? undefined : body,
        headerDevice: r.device, headerPublicKey: r.public_key, headerSignature: r.signature,
      };
      const name = r.uri.replace('/api/v1/agent-control/', '');
      assert.ok(precheckSignature(input).ok, name);
      assert.deepEqual(verifyRequestSignature(input, enrolledHex), { ok: true, reason: 'ok', deviceId }, name);
      // Tampering: one body byte, or the query string for GET.
      const tampered = r.method === 'GET'
        ? { ...input, pathWithQuery: input.pathWithQuery.replace('amd64', 'arm64') }
        : { ...input, rawBody: Buffer.concat([body.subarray(0, body.length - 2), Buffer.from(' }')]) };
      assert.equal(verifyRequestSignature(tampered, enrolledHex).ok, false, `${name} tampered`);
      assert.equal(verifyRequestSignature(input, 'ab'.repeat(32)).ok, false, `${name} other key`);

      const json = r.method === 'GET' ? null : JSON.parse(body.toString('utf8'));
      if (name === 'enrol') {
        const k = fromBase64(json.public_key)!;
        assert.equal(deviceIdFromPublicKey(k), json.device_id);
        assert.ok(verifyEd25519(k, body, Buffer.from(r.signature, 'hex')));
        assert.equal(parseEnrolmentToken(json.enrolment_token)?.tenantId, TENANT);
        assert.equal(hashEnrolmentToken(json.enrolment_token), hash);
      }
      if (name === 'enrol' || name === 'renew') {
        const csrBytes = fromBase64(json.csr)!;
        const csr = parseAndVerifyCsr(csrBytes);
        assert.ok(csr.publicKey.equals(pub));
        assert.equal(csr.commonName, deviceId);
        csrs.push(csrBytes);
      }
      if (name === 'events') {
        assert.equal(json.schema_version.split('.')[0], '2');
        for (const e of json.events) assert.deepEqual(validateEvent(e, deviceId), [], e.event_type);
        assert.equal(isInventoryHistory(json.events[1].event_type), true);
        // Decision 10: the Go automatic quarantine maps to an agent_auto_quarantine row.
        assert.equal(json.events[2].automatic, true);
        assert.deepEqual(toAutoQuarantineRow(json.events[2], 't'), {
          tenant_id: 't', device_id: deviceId, event_key: json.events[2].event_key, outcome: 'quarantined',
          quarantine_id: 'q0123456789abcdef01234567', file_path: '/home/a/evil', file_hash: 'ab'.repeat(32), file_size: 10,
          detection: 'SIQ.Hash.Blocklist', detection_severity: 'critical', detected_by: 'prevent', detection_event_key: 'det-1',
          error: null, hostname: null, occurred_at: json.events[2].occurred_at,
        });
      }
    }
    ok('ts: the request signatures of the real Go controlplane.Client verify (enrol, renew, session, events, GET artefact); tampered copies fail');
    ok('ts: Go CSRs verify (proof of possession, CN = device id); Go events (incl. inventory_change and an automatic quarantine) pass server validation; the quarantine maps to its record');

    // ── 2. TypeScript signs, Go verifies — with every command key provider ──
    // Ed25519 and P-256 file keys (development) and the Key Vault EC-HSM key
    // (decision 8: SHA-256 digest -> /keys/{name}/{version}/sign ES256 ->
    // 64-byte r||s), against an in-process fake vault.
    const keyDir = join(work, 'keys');
    mkdirSync(keyDir);
    writeFileSync(join(keyDir, 'command-ed25519.pem'), generateDevCommandKeyPem('Ed25519'));
    generateDevCommandKeyPem('ES256', join(keyDir, 'command-p256.pem'));
    const vault = fakeKeyVault(TENANT);
    const providers: Array<{ name: string; provider: CommandKeyProvider; algorithm: string }> = [
      { name: 'file-ed25519', provider: new FileCommandKeyProvider({ file: join(keyDir, 'command-ed25519.pem'), production: false }), algorithm: 'Ed25519' },
      { name: 'file-p256', provider: new FileCommandKeyProvider({ file: join(keyDir, 'command-p256.pem'), production: false }), algorithm: 'ES256' },
      { name: 'keyvault-hsm-p256', provider: new KeyVaultCommandKeyProvider({ client: vault.client, keyTemplate: 'siq-command-key-{tenant}', requireHsm: true }), algorithm: 'ES256' },
    ];

    const now = Math.floor(Date.now() / 1000);
    // Round 11 reversals (wire/reversal.ts): parameters taken from the
    // original, approval_ref = the ORIGINAL action's gate evaluation.
    const isolateRef = randomUUID();
    const specs: Array<{ type: string; params: Record<string, string>; approvalRef: string }> = [
      { type: 'RELEASE_ISOLATION', params: {}, approvalRef: isolateRef },
      { type: 'UNBLOCK_HASH', params: { sha256: 'cd'.repeat(32) }, approvalRef: randomUUID() },
      { type: 'UNBLOCK_PROCESS', params: { processName: 'évil & co.exe' }, approvalRef: randomUUID() },
      { type: 'RESTORE_FILE', params: { quarantineId: 'q-20261210-0001' }, approvalRef: randomUUID() },
      // A path absolute on the OS the Go verifier runs on (pathsafe.Local, SR-04).
      { type: 'QUARANTINE_FILE', params: { path: HOST_PATH, sha256: 'ab'.repeat(32) }, approvalRef: randomUUID() },
      { type: 'SCAN_PATH', params: { path: HOST_PATH }, approvalRef: '' },
      { type: 'TERMINATE_PROCESS', params: { pid: '4242', processName: 'évil & co.exe' }, approvalRef: randomUUID() },
      { type: 'ISOLATE_ENDPOINT', params: {}, approvalRef: isolateRef },
      { type: 'BLOCK_HASH', params: { sha256: 'cd'.repeat(32), expiresAt: String(now + 7 * 86400) }, approvalRef: randomUUID() },
      { type: 'INSTALL_SOFTWARE', params: { softwareId: '7zip.7zip-24.08' }, approvalRef: randomUUID() },
      { type: 'UNINSTALL_SOFTWARE', params: { softwareId: 'vlc' }, approvalRef: randomUUID() },
      { type: 'REFRESH_POLICY', params: {}, approvalRef: '' },
    ];
    const sections: Record<string, Buffer> = {
      posture: Buffer.from('{"interval_minutes":60}'),
      respond: Buffer.from('{ "b": [1, 2],  "a": "é <&>" }'),
    };
    const artefact = Buffer.from('{"bundle_id":"interop","rules":[]}');
    // Decision 4: a software package = signed manifest (domain-separated
    // signing bytes) + unsigned bytes matching its sha256/size.
    const pkgBytes = Buffer.from('interop msi package bytes \u00e9');
    const manifestBody = Buffer.from(JSON.stringify({
      id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64', format: 'msi',
      sha256: createHash('sha256').update(pkgBytes).digest('hex'), size: pkgBytes.length,
      product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' },
      uninstall: { msi_product_code: '{23170F69-40C1-2702-2408-000001000000}' },
    }));
    assert.deepEqual(parseSoftwareManifest(manifestBody, { id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' }).errors, []);
    const keySets: unknown[] = [];
    for (const { name, provider, algorithm } of providers) {
      const signer = await provider.signerFor(TENANT);
      assert.equal(signer.algorithm, algorithm, name);
      const messages: unknown[] = [];
      for (const s of specs) {
        assert.deepEqual(validateAgentParams(s.type, s.params, HOST_GOOS), [], s.type);
        const signed = await signCommand((b) => signer.sign(b), {
          id: randomUUID(), type: s.type, deviceId, approvalRef: s.approvalRef, params: s.params, issuedAtSec: now, lifetimeSeconds: 300,
        });
        assert.ok(verifyCommandSignature(signer.publicKeyBytes(), commandSigningBytes({
          id: signed.id, type: signed.type, device_id: deviceId, approval_ref: s.approvalRef,
          issued_at: now, expires_at: now + 300, params: s.params,
        }), Buffer.from(signed.signature, 'base64')), `${name} ${s.type} (ts verify)`);
        messages.push({ command: toWireCommand(signed) });
      }
      const policySig = await signer.sign(policySigningBytes('7', sections));
      messages.push({ policy: {
        version: '7',
        sections: Object.fromEntries(Object.entries(sections).map(([k, v]) => [k, v.toString('base64')])),
        signature: policySig.toString('base64'),
      } });
      keySets.push({
        name, algorithm,
        command_public_key: signer.publicKeyBytes().toString('base64'),
        session_response: { messages, poll_after_seconds: 0 },
        artifact_b64: artefact.toString('base64'),
        artifact_sig: (await signer.sign(artefact)).toString('base64'),
        manifest_b64: manifestBody.toString('base64'),
        manifest_signing_b64: manifestSigningBytes(manifestBody).toString('base64'),
        manifest_sig: (await signer.sign(manifestSigningBytes(manifestBody))).toString('base64'),
        // Packages are not signed (core round 4): the manifest binds them.
        package_b64: pkgBytes.toString('base64'),
      });
    }
    assert.equal(vault.signCalls(), specs.length + 3, 'every Key Vault signature came from the vault');

    const certificates: Array<{ name: string; chain_pem: string; ca_pem: string }> = [];
    for (const [name, key] of [
      ['ed25519-ca (file provider, development)', generateKeyPairSync('ed25519').privateKey],
      ['p256-ca (Azure Key Vault EC-HSM shape)', generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey],
    ] as const) {
      const keyFile = join(keyDir, `${certificates.length}.key`);
      const certFile = join(keyDir, `${certificates.length}.crt`);
      writeFileSync(keyFile, key.export({ format: 'pem', type: 'pkcs8' }) as string);
      const caPem = buildSelfSignedCa(key, `SecurityIQ Device CA (${name})`, new Date(), 86400);
      writeFileSync(certFile, caPem);
      const ca = await new FileDeviceCaProvider({ keyFile, certFile, production: false, lifetimeSeconds: 30 * 86400 }).caFor(TENANT);
      // Enrolment and renewal both issue from the Go CSR.
      for (const [i, csr] of csrs.entries()) {
        const cert = await ca!.issue(parseAndVerifyCsr(csr).spki, deviceId, TENANT, new Date());
        certificates.push({ name: `${name}, ${i === 0 ? 'enrol' : 'renew'}`, chain_pem: Buffer.from(cert.chainPem).toString('base64'), ca_pem: caPem });
      }
    }
    writeFileSync(join(data, 'server.json'), JSON.stringify({ key_sets: keySets, certificates }));
    const log2 = go('TestVerifyServer');
    if (!/--- PASS: TestVerifyServer/.test(log2)) throw new Error(log2);
    for (const line of log2.split('\n').filter((l) => /interop_test\.go:\d+:/.test(l))) console.log(`     go: ${line.replace(/^\s*interop_test\.go:\d+:\s*/, '')}`);
    ok(`go: for Ed25519 file, P-256 file and Key Vault HSM ES256 keys, controlplane.Client.Enrol accepts command_public_key and command.Verifier accepts the ${specs.length} TS-signed commands (incl. BLOCK_HASH expiresAt, INSTALL/UNINSTALL_SOFTWARE); replay, tampering and the other key's signatures are rejected`);
    ok('go: agent.ManifestSigningBytes equals the TS signing bytes; each TS-signed software manifest verifies (a raw body signature does not), decodes as module.SoftwareManifest, and the package matches its sha256/size');
    ok('go: policy.Verify accepts each TS-signed policy (raw section bytes) and rejects a changed version; each artefact signature verifies with sigkey');
    ok('go: certificates issued from the Go CSR by Ed25519 and P-256 CAs verify for clientAuth and Client.SetClientCertificate accepts them');

    // ── 3. The real agent fetches a streamed ~50 MB package from the control plane's artefact code ──
    await streamedPackage(mod, keyDir, deviceId, token, tls);

    // ── 4. Artefact upload: the real agent and client against the control plane's upload code ──
    if (hasUploadClient) await artefactUpload(mod, work, TENANT, token, ok, tls);
    else console.log('SKIP artefact upload interop: this agent tree has no upload client (internal/controlplane/upload.go); set INTEROP_AGENT_SRC');

    console.log(`\n${passed} interop check(s) passed`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/**
 * Step 3. A Node HTTP server answers enrol/session/events like the control
 * plane, and serves artefacts with the SAME code the controller uses
 * (artifacts/artifact-files.ts + artifact-serving.ts): the package is
 * published through publishSoftwarePackage (streamed upload, manifest from
 * computed values), the manifest is signed by the Key Vault-shaped ES256
 * provider, and the package is streamed unsigned. The real Go agent
 * (agent.New + Run) enrols, starts modules, and Runtime.FetchSoftwarePackage
 * downloads and verifies it.
 */
async function streamedPackage(mod: string, keyDir: string, deviceId: string, token: string, tls: InteropTls) {
  const goarch = execFileSync('go', ['env', 'GOARCH'], { encoding: 'utf8', env: { ...process.env, GOTOOLCHAIN: 'local' } }).trim();
  const goos = execFileSync('go', ['env', 'GOOS'], { encoding: 'utf8', env: { ...process.env, GOTOOLCHAIN: 'local' } }).trim();
  const store = join(keyDir, 'artifacts');
  const files = new ArtifactFiles(store);

  // ~50 MB, generated in 1 MiB chunks and hashed independently of the store.
  const SIZE = 50 * 1024 * 1024 + 12345;
  const expected = createHash('sha256');
  const gen = Readable.from((function* () {
    for (let sent = 0; sent < SIZE;) {
      const c = randomBytes(Math.min(1024 * 1024, SIZE - sent));
      expected.update(c);
      sent += c.length;
      yield c;
    }
  })());
  const published = await files.publishSoftwarePackage({
    softwareId: 'interop-tool-1.0', platform: goos, arch: goarch, format: goos === 'windows' ? 'msi' : 'deb',
    product: { name: 'Interop Tool', version: '1.0' },
    msiProductCode: goos === 'windows' ? '{12345678-1234-1234-1234-123456789ABC}' : undefined,
    body: gen, declaredLength: SIZE,
  });
  const sha256 = expected.digest('hex');
  assert.equal(published.manifest.sha256, sha256, 'manifest sha256 is the computed one');
  assert.equal(published.manifest.size, SIZE);
  // A second package, then changed in storage (same size): the server must refuse it.
  const bad = await files.publishSoftwarePackage({
    softwareId: 'interop-tampered', platform: goos, arch: 'any', format: goos === 'windows' ? 'msi' : 'deb',
    product: { name: 'Tampered' }, msiProductCode: goos === 'windows' ? '{12345678-1234-1234-1234-123456789ABC}' : undefined,
    body: Readable.from([Buffer.alloc(4096, 1)]),
  });
  writeFileSync(join(store, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'interop-tampered', bad.leaf), Buffer.alloc(4096, 2));

  // Kind 8: a hash set release published through the release flow (the
  // admin route's code), tenant-scoped, version monotonic per kind (SR-07).
  const releases = new MemoryReleaseRegistry();
  const HASH_SET_VERSION = '2026.12.10.1';
  const hashSet = Buffer.from(JSON.stringify({ name: 'interop', entries: [{ sha256: 'ab'.repeat(32), action: 'block' }] }));
  const hsRow = await publishRelease(files, releases, { tenant: TENANT, kind: 'ARTIFACT_KIND_HASH_SET', version: HASH_SET_VERSION, body: Readable.from([hashSet]), actor: 'interop' });
  assert.equal(hsRow.sha256, createHash('sha256').update(hashSet).digest('hex'));
  await assert.rejects(publishRelease(files, releases, { tenant: TENANT, kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.9', body: Readable.from([hashSet]), actor: 'interop' }),
    /lower than 2026\.12\.10\.1/);
  const reported: ReportedUpdates = {};
  const sentNotices: SentNotices = {};
  const updateStatuses: Array<{ kind: string; version: string; state: string; detail?: string }> = [];
  const postures: Array<{ accepted: number; refused: string[] }> = [];

  const vault = fakeKeyVault(TENANT);
  const signer = await new KeyVaultCommandKeyProvider({ client: vault.client, keyTemplate: 'siq-command-key-{tenant}', requireHsm: true }).signerFor(TENANT);
  const caKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  writeFileSync(join(keyDir, 'stream-ca.key'), caKey.export({ format: 'pem', type: 'pkcs8' }) as string);
  writeFileSync(join(keyDir, 'stream-ca.crt'), buildSelfSignedCa(caKey, 'SecurityIQ Device CA (stream)', new Date(), 86400));
  const ca = (await new FileDeviceCaProvider({ keyFile: join(keyDir, 'stream-ca.key'), certFile: join(keyDir, 'stream-ca.crt'), production: false, lifetimeSeconds: 86400 }).caFor(TENANT))!;

  let enrolledHex = '';
  const served: Array<{ kind: string; status: number; contentLength: unknown; signature: unknown }> = [];
  const API = '/api/v1/agent-control/';
  const server = createInteropServer(tls, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      const url = req.url ?? '';
      const reply = (status: number, obj: unknown) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(obj)); };
      try {
        const input: SignatureInput = {
          method: req.method ?? '', pathWithQuery: url, rawBody: req.method === 'GET' ? undefined : body,
          headerDevice: String(req.headers['x-securityiq-device'] ?? ''), headerPublicKey: String(req.headers['x-securityiq-publickey'] ?? ''),
          headerSignature: String(req.headers['x-securityiq-signature'] ?? ''),
        };
        if (url === `${API}enrol`) {
          const json = JSON.parse(body.toString('utf8'));
          if (json.enrolment_token !== token) return reply(200, { accepted: false, message: 'bad token' });
          const pub = fromBase64(json.public_key)!;
          if (!verifyRequestSignature(input, pub.toString('hex')).ok || json.device_id !== deviceIdFromPublicKey(pub)) return reply(401, {});
          enrolledHex = pub.toString('hex');
          const cert = await ca.issue(parseAndVerifyCsr(fromBase64(json.csr)!).spki, json.device_id, TENANT, new Date());
          return reply(200, { accepted: true, message: 'enrolled', tenant_id: TENANT,
            client_certificate: Buffer.from(cert.chainPem).toString('base64'), command_public_key: signer.publicKeyBytes().toString('base64') });
        }
        if (!enrolledHex || !verifyRequestSignature(input, enrolledHex).ok) return reply(401, {});
        if (url === `${API}session`) {
          // The session service's update half: status in, notices out.
          const sreq = JSON.parse(body.toString('utf8'));
          for (const u of sreq.update_status ?? []) {
            updateStatuses.push(u);
            reported[u.kind] = { version: u.version, state: u.state };
          }
          const now = new Date();
          const notices = selectUpdateNotices(releases.forTenant(TENANT), goos, reported, sentNotices, now);
          for (const n of notices) sentNotices[n.kind] = { version: n.version, at: now.toISOString() };
          return setTimeout(() => reply(200, { messages: notices.map((update) => ({ update })), poll_after_seconds: 1 }), 200);
        }
        if (url === `${API}posture`) {
          // SR-01: the controller's posture route checks (wire/posture.ts), for the authenticated device.
          const parsed = parsePostureBatch(JSON.parse(body.toString('utf8')), deviceIdFromPublicKey(Buffer.from(enrolledHex, 'hex')));
          if (isPostureRefusal(parsed)) return reply(parsed.status, { message: parsed.reason });
          postures.push({ accepted: parsed.reports.length, refused: parsed.refused });
          return reply(200, { accepted: parsed.reports.length, message: parsed.refused.join('; ') });
        }
        if (url === `${API}events`) return reply(200, { accepted: (JSON.parse(body.toString('utf8')).events ?? []).length, rejected: 0 });
        const m = /^\/api\/v1\/agent-control\/artifacts\/([^/?]+)\/([^/?]+)\?(.*)$/.exec(url);
        const q = new URLSearchParams(m?.[3] ?? '');
        const ref = m ? parseArtifactRef(decodeURIComponent(m[1]), decodeURIComponent(m[2]), q.get('platform') ?? '', q.get('arch') ?? '') : null;
        if (!ref) return reply(404, {});
        // ── The controller's artefact branch, with the same functions ──
        if (ref.kind === 'ARTIFACT_KIND_SOFTWARE_PACKAGE') {
          const pkg = await prepareSoftwarePackage(files, ref);
          if ('refused' in pkg) { served.push({ kind: ref.kind, status: 404, contentLength: null, signature: null }); return reply(404, {}); }
          const entry = { kind: ref.kind, status: 200, contentLength: res.getHeader('Content-Length'), signature: undefined as unknown };
          served.push(entry); // other requests (session, hash set) may be served meanwhile
          await sendSoftwarePackage(res, pkg.opened);
          entry.contentLength = res.getHeader('Content-Length');
          entry.signature = res.getHeader('X-SecurityIQ-Artifact-Signature');
          return;
        }
        if (isPushedKind(ref.kind)) {
          // The controller's pushed-kind branch: the device tenant's release only.
          const rel = await releaseToServe(files, releases.forTenant(TENANT), TENANT, ref);
          if ('refused' in rel) { served.push({ kind: ref.kind, status: 404, contentLength: null, signature: null }); return reply(404, {}); }
          const sig = (await signer.sign(rel.toSign)).toString('base64');
          served.push({ kind: ref.kind, status: 200, contentLength: rel.bytes.length, signature: sig });
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/octet-stream');
          res.setHeader('X-SecurityIQ-Artifact-Signature', sig);
          return res.end(rel.bytes);
        }
        const bytes = await files.get(ref);
        const prepared = bytes ? await artifactToSign(files, ref, bytes) : { refused: 'none' };
        if (!bytes || 'refused' in prepared) { served.push({ kind: ref.kind, status: 404, contentLength: null, signature: null }); return reply(404, {}); }
        const sig = (await signer.sign(prepared.toSign)).toString('base64');
        served.push({ kind: ref.kind, status: 200, contentLength: bytes.length, signature: sig });
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('X-SecurityIQ-Artifact-Signature', sig);
        res.end(bytes);
      } catch (err) {
        if (!res.headersSent) reply(500, { error: String(err) });
        else res.destroy();
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
  global.gc?.();
  const rssBefore = process.memoryUsage().rss;
  let rssPeak = rssBefore;
  const sampler = setInterval(() => { rssPeak = Math.max(rssPeak, process.memoryUsage().rss); }, 10);
  try {
    const log = await new Promise<string>((resolve, reject) => {
      execFile('go', ['test', '-count=1', '-v', '-run', '^TestStreamedPackage$', './internal/interop/'], {
        cwd: mod, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 600_000,
        env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_SERVER: url, INTEROP_CA: tls.caFile, INTEROP_TOKEN: token,
          INTEROP_SOFTWARE_ID: 'interop-tool-1.0', INTEROP_SOFTWARE_SHA256: sha256, INTEROP_SOFTWARE_SIZE: String(SIZE),
          INTEROP_TAMPERED_ID: 'interop-tampered',
          INTEROP_HASHSET_VERSION: HASH_SET_VERSION, INTEROP_HASHSET_B64: hashSet.toString('base64'), INTEROP_POSTURE: '1' },
      }, (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stdout}\n${stderr}`)) : resolve(stdout)));
    });
    if (!/--- PASS: TestStreamedPackage/.test(log)) throw new Error(log);
    for (const line of log.split('\n').filter((l) => /interop_test\.go:\d+:/.test(l))) console.log(`     go: ${line.replace(/^\s*interop_test\.go:\d+:\s*/, '')}`);
  } finally {
    clearInterval(sampler);
    server.close();
  }
  const pkgServed = served.filter((s) => s.kind === 'ARTIFACT_KIND_SOFTWARE_PACKAGE' && s.status === 200);
  assert.equal(pkgServed.length, 1, 'the good package was served once');
  assert.equal(String(pkgServed[0].contentLength), String(SIZE), 'Content-Length');
  assert.equal(pkgServed[0].signature, undefined, 'no signature header on a package');
  assert.ok(served.some((s) => s.kind === 'ARTIFACT_KIND_SOFTWARE_PACKAGE' && s.status === 404), 'the tampered package was refused');
  assert.ok(served.filter((s) => s.kind === 'ARTIFACT_KIND_SOFTWARE_MANIFEST' && s.status === 200).every((s) => typeof s.signature === 'string'), 'manifests signed');
  const growthMb = (rssPeak - rssBefore) / (1024 * 1024);
  console.log(`     ts: served ${SIZE} bytes; server RSS peak growth ${growthMb.toFixed(1)} MB`);
  assert.ok(growthMb < 40, `server RSS grew ${growthMb.toFixed(1)} MB while streaming a ${SIZE >> 20} MB package`);
  ok(`go+ts: the REAL agent (agent.New + Run, enrolled against the TS server) fetched a ${SIZE >> 20} MB package published through publishSoftwarePackage, streamed by prepareSoftwarePackage/sendSoftwarePackage with Content-Length and no signature, and verified it against the Key Vault ES256-signed manifest with flat heap`);
  ok('go+ts: a package changed in storage after publishing is refused by the server (404) and the agent fails closed; an unknown id is refused');
  const hsServed = served.filter((s) => s.kind === 'ARTIFACT_KIND_HASH_SET' && s.status === 200);
  assert.equal(hsServed.length, 1, 'the hash set was served once');
  assert.ok(updateStatuses.some((u) => u.kind === 'ARTIFACT_KIND_HASH_SET' && u.version === HASH_SET_VERSION && u.state === 'applied'),
    `agent reported the hash set applied: ${JSON.stringify(updateStatuses)}`);
  ok(`go+ts: kind 8 (ARTIFACT_KIND_HASH_SET) ${HASH_SET_VERSION}, published through publishRelease (a lower version refused), announced by selectUpdateNotices, served by releaseToServe and signed over securityiq-artifact-v1 bytes by the Key Vault ES256 key, was verified, installed and reported "applied" by the REAL agent; ReadVerifiedArtefact returns the same bytes`);
  assert.equal(postures.length, 1, 'one posture batch');
  assert.ok(postures[0].accepted === 1 && postures[0].refused.length === 0, JSON.stringify(postures));
  ok('go+ts: SR-01: a real posture report (collect.Sweep + supervisor batch) sent by Agent.ReportPosture to POST /api/v1/agent-control/posture, signed and over pinned TLS, passes the server\'s parsePostureBatch for the authenticated device');
}

main().catch((err) => {
  console.error('FAIL', err?.stack ?? err);
  process.exit(1);
});
