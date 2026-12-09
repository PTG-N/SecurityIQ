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
 */
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { KeyVaultCommandKeyProvider } from '../keys/azure-key-vault';
import { FileCommandKeyProvider, FileDeviceCaProvider, generateDevCommandKeyPem } from '../keys/providers';
import type { CommandKeyProvider } from '../keys/providers';
import { verifyCommandSignature } from '../wire/sigkey';
import { manifestSigningBytes, parseSoftwareManifest } from '../wire/software-manifest';
import { fakeKeyVault } from './fake-key-vault';
import { validateAgentParams } from '../wire/catalogue';
import { commandSigningBytes, policySigningBytes } from '../wire/canonical';
import { signCommand, toWireCommand } from '../wire/command-wire';
import { deviceIdFromPublicKey, fromBase64, rawPublicKey, verifyEd25519 } from '../wire/ed25519';
import { isInventoryHistory, validateEvent } from '../wire/events';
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
    cpSync(join(root, 'agent/securityiq-agent'), mod, { recursive: true });
    mkdirSync(join(mod, 'internal/interop'));
    writeFileSync(join(mod, 'internal/interop/interop_test.go'), readFileSync(join(root, SELF, 'interop/interop_test.go.tmpl')));
    const go = (test: string) => execFileSync('go', ['test', '-count=1', '-v', '-run', `^${test}$`, './internal/interop/'], {
      cwd: mod, encoding: 'utf8',
      env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_DIR: data, INTEROP_DEVICE_ID: deviceId, INTEROP_TOKEN: token },
    });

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
      }
    }
    ok('ts: the request signatures of the real Go controlplane.Client verify (enrol, renew, session, events, GET artefact); tampered copies fail');
    ok('ts: Go CSRs verify (proof of possession, CN = device id); Go events (incl. inventory_change) pass server validation');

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
    const specs: Array<{ type: string; params: Record<string, string>; approvalRef: string }> = [
      { type: 'QUARANTINE_FILE', params: { path: 'C:\\Users\\x\\évil.exe', sha256: 'ab'.repeat(32) }, approvalRef: randomUUID() },
      { type: 'TERMINATE_PROCESS', params: { pid: '4242', processName: 'évil & co.exe' }, approvalRef: randomUUID() },
      { type: 'ISOLATE_ENDPOINT', params: {}, approvalRef: randomUUID() },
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
    // signing bytes) + raw-signed bytes matching its sha256/size.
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
        assert.deepEqual(validateAgentParams(s.type, s.params), [], s.type);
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
        package_b64: pkgBytes.toString('base64'),
        package_sig: (await signer.sign(pkgBytes)).toString('base64'),
      });
    }
    assert.equal(vault.signCalls(), specs.length + 4, 'every Key Vault signature came from the vault');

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
    ok('go: agent.ManifestSigningBytes equals the TS signing bytes; each TS-signed software manifest verifies (a raw body signature does not), decodes as module.SoftwareManifest, and the raw-signed package matches its sha256/size');
    ok('go: policy.Verify accepts each TS-signed policy (raw section bytes) and rejects a changed version; each artefact signature verifies with sigkey');
    ok('go: certificates issued from the Go CSR by Ed25519 and P-256 CAs verify for clientAuth and Client.SetClientCertificate accepts them');
    console.log(`\n${passed} interop check(s) passed`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('FAIL', err?.stack ?? err);
  process.exit(1);
});
