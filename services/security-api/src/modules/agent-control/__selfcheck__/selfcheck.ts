/**
 * Dependency-free self-check for the agent-control wire logic.
 *
 * Runs WITHOUT node_modules (Node 22+):
 *
 *   node --experimental-strip-types \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/selfcheck.ts
 *
 * from the repository root. It checks the same things as the Jest specs that
 * matter most for interoperability with the Go agent: the golden signing
 * vector, Ed25519 round trips, catalogue/event drift against the Go sources,
 * parameter validation, queue rules, tokens, request auth and CA issuance.
 * Exit code 0 means every check passed.
 */
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { X509Certificate, createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  GOLDEN_COMMAND, GOLDEN_COMMAND_BYTES, commandSigningBytes, compareUtf8, hasSigningDomain, policySigningBytes,
} from '../wire/canonical';
import {
  AGENT_COMMAND_CATALOGUE, AGENT_RESPONSE_ACTIONS, checkKind, toAgentParams, validateAgentParams,
} from '../wire/catalogue';
import { EVENT_TYPES, toSecurityEventRow, validateEvent } from '../wire/events';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519, verifyEd25519 } from '../wire/ed25519';
import { parseGoCatalogue, parseGoEventTypes, parseGoParamRegexes } from '../wire/go-sync';
import {
  applyResult, isDeliverable, normaliseResultStatus, responseEligibility,
} from '../wire/queue';
import { TokenBucketLimiter } from '../wire/rate-limit';
import {
  GOLDEN_KEY_ROTATION, GOLDEN_KEY_ROTATION_BYTES, chooseDeviceKey, keyRotationSigningBytes,
} from '../wire/key-rotation';
import {
  GOLDEN_MANIFEST_BODY, GOLDEN_MANIFEST_SIGNING_BYTES, SOFTWARE_MANIFEST_DOMAIN, manifestSigningBytes,
} from '../wire/software-manifest';
import { resolveClientCert, verifyRequestSignature } from '../wire/request-auth';
import { generateEnrolmentToken, hashEnrolmentToken, parseEnrolmentToken } from '../wire/tokens';
import {
  buildCsr, buildSelfSignedCa, issueClientCertificate, parseAndVerifyCsr, parseCaCertificate,
} from '../wire/x509';

let passed = 0;
function check(name: string, fn: () => void): void {
  try {
    fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (err) {
    console.error(`FAIL ${name}\n     ${(err as Error).message}`);
    process.exitCode = 1;
  }
}

function repoRoot(): string {
  let dir = process.cwd();
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return dir;
    dir = dirname(dir);
  }
  throw new Error('run from inside the repository');
}

const root = repoRoot();
const goCommand = readFileSync(join(root, 'agent/securityiq-agent/internal/command/command.go'), 'utf8');
const goEvents = readFileSync(join(root, 'agent/securityiq-agent/internal/events/event.go'), 'utf8');

// ── Signing ────────────────────────────────────────────────────────────────

check('golden vector: bytes match WIRE.md / Go TestSigningBytesGolden exactly', () => {
  const bytes = commandSigningBytes(GOLDEN_COMMAND);
  assert.equal(bytes.toString('utf8'), GOLDEN_COMMAND_BYTES);
  // é is two bytes: the path field is 20 bytes for 19 characters.
  assert.ok(bytes.includes(Buffer.from('20:C:\\Users\\x\\évil.exe\n', 'utf8')));
});

check('golden vector: the Go test file still pins the same string', () => {
  const goTest = readFileSync(join(root, 'agent/securityiq-agent/internal/command/command_test.go'), 'utf8');
  assert.ok(goTest.includes('21:securityiq-command-v1\\n5:cmd-1\\n15:QUARANTINE_FILE\\n20:DEV-0123456789ABCDEF\\n6:gate-7\\n'));
  assert.ok(goTest.includes('10:1765195200\\n10:1765195500\\n1:2\\n4:path\\n20:C:\\\\Users\\\\x\\\\évil.exe\\n6:sha256\\n64:'));
});

check('signing: Date input and Unix seconds agree; fractional seconds refused', () => {
  const a = commandSigningBytes({ ...GOLDEN_COMMAND, issued_at: new Date(1765195200_000), expires_at: new Date(1765195500_000) });
  assert.equal(a.toString('utf8'), GOLDEN_COMMAND_BYTES);
  assert.throws(() => commandSigningBytes({ ...GOLDEN_COMMAND, issued_at: new Date(1765195200_500) }));
});

check('signing: params sorted by UTF-8 bytes like Go sort.Strings', () => {
  // U+FF21 (BMP) vs U+1F600 (astral): UTF-16 order and UTF-8 order disagree.
  const keys = ['\u{1F600}', '\uFF21', 'a'].sort(compareUtf8);
  assert.deepEqual(keys, ['a', '\uFF21', '\u{1F600}']);
});

check('signing: empty params and empty approval_ref encode as 0-length fields', () => {
  const b = commandSigningBytes({ id: 'x', type: 'REFRESH_POLICY', device_id: 'D', issued_at: 1, expires_at: 2 });
  assert.equal(b.toString(), '21:securityiq-command-v1\n1:x\n14:REFRESH_POLICY\n1:D\n0:\n1:1\n1:2\n1:0\n');
});

check('policy signing bytes: domain, version, count, sorted sections', () => {
  const b = policySigningBytes('7', { telemetry: Buffer.from('{"a":1}'), respond: Buffer.from('{}') });
  assert.equal(b.toString(), '20:securityiq-policy-v1\n1:7\n1:2\n7:respond\n2:{}\n9:telemetry\n7:{"a":1}\n');
});

check('Ed25519: sign golden bytes, verify, tamper fails', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const bytes = commandSigningBytes(GOLDEN_COMMAND);
  const sig = signEd25519(privateKey, bytes);
  assert.equal(sig.length, 64);
  assert.ok(verifyEd25519(pub, bytes, sig));
  assert.ok(!verifyEd25519(pub, commandSigningBytes({ ...GOLDEN_COMMAND, approval_ref: 'gate-8' }), sig));
});

check('Ed25519: verify a signature produced by the Go agent (fixed RFC 8032 test vector 1)', () => {
  // RFC 8032 §7.1 TEST 1: empty message.
  const seed = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
  const pub = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  const sig = Buffer.from('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', 'hex');
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  assert.deepEqual(rawPublicKey(priv), pub);
  assert.deepEqual(signEd25519(priv, Buffer.alloc(0)), sig);
  assert.ok(verifyEd25519(pub, Buffer.alloc(0), sig));
});

// ── Catalogue drift ────────────────────────────────────────────────────────

check('catalogue: TS copy equals command.go catalogue', () => {
  const go = parseGoCatalogue(goCommand).sort((a, b) => a.type.localeCompare(b.type));
  const ts = Object.values(AGENT_COMMAND_CATALOGUE).sort((a, b) => a.type.localeCompare(b.type));
  assert.deepEqual(ts.map((s) => ({ ...s, reversedBy: s.reversedBy })), go.map((s) => ({ ...s, reversedBy: s.reversedBy })));
});

check('catalogue: param regexes equal command.go', () => {
  const re = parseGoParamRegexes(goCommand);
  assert.equal(re.sha256Re, '^[0-9a-f]{64}$');
  assert.equal(re.catalogIDRe, '^[a-z0-9][a-z0-9._-]{0,127}$');
  assert.equal(re.procNameRe, '^[^/\\\\:*?"<>|\\x00-\\x1f]{1,255}$');
});

check('catalogue: every response action the dispatcher may send needs approval', () => {
  for (const t of AGENT_RESPONSE_ACTIONS) assert.ok(AGENT_COMMAND_CATALOGUE[t].needsApproval, t);
});

check('params: accepts valid, rejects undeclared, missing and malformed', () => {
  assert.deepEqual(validateAgentParams('QUARANTINE_FILE', { path: 'C:\\Users\\x\\évil.exe', sha256: 'ab'.repeat(32) }), []);
  assert.deepEqual(validateAgentParams('QUARANTINE_FILE', { path: '/tmp/x' }), []);
  assert.match(validateAgentParams('QUARANTINE_FILE', { path: 'relative/x' }).join(), /absolute/);
  assert.match(validateAgentParams('QUARANTINE_FILE', { path: '/tmp/../etc/passwd' }).join(), /\.\./);
  // SR-04: local_abs_path (pathsafe.LocalAbs port): UNC, device and namespace paths never reach an agent.
  for (const unc of ['\\\\attacker\\share\\x.exe', '//attacker/share', '\\\\?\\UNC\\a\\b', '\\\\.\\pipe\\x', '\\??\\C:\\x', '/??/C:/x', '\\/a\\b',
    '/??\\UNC\\host\\x', '\\GLOBAL??\\C:\\x', '/global??/x', '/??']) {
    assert.match(validateAgentParams('SCAN_PATH', { path: unc }).join(), /network \(UNC\)/, unc);
  }
  assert.match(validateAgentParams('SCAN_PATH', { path: 'C:\\x:ads' }).join(), /forbidden character/);
  assert.match(validateAgentParams('SCAN_PATH', { path: '/usr/x' }, 'windows').join(), /absolute/);
  assert.deepEqual(validateAgentParams('SCAN_PATH', { path: 'C:/data/x' }, 'windows'), []);
  assert.match(validateAgentParams('BLOCK_HASH', { sha256: 'AB'.repeat(32) }).join(), /lowercase/);
  assert.match(validateAgentParams('ISOLATE_ENDPOINT', { cmd: 'rm -rf /' }).join(), /undeclared/);
  assert.match(validateAgentParams('TERMINATE_PROCESS', { pid: '4', processName: 'x.exe' }).join(), /user-space/);
  assert.match(validateAgentParams('TERMINATE_PROCESS', { processName: 'x.exe' }).join(), /missing parameter "pid"/);
  assert.match(validateAgentParams('TERMINATE_PROCESS', { pid: '100', processName: 'C:\\x.exe' }).join(), /bare/);
  assert.match(validateAgentParams('RUN_COMMAND', {}).join(), /unknown command type/);
  assert.deepEqual(validateAgentParams('INSTALL_PATCHES', { patchIds: 'kb1,kb2' }), []);
  assert.ok(checkKind('catalog_id_list', 'kb1,,kb2'));
  // unix_time (decision 1 expiresAt): seconds, 1e9..9_999_999_999, like Go checkKind.
  assert.deepEqual(validateAgentParams('BLOCK_HASH', { sha256: 'ab'.repeat(32), expiresAt: '1765195200' }), []);
  assert.equal(checkKind('unix_time', '1000000000'), null);
  assert.equal(checkKind('unix_time', '9999999999'), null);
  for (const bad of ['999999999', '10000000000', '1765195200000', '1.5e9', '', 'now']) assert.ok(checkKind('unix_time', bad), bad);
  // Software commands (decision 4): catalogue ids only, approval required.
  assert.deepEqual(validateAgentParams('INSTALL_SOFTWARE', { softwareId: 'vlc' }), []);
  assert.match(validateAgentParams('INSTALL_SOFTWARE', { softwareId: 'https://x/y.msi' }).join(), /catalogue id/);
  assert.match(validateAgentParams('UNINSTALL_SOFTWARE', { softwareId: 'vlc', args: '/S' }).join(), /undeclared/);
  assert.ok(AGENT_COMMAND_CATALOGUE.INSTALL_SOFTWARE.needsApproval && AGENT_COMMAND_CATALOGUE.UNINSTALL_SOFTWARE.needsApproval);
  assert.deepEqual(toAgentParams({ pid: 1234, processName: 'evil.exe', sha256: '' }), { pid: '1234', processName: 'evil.exe' });
});

// ── Events ─────────────────────────────────────────────────────────────────

const DEV = 'DEV-0123456789ABCDEF';
const baseEvent = {
  event_key: '0000000000000001aaaaaaaaaaaaaaaa', event_type: 'process_start', severity: 'info',
  occurred_at: '2026-12-08T10:00:00Z', device_id: DEV, module: 'telemetry',
  process: { pid: 42, process_name: 'cmd.exe', process_sha256: 'ab'.repeat(32) },
};

check('events: TS closed list equals event.go knownTypes', () => {
  assert.deepEqual([...EVENT_TYPES].sort(), parseGoEventTypes(goEvents));
});

check('events: valid passes; every Go rule rejects', () => {
  assert.deepEqual(validateEvent(baseEvent, DEV), []);
  const bad = (patch: Record<string, unknown>, re: RegExp) =>
    assert.match(validateEvent({ ...baseEvent, ...patch }, DEV).join(';'), re);
  bad({ event_type: 'made_up' }, /unknown event_type/);
  bad({ severity: 'urgent' }, /invalid severity/);
  bad({ occurred_at: '' }, /occurred_at/);
  bad({ occurred_at: '0001-01-01T00:00:00Z' }, /occurred_at/);
  bad({ event_key: '' }, /event_key/);
  bad({ module: '' }, /module/);
  bad({ device_id: 'DEV-FFFFFFFFFFFFFFFF' }, /authenticated device/);
  bad({ process: undefined }, /requires process/);
  bad({ event_type: 'file_create', file: {} }, /file.file_path/);
  bad({ event_type: 'dns_query' }, /requires network/);
  bad({ event_type: 'registry_set', registry: { registry_value: 'x' } }, /registry_key/);
  bad({ event_type: 'response_action' }, /command_id/);
  bad({ rule: { mitre_technique: 'T59' } }, /mitre_technique/);
  bad({ process: { process_sha256: 'XYZ' } }, /process_sha256/);
  bad({ response_status: 'nuked' }, /response_status/);
  assert.deepEqual(validateEvent({ ...baseEvent, event_type: 'logon', process: undefined }, DEV), []);
});

check('events: mapping onto security_event columns', () => {
  const row = toSecurityEventRow({
    ...baseEvent, event_type: 'network_connect',
    network: { source_ip: '10.0.0.1', destination_ip: 'not-an-ip', destination_port: 443, domain: 'x.test' },
    rule: { rule_id: 'R1', mitre_technique: 'T1059.001' },
  }, { tenantId: 't', schemaVersion: '2.0.0', agentVersion: '1.0.0' });
  assert.equal(row.source, 'AGENT');
  assert.equal(row.source_ip, '10.0.0.1');
  assert.equal(row.destination_ip, null); // never write an invalid inet
  assert.equal(row.destination_port, 443);
  assert.equal(row.file_hash, 'ab'.repeat(32));
  assert.equal(row.mitre_technique, 'T1059.001');
  assert.equal((row.metadata as any).agent.network.domain, 'x.test');
  assert.ok(row.occurred_at instanceof Date);
});

// ── Software manifests (decision 4) ─────────────────────────────────────────

check('software: manifest signing bytes match the golden vector and software.go', () => {
  assert.equal(manifestSigningBytes(Buffer.from(GOLDEN_MANIFEST_BODY)).toString('utf8'), GOLDEN_MANIFEST_SIGNING_BYTES);
  const goSoftware = readFileSync(join(repoRoot(), 'agent/securityiq-agent/internal/agent/software.go'), 'utf8');
  assert.match(goSoftware, new RegExp(`SoftwareManifestDomain\\s*=\\s*"${SOFTWARE_MANIFEST_DOMAIN}"`));
  assert.match(goSoftware, /maxManifestBytes\s*=\s*64 << 10/);
});

// ── Queue rules ────────────────────────────────────────────────────────────

check('queue: never deliver expired; redeliver after interval only', () => {
  const now = new Date('2026-12-08T10:00:00Z');
  const later = new Date(now.getTime() + 60_000);
  assert.ok(isDeliverable({ status: 'queued', expiresAt: later }, now));
  assert.ok(!isDeliverable({ status: 'queued', expiresAt: now }, now));
  assert.ok(!isDeliverable({ status: 'delivered', expiresAt: later, deliveredAt: new Date(now.getTime() - 5_000) }, now));
  assert.ok(isDeliverable({ status: 'delivered', expiresAt: later, deliveredAt: new Date(now.getTime() - 61_000) }, now));
  assert.ok(!isDeliverable({ status: 'expired', expiresAt: later }, now));
  assert.ok(!isDeliverable({ status: 'succeeded', expiresAt: later }, now));
});

check('queue: result transitions are idempotent', () => {
  assert.equal(normaliseResultStatus('COMMAND_STATUS_SUCCEEDED'), 'succeeded');
  assert.equal(normaliseResultStatus('rejected'), 'rejected');
  assert.equal(normaliseResultStatus('bogus'), null);
  assert.equal(applyResult('delivered', 'succeeded'), 'succeeded');
  assert.equal(applyResult('expired', 'failed'), 'failed');
  assert.equal(applyResult('succeeded', 'failed'), null);
});

check('eligibility: only an active agent with a fresh, healthy respond module', () => {
  const now = new Date();
  const base = {
    agentStatus: 'active', heartbeatReceivedAt: new Date(now.getTime() - 10_000),
    modules: [{ module: 'respond', state: 'HEALTH_STATE_HEALTHY' }],
    supportedCommands: ['ISOLATE_ENDPOINT'], commandType: 'ISOLATE_ENDPOINT', now, maxHeartbeatAgeMs: 300_000,
  };
  assert.ok(responseEligibility(base).eligible);
  assert.ok(responseEligibility({ ...base, modules: [{ module: 'respond', state: 'healthy' }] }).eligible);
  assert.ok(!responseEligibility({ ...base, modules: [{ module: 'respond', state: 'degraded' }] }).eligible);
  assert.ok(!responseEligibility({ ...base, modules: [{ module: 'telemetry', state: 'healthy' }] }).eligible);
  assert.ok(!responseEligibility({ ...base, heartbeatReceivedAt: new Date(now.getTime() - 600_000) }).eligible);
  assert.ok(!responseEligibility({ ...base, agentStatus: 'revoked' }).eligible);
  assert.ok(!responseEligibility({ ...base, supportedCommands: [] }).eligible);
});

// ── Tokens, auth, limits ─────────────────────────────────────────────────

check('enrolment tokens: tenant round trip, only the hash is comparable', () => {
  const tenant = '5f0c6a3e-2f7d-4a59-9a43-0b1b2c3d4e5f';
  const { token, hash } = generateEnrolmentToken(tenant);
  assert.deepEqual(parseEnrolmentToken(token), { tenantId: tenant });
  assert.equal(hashEnrolmentToken(token), hash);
  assert.ok(!token.includes(hash));
  assert.equal(parseEnrolmentToken('siqe1.not-a-uuid.x'), null);
  assert.equal(parseEnrolmentToken(token + 'x'), null);
});

check('request auth: body signature with enrolled key; mismatches refused', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const { privateKey: other } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const device = deviceIdFromPublicKey(pub);
  const body = Buffer.from('{"events":[]}');
  const input = {
    method: 'POST', pathWithQuery: '/api/v1/agent-control/events', rawBody: body,
    headerDevice: device, headerPublicKey: pub.toString('hex'),
    headerSignature: signEd25519(privateKey, body).toString('hex'),
  };
  assert.ok(verifyRequestSignature(input, pub.toString('hex')).ok);
  assert.ok(!verifyRequestSignature(input, rawPublicKey(other).toString('hex')).ok);
  assert.ok(!verifyRequestSignature({ ...input, rawBody: Buffer.from('{"events":[1]}') }, pub.toString('hex')).ok);
  assert.ok(!verifyRequestSignature({ ...input, rawBody: undefined }, pub.toString('hex')).ok);
  assert.ok(!verifyRequestSignature({ ...input, headerDevice: 'DEV-0000000000000000' }, pub.toString('hex')).ok);
  const path = '/api/v1/agent-control/artifacts/rule_bundle/1.0.0?platform=linux&arch=amd64';
  assert.ok(verifyRequestSignature({ ...input, method: 'GET', rawBody: undefined, pathWithQuery: path,
    headerSignature: signEd25519(privateKey, Buffer.from(path)).toString('hex') }, pub.toString('hex')).ok);
});

check('client cert header: only from trusted proxies', () => {
  const fp = 'AB:'.repeat(31) + 'AB';
  assert.ok(resolveClientCert({ remoteAddress: '::ffff:10.0.0.5', forwardedFingerprint: fp, socketFingerprint: undefined, trustedProxies: ['10.0.0.5'], required: true }).ok);
  assert.ok(!resolveClientCert({ remoteAddress: '10.0.0.6', forwardedFingerprint: fp, socketFingerprint: undefined, trustedProxies: ['10.0.0.5'], required: false }).ok);
  assert.ok(!resolveClientCert({ remoteAddress: '10.0.0.6', forwardedFingerprint: undefined, socketFingerprint: undefined, trustedProxies: [], required: true }).ok);
  assert.ok(resolveClientCert({ remoteAddress: '10.0.0.6', forwardedFingerprint: undefined, socketFingerprint: undefined, trustedProxies: [], required: false }).ok);
});

check('rate limit: burst then refill', () => {
  const l = new TokenBucketLimiter({ ratePerSecond: 1, burst: 2 });
  assert.ok(l.take('d', 0)); assert.ok(l.take('d', 0)); assert.ok(!l.take('d', 0));
  assert.ok(l.take('d', 1000)); assert.ok(l.take('other', 0));
});

// ── Device CA ──────────────────────────────────────────────────────────────

check('CA: CSR proof of possession, issuance verified by node:crypto X509Certificate', () => {
  const now = new Date();
  const { privateKey: caKey } = generateKeyPairSync('ed25519');
  const ca = parseCaCertificate(Buffer.from(buildSelfSignedCa(caKey, 'SecurityIQ Device CA (selfcheck)', now, 86400 * 365)));
  const { privateKey: devKey } = generateKeyPairSync('ed25519');
  const device = deviceIdFromPublicKey(rawPublicKey(devKey));
  const csr = parseAndVerifyCsr(buildCsr(devKey, device));
  assert.deepEqual(csr.publicKey, rawPublicKey(devKey));
  const cert = issueClientCertificate({ ca, caKey, spki: csr.spki, deviceId: device, tenantId: 't-1', now, lifetimeSeconds: 30 * 86400 });
  const x = new X509Certificate(cert.pem);
  assert.ok(x.verify(ca.x509.publicKey), 'cert signature verifies with CA key');
  assert.ok(x.checkIssued(ca.x509), 'issuer matches CA subject');
  assert.match(x.subject, new RegExp(`CN=${device}`));
  assert.equal(x.ca, false);
  assert.equal(x.fingerprint256.replace(/:/g, '').toLowerCase(), cert.fingerprintSha256);
  assert.equal(x.serialNumber.toLowerCase(), cert.serialHex);
  // A tampered CSR fails proof of possession.
  const tampered = buildCsr(devKey, device);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => parseAndVerifyCsr(tampered), /does not verify/);
});

check('CA: openssl accepts an openssl-made CSR and verifies the issued chain (skipped without openssl)', () => {
  let hasOpenssl = true;
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch { hasOpenssl = false; }
  if (!hasOpenssl) { console.log('     (openssl not found; skipped)'); return; }
  const dir = mkdtempSync(join(tmpdir(), 'siq-selfcheck-'));
  try {
    const run = (args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
    run(['genpkey', '-algorithm', 'ed25519', '-out', 'ca.key']);
    run(['req', '-x509', '-new', '-key', 'ca.key', '-subj', '/CN=SecurityIQ Device CA (openssl)', '-days', '30', '-out', 'ca.crt']);
    run(['genpkey', '-algorithm', 'ed25519', '-out', 'dev.key']);
    run(['req', '-new', '-key', 'dev.key', '-subj', '/CN=device', '-out', 'dev.csr']);
    const caKey = createPrivateKey(readFileSync(join(dir, 'ca.key')));
    const ca = parseCaCertificate(readFileSync(join(dir, 'ca.crt')));
    const csr = parseAndVerifyCsr(readFileSync(join(dir, 'dev.csr')));
    const device = deviceIdFromPublicKey(csr.publicKey);
    const cert = issueClientCertificate({ ca, caKey, spki: csr.spki, deviceId: device, tenantId: 't-1', now: new Date(), lifetimeSeconds: 86400 });
    writeFileSync(join(dir, 'dev.crt'), cert.pem);
    const out = run(['verify', '-CAfile', 'ca.crt', '-purpose', 'sslclient', 'dev.crt']);
    assert.match(out, /dev\.crt: OK/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── SR-22: command-key rotation ─────────────────────────────────────────────

check('SR-22: key_rotation golden vector, signing domain, and the per-device key choice', () => {
  const key = Buffer.from(GOLDEN_KEY_ROTATION.newPublicKeyHex, 'hex');
  const bytes = keyRotationSigningBytes(GOLDEN_KEY_ROTATION.deviceId, key, GOLDEN_KEY_ROTATION.notBefore);
  assert.equal(bytes.toString('utf8'), GOLDEN_KEY_ROTATION_BYTES);
  assert.ok(hasSigningDomain(bytes));
  const nb = new Date(1765281600_000);
  const rot = { id: 'r', state: 'active' as const, provider: 'file', oldKeyRef: 'o', oldKeySha256: 'a'.repeat(64), newKeyRef: 'n',
    newKeySha256: 'b'.repeat(64), newPublicKey: key, notBefore: nb, graceEndsAt: new Date(nb.getTime() + 86400_000) };
  const old = { reportedSha256: 'a'.repeat(64), needsReenrolment: false };
  const neu = { reportedSha256: 'b'.repeat(64), needsReenrolment: false };
  assert.equal(chooseDeviceKey(rot, neu, new Date(nb.getTime() - 1)).key, 'old');
  assert.equal(chooseDeviceKey(rot, neu, nb).key, 'new');
  assert.equal(chooseDeviceKey(rot, old, nb).key, 'old');
  assert.equal(chooseDeviceKey(rot, old, new Date(nb.getTime() + 86400_000)).key, 'refuse');
  assert.equal(chooseDeviceKey(rot, neu, new Date(nb.getTime() + 86400_000)).key, 'new');
});

console.log(`\n${passed} check(s) passed${process.exitCode ? ', SOME FAILED' : ''}`);
