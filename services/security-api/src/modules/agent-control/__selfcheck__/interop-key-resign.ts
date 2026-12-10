/**
 * SR-22 re-sign interop: the REAL Go agent rotates its command key through
 * the control plane's own code path and, after the 24-hour grace period,
 * still verifies everything it holds.
 *
 * A Node TLS server stands in for the control plane with the functions the
 * services use (no Nest, no database):
 *
 * - key choice and the signed `key_rotation` notice: wire/key-rotation.ts
 *   (`chooseDeviceKey`, `keyRotationSigningBytes`), a P-256 file provider
 *   and its `createRotationKey` (ES256, the production algorithm);
 * - releases: artifacts/artifact-release.ts (`publishRelease`,
 *   `releaseToServe`), `selectUpdateNotices`, signed over
 *   `artifactSigningBytes` by the device's key at download;
 * - policy: `policySigningBytes`, re-signed at delivery when the stored
 *   signature is by another key (AgentPolicyService.toWireForDevice);
 * - re-sign after the switch: wire/key-resign.ts (`resignDueAt`,
 *   `heldFromStatus`, `planResign`, `resignMessages`, `applyResignStatus`,
 *   `resignFinished`), exactly the AgentKeyResignService flow.
 *
 * `interop/keyresign_test.go.tmpl` drives the clock (the agent's
 * `Config.KeyClock` and the server's clock move together through a test-only
 * `/__interop/clock` route), installs a hash set and a query catalogue and
 * policy 3 under the old key, rotates, checks that before the re-sign the
 * stored items do NOT verify with the new key alone, lets the spread job run,
 * then jumps past not_before + 24 h, restarts the agent and checks that the
 * policy and both artefacts verify with the new key alone.
 *
 * Runs inside interop.ts, or alone:
 *
 *   node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/interop-key-resign.ts
 */
import { strict as assert } from 'node:assert';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { ArtifactFiles } from '../artifacts/artifact-files';
import { isPushedKind, parseArtifactRef } from '../artifacts/artifact-ref';
import { MemoryReleaseRegistry, publishRelease, releaseToServe } from '../artifacts/artifact-release';
import { FileCommandKeyProvider, FileDeviceCaProvider, generateDevCommandKeyPem } from '../keys/providers';
import type { CommandSigner } from '../keys/providers';
import { selectUpdateNotices } from '../wire/artifact-version';
import type { ReportedUpdates, SentNotices } from '../wire/artifact-version';
import { policySigningBytes } from '../wire/canonical';
import { deviceIdFromPublicKey, fromBase64 } from '../wire/ed25519';
import {
  applyResignStatus, heldFromStatus, planResign, resignDueAt, resignFinished, resignMessages,
} from '../wire/key-resign';
import type { HeldArtifacts, ResignPlan } from '../wire/key-resign';
import {
  KEY_ROTATION_GRACE_SECONDS, chooseDeviceKey, commandKeySha256, keyRotationSigningBytes, parseReportedKeySha256, toWireKeyRotation,
} from '../wire/key-rotation';
import type { KeyRotationRow } from '../wire/key-rotation';
import { verifyRequestSignature } from '../wire/request-auth';
import type { SignatureInput } from '../wire/request-auth';
import { verifyCommandSignature } from '../wire/sigkey';
import { generateEnrolmentToken } from '../wire/tokens';
import { buildSelfSignedCa, parseAndVerifyCsr } from '../wire/x509';
import { createInteropServer, interopTls } from './interop-tls';
import type { InteropTls } from './interop-tls';

const TENANT = '11111111-1111-4111-8111-111111111111';
const API = '/api/v1/agent-control/';
const HS = 'ARTIFACT_KIND_HASH_SET';
const QC = 'ARTIFACT_KIND_QUERY_CATALOGUE';
const SPREAD_SECONDS = 600;

export async function keyResignCrossCheck(mod: string, work: string, tmpl: string, tls: InteropTls, ok: (m: string) => void): Promise<void> {
  mkdirSync(join(mod, 'internal/keyresigninterop'), { recursive: true });
  writeFileSync(join(mod, 'internal/keyresigninterop/keyresign_test.go'), readFileSync(tmpl));
  const keyDir = join(work, 'resign-keys');
  mkdirSync(keyDir, { recursive: true });
  generateDevCommandKeyPem('ES256', join(keyDir, 'command.pem'));
  const provider = new FileCommandKeyProvider({ file: join(keyDir, 'command.pem'), production: false, rotationDir: join(keyDir, 'rotated') });
  const oldSigner = await provider.signerFor(TENANT);
  let newSigner: CommandSigner | null = null;
  let rotation: KeyRotationRow | null = null;

  const caKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  writeFileSync(join(keyDir, 'ca.key'), caKey.export({ format: 'pem', type: 'pkcs8' }) as string);
  writeFileSync(join(keyDir, 'ca.crt'), buildSelfSignedCa(caKey, 'SecurityIQ Device CA (resign)', new Date(), 86400));
  const ca = (await new FileDeviceCaProvider({ keyFile: join(keyDir, 'ca.key'), certFile: join(keyDir, 'ca.crt'), production: false, lifetimeSeconds: 86400 }).caFor(TENANT))!;
  const { token } = generateEnrolmentToken(TENANT);

  // Releases (SR-07) and policy 3, all signed while only the old key exists.
  const files = new ArtifactFiles(join(keyDir, 'artifacts'));
  const releases = new MemoryReleaseRegistry();
  const bodies: Record<string, { version: string; bytes: Buffer }> = {
    [HS]: { version: '2026.12.10.1', bytes: Buffer.from(JSON.stringify({ name: 'resign', entries: [{ sha256: 'cd'.repeat(32), action: 'block' }] })) },
    [QC]: { version: '7', bytes: Buffer.from(JSON.stringify({ format: 'resign-interop', queries: [] })) },
  };
  for (const [kind, b] of Object.entries(bodies)) {
    await publishRelease(files, releases, { tenant: TENANT, kind, version: b.version, body: Readable.from([b.bytes]), actor: 'interop' });
  }
  const policySections = { collect: Buffer.from('{"interval_seconds":3600}'), posture: Buffer.from('{}') };
  const POLICY_VERSION = '3';
  const storedPolicySig = await oldSigner.sign(policySigningBytes(POLICY_VERSION, policySections));

  // Simulated time, shared with the agent's KeyClock by the Go test.
  let clock = Date.now();
  const now = () => new Date(clock);
  let enrolledHex = '';
  let deviceId = '';
  let reported: string | null = null;
  const reportedUpdates: ReportedUpdates = {};
  const sentNotices: SentNotices = {};
  let held: HeldArtifacts = {};
  let policyApplied: string | null = null;
  let policySentAt = 0;
  const updateStatuses: Array<{ kind: string; version: string; state: string; detail?: string }> = [];
  const helloPolicyVersions: string[] = [];
  let job: null | { state: 'queued' | 'done' | 'abandoned'; dueAt: Date; plan: ResignPlan | null; deliveries: number; policySigs: string[] } = null;
  const servedSigs: Array<{ kind: string; key: string }> = [];

  /** chooseDeviceKey with the signer it names. */
  const deviceSigner = (): CommandSigner | null => {
    const c = chooseDeviceKey(rotation, reported ? { reportedSha256: reported, needsReenrolment: false } : null, now());
    if (c.key === 'refuse') return null;
    return c.key === 'new' ? newSigner : oldSigner;
  };
  const wirePolicyFor = async (signer: CommandSigner) => {
    const tbs = policySigningBytes(POLICY_VERSION, policySections);
    const sig = verifyCommandSignature(signer.publicKeyBytes(), tbs, storedPolicySig) ? storedPolicySig : await signer.sign(tbs);
    return {
      version: POLICY_VERSION, signature: sig.toString('base64'),
      sections: Object.fromEntries(Object.entries(policySections).map(([k, v]) => [k, v.toString('base64')])),
    };
  };

  const server = createInteropServer(tls, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      const url = req.url ?? '';
      const reply = (status: number, obj: unknown) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(obj)); };
      try {
        // ── Test-only control routes (the Go test drives time and the rotation) ──
        if (url === '/__interop/clock') {
          clock = Number(JSON.parse(body.toString('utf8')).unix_ms);
          return reply(200, {});
        }
        if (url === '/__interop/rotate') {
          // AgentKeyRotationService.start: a NEW provider key, not_before in whole seconds.
          const nb = Number(JSON.parse(body.toString('utf8')).not_before);
          const ref = await provider.createRotationKey(TENANT);
          newSigner = await provider.signerForRef(TENANT, ref);
          rotation = {
            id: '33333333-3333-4333-8333-333333333333', state: 'active', provider: 'file', oldKeyRef: 'file:default',
            oldKeySha256: commandKeySha256(oldSigner.publicKeyBytes()), newKeyRef: ref, newKeySha256: commandKeySha256(newSigner.publicKeyBytes()),
            newPublicKey: newSigner.publicKeyBytes(), notBefore: new Date(nb * 1000), graceEndsAt: new Date((nb + KEY_ROTATION_GRACE_SECONDS) * 1000),
          };
          return reply(200, { new_public_key: newSigner.publicKeyBytes().toString('base64') });
        }
        if (url === '/__interop/sweep') {
          // AgentKeyRotationService.sweepTenant + AgentKeyResignService.expireTenant.
          if (rotation && now() >= rotation.graceEndsAt) rotation = { ...rotation, state: 'completed' };
          if (job?.state === 'queued' && rotation && now() >= rotation.graceEndsAt) job.state = 'abandoned';
          return reply(200, {});
        }
        if (url === '/__interop/state') {
          return reply(200, {
            reported, old_sha: commandKeySha256(oldSigner.publicKeyBytes()), new_sha: newSigner ? commandKeySha256(newSigner.publicKeyBytes()) : null,
            old_public_key: oldSigner.publicKeyBytes().toString('base64'), new_public_key: newSigner?.publicKeyBytes().toString('base64') ?? null,
            policy_applied: policyApplied, update_statuses: updateStatuses, hello_policy_versions: helloPolicyVersions,
            job: job && { state: job.state, due_ms: job.dueAt.getTime(), plan: job.plan, deliveries: job.deliveries },
          });
        }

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
          deviceId = json.device_id;
          const cert = await ca.issue(parseAndVerifyCsr(fromBase64(json.csr)!).spki, json.device_id, TENANT, new Date());
          reported = commandKeySha256(oldSigner.publicKeyBytes()); // recordEnrolledKey
          return reply(200, { accepted: true, message: 'enrolled', tenant_id: TENANT,
            client_certificate: Buffer.from(cert.chainPem).toString('base64'), command_public_key: oldSigner.publicKeyBytes().toString('base64') });
        }
        if (!enrolledHex || !verifyRequestSignature(input, enrolledHex).ok) return reply(401, {});

        if (url === `${API}session`) {
          const sreq = JSON.parse(body.toString('utf8'));
          const t = now();
          // ── AgentSessionService.apply ──
          const sha = parseReportedKeySha256(sreq.command_key_sha256);
          if (sha) {
            // AgentKeyResignService.queueOnSwitch, before the report is stored.
            if (rotation && rotation.state === 'active' && sha === rotation.newKeySha256 && reported !== sha
              && t >= rotation.notBefore && t < rotation.graceEndsAt && !job) {
              job = { state: 'queued', dueAt: resignDueAt(rotation.id, deviceId, t, rotation.graceEndsAt, SPREAD_SECONDS), plan: null, deliveries: 0, policySigs: [] };
            }
            reported = sha;
          }
          if (sreq.hello) {
            helloPolicyVersions.push(String(sreq.hello.policy_version ?? ''));
            policyApplied = /^\d+$/.test(sreq.hello.policy_version ?? '') ? sreq.hello.policy_version : null;
          }
          if (sreq.policy_ack?.version && !Object.keys(sreq.policy_ack.module_errors ?? {}).length) policyApplied = sreq.policy_ack.version;
          const ups = Array.isArray(sreq.update_status) ? sreq.update_status : [];
          for (const u of ups) {
            updateStatuses.push(u);
            reportedUpdates[u.kind] = { version: u.version, state: u.state };
          }
          if (ups.length) {
            held = heldFromStatus(held, ups, t);
            if (job?.state === 'queued' && job.plan) {
              const p = applyResignStatus(job.plan, ups);
              if (p) { job.plan = p; if (resignFinished(p)) job.state = 'done'; }
            }
          }

          // ── AgentSessionService.collect ──
          const messages: any[] = [];
          const signer = deviceSigner();
          let policySent = false;
          if (signer && (policyApplied === null || BigInt(POLICY_VERSION) > BigInt(policyApplied)) && Date.now() - policySentAt > 5000) {
            messages.push({ policy: await wirePolicyFor(signer) });
            policySent = true;
            policySentAt = Date.now();
          }
          const notices = selectUpdateNotices(releases.forTenant(TENANT), process.platform === 'win32' ? 'windows' : process.platform, reportedUpdates, sentNotices, t);
          for (const n of notices) {
            sentNotices[n.kind] = { version: n.version, at: t.toISOString() };
            messages.push({ update: { ...n, not_before: new Date().toISOString() } }); // the agent waits on its real clock
          }
          // ── AgentKeyResignService.messagesFor ──
          if (job?.state === 'queued' && job.dueAt <= t && signer && rotation && commandKeySha256(signer.publicKeyBytes()) === rotation.newKeySha256) {
            job.plan = job.plan ?? planResign({
              held, policyVersionApplied: policyApplied, agentVersion: null,
              platform: process.platform === 'win32' ? 'windows' : process.platform, builds: releases.forTenant(TENANT), now: t,
            });
            const d = resignMessages(job.plan, t, {
              skipPolicy: policySent, skipKinds: notices.map((n) => n.kind), policyVersionApplied: policyApplied, noticeNotBefore: new Date(),
            });
            if (d.policyVersion) {
              const w = await wirePolicyFor(signer);
              job.policySigs.push(w.signature);
              messages.push({ policy: w });
            }
            for (const update of d.notices) messages.push({ update });
            if (d.policyVersion || d.notices.length) job.deliveries++;
            job.plan = d.plan;
            if (resignFinished(d.plan)) job.state = 'done';
          }
          const out: any = { messages, poll_after_seconds: 0 };
          // AgentKeyRotationService.noticeFor: signed by the OLD key while the device reports it.
          const c = chooseDeviceKey(rotation, reported ? { reportedSha256: reported, needsReenrolment: false } : null, t);
          if (rotation && c.key === 'old' && c.sendRotation) {
            const nb = Math.floor(rotation.notBefore.getTime() / 1000);
            out.key_rotation = toWireKeyRotation(rotation.newPublicKey, nb, await oldSigner.sign(keyRotationSigningBytes(deviceId, rotation.newPublicKey, nb)));
          }
          return setTimeout(() => reply(200, out), messages.length ? 0 : 150);
        }
        if (url === `${API}events`) return reply(200, { accepted: (JSON.parse(body.toString('utf8')).events ?? []).length, rejected: 0 });
        if (url === `${API}posture`) return reply(200, { accepted: 0, message: '' });

        // ── The controller's pushed-artefact branch, signed with THIS device's key ──
        const m = /^\/api\/v1\/agent-control\/artifacts\/([^/?]+)\/([^/?]+)\?(.*)$/.exec(url);
        const q = new URLSearchParams(m?.[3] ?? '');
        const ref = m ? parseArtifactRef(decodeURIComponent(m[1]), decodeURIComponent(m[2]), q.get('platform') ?? '', q.get('arch') ?? '') : null;
        if (!ref || !isPushedKind(ref.kind)) return reply(404, {});
        const rel = await releaseToServe(files, releases.forTenant(TENANT), TENANT, ref);
        if ('refused' in rel) return reply(404, {});
        const signer = deviceSigner();
        if (!signer) return reply(403, {});
        servedSigs.push({ kind: ref.kind, key: commandKeySha256(signer.publicKeyBytes()) });
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('X-SecurityIQ-Artifact-Signature', (await signer.sign(rel.toSign)).toString('base64'));
        res.end(rel.bytes);
      } catch (err) {
        if (!res.headersSent) reply(500, { error: String((err as Error)?.stack ?? err) });
        else res.destroy();
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
  let log: string;
  try {
    log = await new Promise<string>((resolveRun, reject) => {
      execFile('go', ['test', '-count=1', '-v', '-run', '^TestKeyResignAfterRotation$', './internal/keyresigninterop/'], {
        cwd: mod, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 600_000,
        env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_SERVER: url, INTEROP_CA: tls.caFile, INTEROP_TOKEN: token,
          INTEROP_HS_VERSION: bodies[HS].version, INTEROP_HS_B64: bodies[HS].bytes.toString('base64'),
          INTEROP_QC_VERSION: bodies[QC].version, INTEROP_QC_B64: bodies[QC].bytes.toString('base64'),
          INTEROP_POLICY_VERSION: POLICY_VERSION },
      }, (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stdout}\n${stderr}`)) : resolveRun(stdout)));
    });
  } finally {
    server.close();
  }
  if (!/--- PASS: TestKeyResignAfterRotation/.test(log)) throw new Error(log);
  for (const line of log.split('\n').filter((l) => /keyresign_test\.go:\d+:/.test(l))) console.log(`     go: ${line.replace(/^\s*keyresign_test\.go:\d+:\s*/, '')}`);

  // Server-side facts: what was signed by which key, and the job's outcome.
  const oldSha = commandKeySha256(oldSigner.publicKeyBytes());
  const newSha = commandKeySha256(newSigner!.publicKeyBytes());
  for (const kind of [HS, QC]) {
    const by = servedSigs.filter((s) => s.kind === kind).map((s) => (s.key === oldSha ? 'old' : s.key === newSha ? 'new' : '?'));
    assert.deepEqual(by, ['old', 'new'], `${kind}: installed under the old key, re-served once under the new key`);
  }
  assert.ok(job && job.state === 'done', `job done: ${JSON.stringify(job)}`);
  assert.equal(job!.plan!.policy.state, 'sent');
  assert.equal(job!.policySigs.length, 2, 'the re-signed policy went out twice');
  for (const s of job!.policySigs) {
    assert.ok(verifyCommandSignature(newSigner!.publicKeyBytes(), policySigningBytes(POLICY_VERSION, policySections), Buffer.from(s, 'base64')), 'policy re-signed by the new key');
  }
  assert.deepEqual(Object.fromEntries(Object.entries(job!.plan!.artifacts).map(([k, a]) => [k, a.state])), { [QC]: 'done', [HS]: 'done' });
  ok('go+ts: SR-22 re-sign: the REAL agent took the rotation signed by the old key (P-256 file provider, ES256), switched at not_before, and the server code path '
    + '(queueOnSwitch spread, planResign, resignMessages, applyResignStatus) re-sent policy 3 (twice, new key) and UpdateNotices for the held hash set and '
    + 'query catalogue (same version and SHA-256; re-served signed by the new key); the agent stored the new signatures and the job finished "done"');
  ok('go+ts: SR-22 re-sign: before the re-sign the stored policy and artefacts did NOT verify with the new key alone; after not_before + 24 h (injected '
    + 'KeyClock) and an agent restart, policy 3 (announced in hello) and both artefacts verify with the new key alone, and no longer with the old key');
}

// Standalone run (no import.meta: the API's tsconfig is CommonJS and includes this folder).
if (process.argv[1] && /interop-key-resign\.ts$/.test(process.argv[1])) {
  const here = dirname(resolve(process.argv[1]));
  let root = process.cwd();
  while (!existsSync(join(root, 'agent/securityiq-agent/go.mod'))) {
    if (dirname(root) === root) throw new Error('run from inside the repository');
    root = dirname(root);
  }
  const work = mkdtempSync(join(tmpdir(), 'siq-keyresign-'));
  const mod = join(work, 'agent');
  let passed = 0;
  cpSync(process.env.INTEROP_AGENT_SRC || join(root, 'agent/securityiq-agent'), mod, { recursive: true });
  keyResignCrossCheck(mod, work, join(here, 'interop/keyresign_test.go.tmpl'), interopTls(work), (m) => { passed++; console.log(`ok   ${m}`); })
    .then(() => { console.log(`\n${passed} key re-sign interop checks passed`); rmSync(work, { recursive: true, force: true }); })
    .catch((err) => { console.error(`FAIL ${err?.stack ?? err}`); rmSync(work, { recursive: true, force: true }); process.exit(1); });
}
