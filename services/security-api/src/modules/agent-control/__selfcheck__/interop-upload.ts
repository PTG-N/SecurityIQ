/**
 * Step 4 of interop.ts: artefact upload (WIRE.md "Artefact upload") between
 * the REAL Go agent and the control plane's own upload code.
 *
 * A Node HTTP server answers enrol/session/events like the control plane
 * and serves the three upload routes with the SAME code the Nest service
 * runs: the guard's raw-body read (wire/raw-body.ts) and signature check
 * (wire/request-auth.ts), and artifacts/artefact-upload-flow.ts over the
 * filesystem store (artefact-upload-store.ts) and an in-memory repository
 * standing in for Postgres (the SQL is checked by postgres.ts).
 *
 * The Go side (interop/upload_test.go.tmpl, TestArtefactUpload):
 * 1. the real agent (agent.New + Run) uploads a 7-chunk bundle through
 *    Runtime.UploadArtefact; the server rate-limits it with the real token
 *    bucket (429 + Retry-After) and answers one chunk 503, and the agent
 *    resumes from `next` without re-sending held chunks;
 * 2. the real controlplane.Client upload calls (the agent's request
 *    signing: raw chunk bytes, the URI for GET, JSON for complete) drive a
 *    3-chunk upload by hand: status 404 → chunks → status {next,size,sha256,
 *    complete} → identical chunk 200 → different bytes 409 → complete →
 *    complete again (same ref) → other sha 409; plus a signature over other
 *    bytes (401), another device's command (404) and a final-result sha256
 *    mismatch (409).
 */
import { strict as assert } from 'node:assert';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { completeUpload, newHooks, receiveChunk, uploadStatus } from '../artifacts/artefact-upload-flow';
import type { UploadOutcome } from '../artifacts/artefact-upload-flow';
import { MemoryUploadTenant } from '../artifacts/artefact-upload-memory';
import { FilesystemArtefactUploadStore } from '../artifacts/artefact-upload-store';
import { FileDeviceCaProvider } from '../keys/providers';
import { ARTEFACT_CHUNK_BYTES, DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES } from '../wire/artefact-upload';
import { deviceIdFromPublicKey, fromBase64, rawPublicKey } from '../wire/ed25519';
import { TokenBucketLimiter } from '../wire/rate-limit';
import { readBoundedBody } from '../wire/raw-body';
import { verifyRequestSignature } from '../wire/request-auth';
import type { SignatureInput } from '../wire/request-auth';
import { buildSelfSignedCa, parseAndVerifyCsr } from '../wire/x509';
import { createInteropServer } from './interop-tls';
import type { InteropTls } from './interop-tls';

const API = '/api/v1/agent-control/';
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

export async function artefactUpload(mod: string, work: string, tenant: string, token: string, ok: (m: string) => void, tls: InteropTls): Promise<void> {
  const dir = join(work, 'upload');
  mkdirSync(dir, { recursive: true });
  const store = new FilesystemArtefactUploadStore(join(dir, 'store'));
  const t = new MemoryUploadTenant();
  const opts = { maxBytes: DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES, retentionDays: 30 };

  const bundleA = randomBytes(2 * ARTEFACT_CHUNK_BYTES + 777);
  const bundleB = randomBytes(6 * ARTEFACT_CHUNK_BYTES + 12345);
  const bundleC = randomBytes(1000);
  writeFileSync(join(dir, 'bundle-a.bin'), bundleA);
  writeFileSync(join(dir, 'bundle-b.bin'), bundleB);
  writeFileSync(join(dir, 'bundle-c.bin'), bundleC);
  const cmd = { a: randomUUID(), b: randomUUID(), c: randomUUID(), other: randomUUID() };

  const caKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  writeFileSync(join(dir, 'ca.key'), caKey.export({ format: 'pem', type: 'pkcs8' }) as string);
  writeFileSync(join(dir, 'ca.crt'), buildSelfSignedCa(caKey, 'SecurityIQ Device CA (upload)', new Date(), 86400));
  const ca = (await new FileDeviceCaProvider({ keyFile: join(dir, 'ca.key'), certFile: join(dir, 'ca.crt'), production: false, lifetimeSeconds: 86400 }).caFor(tenant))!;
  const cmdKey = rawPublicKey(generateKeyPairSync('ed25519').privateKey);

  let enrolledHex = '';
  let deviceId = '';
  const received: Record<string, number[]> = {};
  const answered: Array<{ route: string; status: number }> = [];
  let inject503 = true;
  // Bundle B's routes are rate limited with the limiter AgentRateLimitService
  // uses (tight on purpose): 429 + Retry-After, which the agent must honour.
  const limiter = new TokenBucketLimiter({ ratePerSecond: 2, burst: 3 });
  let limited = 0;

  const registerCommands = (dev: string) => {
    const base = { type: 'COLLECT_ARTEFACT', issuedAt: new Date(), expiresAt: new Date(Date.now() + 300_000), responseActionId: null };
    t.commands.set(cmd.a, { ...base, id: cmd.a, deviceId: dev, status: 'accepted', finalDeadlineAt: new Date(Date.now() + 7_200_000), result: null });
    t.commands.set(cmd.b, { ...base, id: cmd.b, deviceId: dev, status: 'succeeded', finalDeadlineAt: null,
      result: { status: 'succeeded', output: { sha256: sha(bundleB), size_bytes: bundleB.length } } });
    t.commands.set(cmd.c, { ...base, id: cmd.c, deviceId: dev, status: 'succeeded', finalDeadlineAt: null,
      result: { status: 'succeeded', output: { sha256: 'ee'.repeat(32) } } });
    t.commands.set(cmd.other, { ...base, id: cmd.other, deviceId: 'DEV-FFFFFFFFFFFFFFFF', status: 'accepted',
      finalDeadlineAt: new Date(Date.now() + 7_200_000), result: null });
  };

  const server = createInteropServer(tls, async (req, res) => {
    const url = req.url ?? '';
    const reply = (status: number, obj: unknown, route = url) => {
      answered.push({ route, status });
      res.statusCode = status;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(obj));
    };
    const outcome = (o: UploadOutcome<unknown>, route: string) => reply(o.status, o.body, route);
    try {
      const input: SignatureInput = {
        method: req.method ?? '', pathWithQuery: url, rawBody: undefined,
        headerDevice: String(req.headers['x-securityiq-device'] ?? ''), headerPublicKey: String(req.headers['x-securityiq-publickey'] ?? ''),
        headerSignature: String(req.headers['x-securityiq-signature'] ?? ''),
      };
      // The guard's order: (device, key) → bounded raw body → signature over exactly those bytes.
      if (req.method !== 'GET') input.rawBody = await readBoundedBody(req, ARTEFACT_CHUNK_BYTES);
      const body = input.rawBody ?? Buffer.alloc(0);
      if (url === `${API}enrol`) {
        const json = JSON.parse(body.toString('utf8'));
        if (json.enrolment_token !== token) return reply(200, { accepted: false, message: 'bad token' });
        const pub = fromBase64(json.public_key)!;
        if (!verifyRequestSignature(input, pub.toString('hex')).ok || json.device_id !== deviceIdFromPublicKey(pub)) return reply(401, {});
        enrolledHex = pub.toString('hex');
        deviceId = json.device_id;
        registerCommands(deviceId);
        const cert = await ca.issue(parseAndVerifyCsr(fromBase64(json.csr)!).spki, json.device_id, tenant, new Date());
        return reply(200, { accepted: true, message: 'enrolled', tenant_id: tenant,
          client_certificate: Buffer.from(cert.chainPem).toString('base64'), command_public_key: cmdKey.toString('base64') });
      }
      if (!enrolledHex || input.headerDevice !== deviceId || !verifyRequestSignature(input, enrolledHex).ok) return reply(401, {}, 'auth');
      const device = { tenantId: tenant, deviceId };
      if (url.includes(`/artefact-uploads/${cmd.b}`) && !limiter.take(deviceId)) {
        limited++;
        res.setHeader('Retry-After', String(limiter.retryAfterSeconds(deviceId)));
        return reply(429, { title: 'Too many requests' }, 'rate');
      }
      if (url === `${API}session`) return setTimeout(() => reply(200, { messages: [], poll_after_seconds: 1 }, 'session'), 200);
      if (url === `${API}events`) return reply(200, { accepted: (JSON.parse(body.toString('utf8')).events ?? []).length, rejected: 0 }, 'events');
      let m = /^\/api\/v1\/agent-control\/artefact-uploads\/([^/?]+)\/chunks\/([^/?]+)$/.exec(url);
      if (m && req.method === 'POST') {
        const [, id, index] = m;
        (received[id] ??= []).push(Number(index));
        if (id === cmd.b && index === '2' && inject503) {
          inject503 = false;
          return reply(503, { reason: 'injected' }, 'chunk');
        }
        return outcome(await receiveChunk(t.repo(), store, device, { commandId: id, index, headers: req.headers as Record<string, unknown>, body }, opts), 'chunk');
      }
      m = /^\/api\/v1\/agent-control\/artefact-uploads\/([^/?]+)\/complete$/.exec(url);
      if (m && req.method === 'POST') {
        const hooks = newHooks();
        const o = await completeUpload(t.repo(), store, device, m[1], JSON.parse(body.toString('utf8')), opts, hooks);
        for (const h of hooks.afterCommit) await h();
        return outcome(o, 'complete');
      }
      m = /^\/api\/v1\/agent-control\/artefact-uploads\/([^/?]+)$/.exec(url);
      if (m && req.method === 'GET') return outcome(await uploadStatus(t.repo(), store, device, m[1]), 'status');
      return reply(404, {});
    } catch (err) {
      if (!res.headersSent) reply(500, { error: String(err) });
      else res.destroy();
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
  global.gc?.();
  const rssBefore = process.memoryUsage().rss;
  let rssPeak = rssBefore;
  const sampler = setInterval(() => { rssPeak = Math.max(rssPeak, process.memoryUsage().rss); }, 10);
  try {
    const log = await new Promise<string>((resolve, reject) => {
      execFile('go', ['test', '-count=1', '-v', '-run', '^TestArtefactUpload$', './internal/interop/'], {
        cwd: mod, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 600_000,
        env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_SERVER: url, INTEROP_CA: tls.caFile, INTEROP_TOKEN: token, INTEROP_UPLOAD_DIR: dir,
          INTEROP_CMD_A: cmd.a, INTEROP_CMD_B: cmd.b, INTEROP_CMD_C: cmd.c, INTEROP_CMD_OTHER: cmd.other },
      }, (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stdout}\n${stderr}`)) : resolve(stdout)));
    });
    if (!/--- PASS: TestArtefactUpload/.test(log)) throw new Error(log);
    for (const line of log.split('\n').filter((l) => /upload_test\.go:\d+:/.test(l))) console.log(`     go: ${line.replace(/^\s*upload_test\.go:\d+:\s*/, '')}`);
  } finally {
    clearInterval(sampler);
    server.close();
  }

  // ── What the server holds ──
  const refs = JSON.parse(readFileSync(join(dir, 'go-refs.json'), 'utf8')) as { a: string; b: string };
  for (const [name, bundle, id] of [['a', bundleA, cmd.a], ['b', bundleB, cmd.b]] as const) {
    const row = t.uploads.get(id)!;
    assert.equal(row.state, 'complete', `${name} complete`);
    assert.equal(row.artefactId, refs[name], `${name}: the agent got the server's artefact_ref`);
    const opened = (await store.openBundle(tenant, row.storageKey!))!;
    const parts: Buffer[] = [];
    for await (const c of opened.stream) parts.push(c as Buffer);
    assert.ok(Buffer.concat(parts).equals(bundle), `${name}: stored bundle equals what the agent sent`);
  }
  // Resume: the 503 on chunk 2 of B made the agent ask for `next` and continue; 0 and 1 were never re-sent.
  const rb = received[cmd.b];
  assert.deepEqual(rb.filter((i) => i < 2), [0, 1], `B chunks 0 and 1 sent once (${rb})`);
  assert.equal(rb.filter((i) => i === 2).length, 2, 'B chunk 2 sent again after the 503');
  assert.equal(new Set(rb).size, 7, 'B: 7 chunks');
  assert.ok(limited > 0, 'B was rate limited at least once');
  assert.equal(t.uploads.get(cmd.c)!.state, 'rejected', 'C rejected: final result sha256 mismatch');
  assert.ok(!t.uploads.has(cmd.other), 'no upload was created for another device\'s command');
  assert.ok(answered.some((a) => a.route === 'auth' && a.status === 401), 'a chunk signed over other bytes was refused');
  const uploaded = t.audits.filter((a) => a.action === 'agent.artefact_uploaded').map((a) => a.targetId).sort();
  assert.deepEqual(uploaded, [refs.a, refs.b].sort(), 'agent.artefact_uploaded audited once per upload');
  assert.ok(t.audits.some((a) => a.action === 'agent.artefact_upload_rejected' && a.targetId === cmd.c), 'rejection audited');
  const growthMb = (rssPeak - rssBefore) / (1024 * 1024);
  console.log(`     ts: stored ${bundleA.length + bundleB.length} bytes in ${3 + 7} chunks; server RSS peak growth ${growthMb.toFixed(1)} MB`);
  assert.ok(growthMb < 60, `server RSS grew ${growthMb.toFixed(1)} MB`);
  console.log(`     ts: answered ${limited} upload request(s) for B with 429 + Retry-After`);
  ok('go+ts: the REAL agent (agent.New + Run) uploaded a 7-chunk bundle through Runtime.UploadArtefact to the control plane\'s upload code; it honoured 429 Retry-After from the real token bucket, and after an injected 503 it resumed from `next` without re-sending held chunks; the stored bundle equals the original and matched the final result sha256');
  ok('go+ts: controlplane.Client (the agent\'s request signing over raw chunk bytes, the GET URI and the complete JSON) drove a 3-chunk upload: status 404 then {next,size,sha256,complete}, identical chunk 200, different bytes 409, complete, repeated complete → same artefact_ref, other sha 409');
  ok('go+ts: a chunk signed over other bytes is 401, another device\'s command 404, a final-result sha256 mismatch 409 (rejected, audited)');
}
