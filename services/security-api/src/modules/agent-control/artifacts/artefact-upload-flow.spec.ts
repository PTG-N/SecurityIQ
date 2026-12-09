import { createHash, randomBytes } from 'crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { completeUpload, newHooks, receiveChunk, uploadStatus } from './artefact-upload-flow';
import { MemoryUploadTenant } from './artefact-upload-memory';
import { FilesystemArtefactUploadStore } from './artefact-upload-store';
import { ARTEFACT_BUNDLE_FORMAT, ARTEFACT_CHUNK_BYTES } from '../wire/artefact-upload';
import type { UploadCommand } from '../wire/artefact-upload';

const MiB = 1024 * 1024;
const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const DEV = 'DEV-0123456789ABCDEF';
const OTHER = 'DEV-FFFFFFFFFFFFFFFF';
const CMD = '11111111-1111-4111-8111-111111111111';
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** The flow end to end over the in-memory repo and the real filesystem store. */
describe('artefact upload flow (WIRE.md "Artefact upload")', () => {
  let dir: string;
  let store: FilesystemArtefactUploadStore;
  let t: MemoryUploadTenant;
  const device = { tenantId: TENANT, deviceId: DEV };
  const opts = { maxBytes: 200 * MiB, retentionDays: 30, now: () => new Date('2026-12-09T11:00:00Z') };
  const bundle = randomBytes(2 * ARTEFACT_CHUNK_BYTES + 12345);
  const bundleSha = sha(bundle);
  const chunkOf = (i: number, b = bundle) => b.subarray(i * ARTEFACT_CHUNK_BYTES, Math.min(b.length, (i + 1) * ARTEFACT_CHUNK_BYTES));
  const headers = (chunk: Buffer, b = bundle, over: Record<string, string> = {}) => ({
    'x-securityiq-upload-total-size': String(b.length), 'x-securityiq-upload-sha256': sha(b), 'x-securityiq-chunk-sha256': sha(chunk), ...over,
  });
  const send = (i: number, over: { body?: Buffer; headers?: Record<string, string>; commandId?: string; dev?: typeof device; index?: string } = {}) => {
    const body = over.body ?? chunkOf(i);
    return receiveChunk(t.repo(), store, over.dev ?? device,
      { commandId: over.commandId ?? CMD, index: over.index ?? String(i), headers: over.headers ?? headers(body), body }, opts);
  };
  const completeBody = (over: Record<string, unknown> = {}) => ({ chunks: 3, size: bundle.length, sha256: bundleSha, format: ARTEFACT_BUNDLE_FORMAT, ...over });
  const complete = async (over: Record<string, unknown> = {}, dev = device) => {
    const hooks = newHooks();
    const out = await completeUpload(t.repo(), store, dev, CMD, completeBody(over), opts, hooks);
    for (const h of hooks.afterCommit) await h();
    return out;
  };
  const addCommand = (over: Partial<UploadCommand> = {}) => t.commands.set(over.id ?? CMD, {
    id: CMD, deviceId: DEV, type: 'COLLECT_ARTEFACT', status: 'accepted',
    issuedAt: new Date('2026-12-09T10:00:00Z'), expiresAt: new Date('2026-12-09T10:05:00Z'),
    finalDeadlineAt: new Date('2026-12-09T12:00:00Z'), result: null, responseActionId: 'ra-1', ...over,
  });

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'siq-upl-'));
    store = new FilesystemArtefactUploadStore(dir);
    t = new MemoryUploadTenant();
    t.now = opts.now;
    addCommand();
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('multi-chunk upload: 200 {received, next}, status, complete → artefact_ref, bundle stored, chunks gone, audited', async () => {
    expect(await uploadStatus(t.repo(), store, device, CMD)).toMatchObject({ status: 404 });
    expect(await send(0)).toEqual({ status: 200, body: { received: 0, next: 1 } });
    expect(await uploadStatus(t.repo(), store, device, CMD))
      .toEqual({ status: 200, body: { next: 1, size: bundle.length, sha256: bundleSha, complete: false } });
    expect(await send(2)).toEqual({ status: 200, body: { received: 2, next: 3 } });
    // `next` is the FIRST chunk the server does not hold.
    expect((await uploadStatus(t.repo(), store, device, CMD)).body).toMatchObject({ next: 1 });
    expect(await complete()).toMatchObject({ status: 409, body: { reason: expect.stringMatching(/Chunk 1/) } });
    expect(await send(1)).toEqual({ status: 200, body: { received: 1, next: 2 } });
    expect((await uploadStatus(t.repo(), store, device, CMD)).body).toMatchObject({ next: 3, complete: false });

    const out = await complete();
    expect(out.status).toBe(200);
    const ref = (out.body as { artefact_ref: string }).artefact_ref;
    expect(ref).toMatch(/^[0-9a-f-]{36}$/);
    const row = t.uploads.get(CMD)!;
    expect(row).toMatchObject({ state: 'complete', artefactId: ref, format: ARTEFACT_BUNDLE_FORMAT, size: bundle.length, sha256: bundleSha });
    expect(row.expiresAt!.getTime() - row.storedAt!.getTime()).toBe(30 * 86_400_000);
    expect(readFileSync(join(dir, TENANT, 'bundles', `${ref}.bundle`)).equals(bundle)).toBe(true);
    expect(readdirSync(join(dir, TENANT, 'incoming'))).toEqual([]);
    expect(t.audits).toEqual([expect.objectContaining({
      action: 'agent.artefact_uploaded', targetType: 'agent_artefact', targetId: ref,
      payload: expect.objectContaining({ deviceId: DEV, commandId: CMD, sha256: bundleSha, size: bundle.length, chunks: 3, responseActionId: 'ra-1' }),
    })]);
    expect(await uploadStatus(t.repo(), store, device, CMD))
      .toEqual({ status: 200, body: { next: 3, size: bundle.length, sha256: bundleSha, complete: true } });
    // Repeated complete with the same values: same ref. Different values: 409.
    expect(await complete()).toEqual({ status: 200, body: { artefact_ref: ref } });
    expect(await complete({ sha256: 'ab'.repeat(32) })).toMatchObject({ status: 409 });
    expect(await complete({ size: bundle.length - 1, chunks: 3 })).toMatchObject({ status: 409 });
    // Chunks after completion: 409.
    expect(await send(0)).toMatchObject({ status: 409 });
  });

  it('an identical chunk again is 200; different bytes at the same index are 409', async () => {
    expect(await send(0)).toMatchObject({ status: 200 });
    expect(await send(0)).toEqual({ status: 200, body: { received: 0, next: 1 } });
    const other = Buffer.from(chunkOf(0));
    other[5] ^= 0xff;
    // Headers of the same upload, chunk hash of the new bytes: passes every per-chunk check, then conflicts.
    expect(await send(0, { body: other, headers: headers(other) })).toMatchObject({ status: 409, body: { reason: expect.stringMatching(/different bytes/) } });
  });

  it('one upload per command: a chunk declaring another size or SHA-256 is 409', async () => {
    await send(0);
    const b2 = Buffer.concat([bundle, Buffer.from('x')]);
    expect(await send(0, { body: chunkOf(0, b2), headers: headers(chunkOf(0, b2), b2) })).toMatchObject({ status: 409 });
    const tweaked = headers(chunkOf(1), bundle, { 'x-securityiq-upload-sha256': 'ab'.repeat(32) });
    expect(await send(1, { headers: tweaked })).toMatchObject({ status: 409 });
  });

  it('ownership: another device, an unknown or malformed command id, another type are 404', async () => {
    expect(await send(0, { dev: { tenantId: TENANT, deviceId: OTHER } })).toMatchObject({ status: 404 });
    expect(await send(0, { commandId: '22222222-2222-4222-8222-222222222222' })).toMatchObject({ status: 404 });
    expect(await send(0, { commandId: 'not-a-uuid' })).toMatchObject({ status: 404 });
    expect(await uploadStatus(t.repo(), store, { tenantId: TENANT, deviceId: OTHER }, CMD)).toMatchObject({ status: 404 });
    addCommand({ type: 'SCAN_PATH' });
    expect(await send(0)).toMatchObject({ status: 404 });
    expect(t.uploads.size).toBe(0);
  });

  it('status: only accepted or succeeded commands take uploads', async () => {
    for (const status of ['queued', 'delivered', 'failed', 'expired']) {
      addCommand({ status });
      expect(await send(0)).toMatchObject({ status: 409 });
    }
    addCommand({ status: 'succeeded', result: { output: { sha256: bundleSha } } });
    expect(await send(0)).toMatchObject({ status: 200 });
  });

  it('size cap (configurable, default 200 MiB) is 413; index beyond the chunk count, wrong length or chunk hash are 400', async () => {
    const small = { ...opts, maxBytes: 5 * MiB };
    const c0 = chunkOf(0);
    expect(await receiveChunk(t.repo(), store, device, { commandId: CMD, index: '0', headers: headers(c0), body: c0 }, small))
      .toMatchObject({ status: 413 });
    expect(await send(3, { body: chunkOf(2), headers: headers(chunkOf(2)) })).toMatchObject({ status: 400 });
    expect(await send(0, { body: chunkOf(2), headers: headers(chunkOf(2)) })).toMatchObject({ status: 400 });
    expect(await send(0, { headers: headers(chunkOf(1)) })).toMatchObject({ status: 400 });
    expect(await send(0, { index: '00' })).toMatchObject({ status: 400 });
    expect(await send(0, { headers: { 'x-securityiq-upload-total-size': String(bundle.length) } })).toMatchObject({ status: 400 });
    expect(t.uploads.size).toBe(0);
  });

  it('chunk window: deadline + 15 min; after it 410, while complete still assembles chunks that arrived in time', async () => {
    await send(0);
    await send(1);
    await send(2);
    const late = { ...opts, now: () => new Date('2026-12-09T12:15:01Z') };
    expect(await receiveChunk(t.repo(), store, device, { commandId: CMD, index: '2', headers: headers(chunkOf(2)), body: chunkOf(2) }, late))
      .toMatchObject({ status: 410 });
    const hooks = newHooks();
    expect(await completeUpload(t.repo(), store, device, CMD, completeBody(), late, hooks)).toMatchObject({ status: 200 });
  });

  it('complete: size/sha256 must match the headers (409, audited, upload kept)', async () => {
    for (let i = 0; i < 3; i++) await send(i);
    const other = 'ab'.repeat(32);
    expect(await complete({ sha256: other })).toMatchObject({ status: 409 });
    expect(t.uploads.get(CMD)!.state).toBe('receiving');
    expect(t.audits[0]).toMatchObject({ action: 'agent.artefact_upload_rejected', payload: { final: false } });
    expect(await complete({ chunks: 2 })).toMatchObject({ status: 400 });
    expect(await complete({ format: 'other' })).toMatchObject({ status: 400 });
    expect(await complete()).toMatchObject({ status: 200 });
  });

  it('complete: the sha256 in the final result output must match (409, rejected, chunks discarded, audited)', async () => {
    for (let i = 0; i < 3; i++) await send(i);
    addCommand({ status: 'succeeded', result: { status: 'succeeded', output: { sha256: 'cd'.repeat(32), size_bytes: bundle.length } } });
    expect(await complete()).toMatchObject({ status: 409, body: { reason: expect.stringMatching(/final result/) } });
    expect(t.uploads.get(CMD)!.state).toBe('rejected');
    expect(t.audits[t.audits.length - 1]).toMatchObject({ action: 'agent.artefact_upload_rejected', payload: { reported: 'cd'.repeat(32), final: true } });
    expect(readdirSync(join(dir, TENANT, 'incoming'))).toEqual([]);
    expect(await send(0)).toMatchObject({ status: 409 });
    expect(await uploadStatus(t.repo(), store, device, CMD)).toMatchObject({ status: 409 });
  });

  it('complete: a matching final result sha256 is accepted and noted', async () => {
    for (let i = 0; i < 3; i++) await send(i);
    addCommand({ status: 'succeeded', result: { status: 'succeeded', output: { sha256: bundleSha.toUpperCase() } } });
    expect(await complete()).toMatchObject({ status: 200 });
    expect(t.audits[t.audits.length - 1]).toMatchObject({ action: 'agent.artefact_uploaded', payload: { matchedFinalResult: true } });
  });

  it('complete: chunks whose concatenation does not hash to the declared SHA-256 are rejected', async () => {
    // Each chunk is self-consistent (its own hash header), the whole is not the declared bundle.
    const wrong = Buffer.from(bundle);
    wrong[ARTEFACT_CHUNK_BYTES + 1] ^= 1;
    await send(0);
    await send(1, { body: chunkOf(1, wrong), headers: headers(chunkOf(1, wrong), bundle) });
    await send(2);
    const out = await complete();
    expect(out).toMatchObject({ status: 409, body: { reason: expect.stringMatching(/assembled/) } });
    expect(t.uploads.get(CMD)!.state).toBe('rejected');
    expect(readdirSync(join(dir, TENANT, 'bundles'))).toEqual([]);
  });

  it('refuses with 503 when no upload storage is configured', async () => {
    store = new FilesystemArtefactUploadStore('');
    expect(await send(0)).toMatchObject({ status: 503 });
    expect(await complete()).toMatchObject({ status: 503 });
  });

  it('a 1-byte bundle is one chunk', async () => {
    const one = Buffer.from('z');
    expect(await receiveChunk(t.repo(), store, device, { commandId: CMD, index: '0', headers: headers(one, one), body: one }, opts))
      .toEqual({ status: 200, body: { received: 0, next: 1 } });
    const hooks = newHooks();
    expect(await completeUpload(t.repo(), store, device, CMD, { chunks: 1, size: 1, sha256: sha(one), format: ARTEFACT_BUNDLE_FORMAT }, opts, hooks))
      .toMatchObject({ status: 200 });
  });
});
