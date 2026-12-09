import { createHash } from 'crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { FilesystemArtefactUploadStore } from './artefact-upload-store';

const T1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const T2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const CMD = '11111111-1111-4111-8111-111111111111';
const ART = '33333333-3333-4333-8333-333333333333';

describe('FilesystemArtefactUploadStore', () => {
  let dir: string;
  let store: FilesystemArtefactUploadStore;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-ups-')); store = new FilesystemArtefactUploadStore(dir); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('stores chunks once: identical again is "identical", different bytes "conflict"; files are 0600', async () => {
    expect(await store.putChunk(T1, CMD, 0, Buffer.from('aaaa'))).toBe('stored');
    expect(await store.putChunk(T1, CMD, 0, Buffer.from('aaaa'))).toBe('identical');
    expect(await store.putChunk(T1, CMD, 0, Buffer.from('aaab'))).toBe('conflict');
    expect(readFileSync(join(dir, T1, 'incoming', CMD, '0.chunk')).toString()).toBe('aaaa');
    expect(statSync(join(dir, T1, 'incoming', CMD, '0.chunk')).mode & 0o777).toBe(0o600);
  });

  it('concurrent puts of different bytes at one index: exactly one is stored', async () => {
    const results = await Promise.all(Array.from({ length: 8 }, (_, i) => store.putChunk(T1, CMD, 1, Buffer.from(`v${i}`))));
    expect(results.filter((r) => r === 'stored')).toHaveLength(1);
    expect(results.filter((r) => r === 'conflict')).toHaveLength(7);
  });

  it('nextMissing is the first index not held', async () => {
    expect(await store.nextMissing(T1, CMD, 3)).toBe(0);
    await store.putChunk(T1, CMD, 0, Buffer.from('a'));
    await store.putChunk(T1, CMD, 2, Buffer.from('c'));
    expect(await store.nextMissing(T1, CMD, 3)).toBe(1);
    await store.putChunk(T1, CMD, 1, Buffer.from('b'));
    expect(await store.nextMissing(T1, CMD, 3)).toBe(3);
  });

  it('assembles in order with computed size and SHA-256; refuses a missing chunk and the cap; opens per tenant only', async () => {
    await store.putChunk(T1, CMD, 0, Buffer.from('hello '));
    await expect(store.assemble(T1, CMD, 2, ART, 100)).rejects.toThrow(/chunk 1 is missing/);
    await store.putChunk(T1, CMD, 1, Buffer.from('world'));
    await expect(store.assemble(T1, CMD, 2, ART, 8)).rejects.toThrow(/exceeds/);
    const a = await store.assemble(T1, CMD, 2, ART, 100);
    expect(a).toEqual({ size: 11, sha256: createHash('sha256').update('hello world').digest('hex'), storageKey: `fs:${T1}/${ART}` });
    const opened = await store.openBundle(T1, a.storageKey);
    expect(opened?.size).toBe(11);
    const parts: Buffer[] = [];
    for await (const c of opened!.stream) parts.push(c as Buffer);
    expect(Buffer.concat(parts).toString()).toBe('hello world');
    // Another tenant cannot open it, whatever key it presents.
    expect(await store.openBundle(T2, a.storageKey)).toBeNull();
    expect(await store.openBundle(T1, `fs:${T1}/../${T2}/${ART}`)).toBeNull();
    expect(await store.openBundle(T1, 'fs:../../etc/passwd')).toBeNull();
    await expect(store.assemble(T1, CMD, 2, ART, 100)).rejects.toThrow(/already exists/);
    await store.discardChunks(T1, CMD);
    expect(existsSync(join(dir, T1, 'incoming', CMD))).toBe(false);
    await store.deleteBundle(T1, a.storageKey);
    expect(await store.openBundle(T1, a.storageKey)).toBeNull();
    await store.deleteBundle(T1, a.storageKey); // idempotent
  });

  it('refuses ids that are not UUIDs (no path built from device input)', async () => {
    await expect(store.putChunk(T1, '../x', 0, Buffer.from('a'))).rejects.toThrow();
    await expect(store.putChunk('..', CMD, 0, Buffer.from('a'))).rejects.toThrow();
    await expect(store.putChunk(T1, CMD, -1, Buffer.from('a'))).rejects.toThrow();
    writeFileSync(join(dir, 'marker'), 'x');
    expect(new FilesystemArtefactUploadStore('').configured).toBe(false);
  });
});
