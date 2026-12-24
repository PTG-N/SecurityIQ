import { createHash } from 'crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, truncateSync, writeFileSync } from 'fs';
import { createServer, get as httpGet } from 'http';
import type { AddressInfo } from 'net';
import { tmpdir } from 'os';
import { join } from 'path';
import { Readable } from 'stream';
import { loadAgentControlConfig } from '../agent-control.config';
import { manifestSigningBytes } from '../wire/software-manifest';
import { ArtifactFiles } from './artifact-files';
import { PUSHED_ARTIFACT_KINDS } from './artifact-ref';
import {
  ARTIFACT_KINDS, ARTIFACT_MAX_BYTES, FilesystemArtifactStore, PublishError, artifactToSign, parseArtifactRef,
  prepareSoftwarePackage, sendSoftwarePackage, softwarePackageAvailable,
} from './artifact-store';

const MiB = 1024 * 1024;
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const drain = async (r: Readable) => { const c: Buffer[] = []; for await (const x of r) c.push(x as Buffer); return Buffer.concat(c); };
const storeFor = (dir: string, env: Record<string, string> = {}) =>
  new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir, ...env }));

describe('artefact kinds', () => {
  it('include the software package kind (proto 6), capped at the agent default of 2 GB; other limits unchanged', () => {
    expect(ARTIFACT_KINDS).toContain('ARTIFACT_KIND_SOFTWARE_PACKAGE');
    expect(ARTIFACT_MAX_BYTES).toEqual({
      ARTIFACT_KIND_AGENT_BINARY: 200 * MiB, ARTIFACT_KIND_RULE_BUNDLE: 10 * MiB, ARTIFACT_KIND_YARA_SET: 50 * MiB,
      ARTIFACT_KIND_PATCH_CATALOGUE: 20 * MiB, ARTIFACT_KIND_QUERY_CATALOGUE: 5 * MiB,
      ARTIFACT_KIND_SOFTWARE_PACKAGE: 2 * 1024 * MiB, ARTIFACT_KIND_SOFTWARE_MANIFEST: 64 * 1024,
      ARTIFACT_KIND_HASH_SET: 50 * MiB, ARTIFACT_KIND_WEB_CATEGORIES: 50 * MiB,
      ARTIFACT_KIND_INDICATOR_SET: 48 * MiB, ARTIFACT_KIND_DETECTION_RULES: 4 * MiB,
    });
    expect(parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', '7zip.7zip-24.08', 'windows', 'amd64'))
      .toEqual({ kind: 'ARTIFACT_KIND_SOFTWARE_PACKAGE', version: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' });
  });

  it.each([
    ['ARTIFACT_KIND_SCRIPT', '1'],
    ['ARTIFACT_KIND_SOFTWARE_PACKAGE', '../x'],
    ['ARTIFACT_KIND_SOFTWARE_PACKAGE', 'a'.repeat(65)],
  ])('refuses %s %s', (kind, version) => {
    expect(parseArtifactRef(kind as string, version as string)).toBeNull();
  });
});

function repoFile(rel: string): string | null {
  let d = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(d, 'proto')) && existsSync(join(d, 'agent'))) return join(d, rel);
    d = join(d, '..');
  }
  return null;
}

describe('artefact kinds match the contracts', () => {
  const proto = repoFile('proto/securityiq/agent/v1/agent.proto');
  const update = repoFile('agent/securityiq-agent/internal/agent/update.go');
  const maybe = proto && update && existsSync(proto) && existsSync(update) ? it : it.skip;

  maybe('every proto ArtifactKind but UNSPECIFIED, incl. ARTIFACT_KIND_HASH_SET (8)', () => {
    const src = require('fs').readFileSync(proto as string, 'utf8');
    const names = [...src.matchAll(/^\s*(ARTIFACT_KIND_[A-Z_]+)\s*=\s*(\d+);/gm)].map((m: RegExpMatchArray) => m[1]).filter((n: string) => n !== 'ARTIFACT_KIND_UNSPECIFIED');
    expect(names).toContain('ARTIFACT_KIND_HASH_SET');
    expect([...ARTIFACT_KINDS].sort()).toEqual(names.sort());
  });

  maybe('the pushed kinds and their caps are exactly update.go artifactLimits', () => {
    const src: string = require('fs').readFileSync(update as string, 'utf8');
    const consts = new Map([...src.matchAll(/^\s*(kind[A-Za-z]+)\s*=\s*"([A-Z_]+)"/gm)].map((m) => [m[1], m[2]]));
    const block = /var artifactLimits = map\[string\]int64\{([\s\S]*?)\n\}/.exec(src)![1];
    const limits: Record<string, number> = {};
    for (const m of block.matchAll(/(kind[A-Za-z]+):\s*(\d+)\s*<<\s*(\d+)/g)) limits[consts.get(m[1]) as string] = Number(m[2]) * 2 ** Number(m[3]);
    expect([...PUSHED_ARTIFACT_KINDS].sort()).toEqual(Object.keys(limits).sort());
    for (const k of PUSHED_ARTIFACT_KINDS) expect([k, ARTIFACT_MAX_BYTES[k]]).toEqual([k, limits[k]]);
  });
});

describe('FilesystemArtifactStore', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-art-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const put = (kind: string, id: string, leaf: string, data: Buffer | string) => {
    mkdirSync(join(dir, kind, id), { recursive: true });
    writeFileSync(join(dir, kind, id, leaf), data);
    return join(dir, kind, id, leaf);
  };

  it('opens a software package for streaming with platform fallback; get() never loads package bytes', async () => {
    const store = storeFor(dir);
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any', 'msi bytes');
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!;
    expect(await store.get(ref)).toBeNull();
    const opened = (await store.open(ref))!;
    expect({ size: opened.size, sha256: opened.sha256 }).toEqual({ size: 9, sha256: sha('msi bytes') });
    expect((await drain(opened.stream)).toString()).toBe('msi bytes');
    expect(await store.stat(ref)).toMatchObject({ size: 9 });
    expect(await store.exists(ref)).toBe(true);
    expect(await store.exists(parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'linux', 'amd64')!)).toBe(false);
    // Small kinds are still read into memory.
    put('ARTIFACT_KIND_RULE_BUNDLE', '2', 'any-any', '{"rules":[]}');
    expect((await store.get(parseArtifactRef('ARTIFACT_KIND_RULE_BUNDLE', '2')!))?.toString()).toBe('{"rules":[]}');
  });

  it('refuses packages over the configured cap (sparse files, nothing real written)', async () => {
    const huge = put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'huge', 'any-any', '');
    truncateSync(huge, 2 * 1024 * MiB + 1);
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'huge')!;
    expect(await storeFor(dir).exists(ref)).toBe(false);
    expect(await storeFor(dir).open(ref)).toBeNull();
    // 150 MB: over a configured 100 MB cap, within the 2 GB default.
    truncateSync(huge, 150 * MiB);
    expect(await storeFor(dir, { AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(100 * MiB) }).exists(ref)).toBe(false);
    expect(await storeFor(dir).stat(ref)).toMatchObject({ size: 150 * MiB });
    expect(storeFor(dir, { AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(100 * MiB) }).maxBytes('ARTIFACT_KIND_SOFTWARE_PACKAGE')).toBe(100 * MiB);
    expect(storeFor(dir, { AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(100 * MiB) }).maxBytes('ARTIFACT_KIND_RULE_BUNDLE')).toBe(10 * MiB);
  });

  it('re-hashes a package replaced after its digest was cached', async () => {
    const store = storeFor(dir);
    const file = put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'any-any', 'version one');
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!;
    const a = (await store.open(ref))!;
    a.stream.destroy();
    expect(a.sha256).toBe(sha('version one'));
    rmSync(file);
    writeFileSync(file, 'version 2!!');
    const b = (await store.open(ref))!;
    expect(b.sha256).toBe(sha('version 2!!'));
    expect((await drain(b.stream)).toString()).toBe('version 2!!');
  });
});

describe('software manifest and package serving (decision 4, streamed)', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-sw-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const pkg = Buffer.from('msi package bytes');
  const put = (kind: string, id: string, leaf: string, data: Buffer | string) => {
    mkdirSync(join(dir, kind, id), { recursive: true });
    writeFileSync(join(dir, kind, id, leaf), data);
  };
  const manifest = (over: object = {}) => JSON.stringify({ id: 'vlc', platform: 'windows', format: 'msi',
    sha256: sha(pkg), size: pkg.length, product: { name: 'VLC' },
    uninstall: { msi_product_code: '{12345678-1234-1234-1234-123456789ABC}' }, ...over });

  it('signs a manifest over its signing bytes; serves a matching package unsigned; refuses a mismatched one', async () => {
    const store = storeFor(dir);
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows-any', manifest());
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any', pkg);
    const mref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows', 'amd64')!;
    const mbytes = (await store.get(mref))!;
    expect(await artifactToSign(store, mref, mbytes)).toEqual({ toSign: manifestSigningBytes(mbytes) });
    const pref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!;
    // Packages are never signed raw any more.
    expect(await artifactToSign(store, pref, pkg)).toMatchObject({ refused: expect.stringMatching(/streamed unsigned/) });
    const ok = await prepareSoftwarePackage(store, pref);
    if (!('opened' in ok)) throw new Error(ok.refused);
    expect(ok.opened.size).toBe(pkg.length);
    expect((await drain(ok.opened.stream)).equals(pkg)).toBe(true);
    expect(await softwarePackageAvailable(store, 'vlc', 'windows')).toBe(true);
    expect(await softwarePackageAvailable(store, 'vlc', 'linux')).toBe(false);

    // Same size, other bytes: the SHA-256 differs.
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any', Buffer.from('msi package bytez'));
    expect(await prepareSoftwarePackage(store, pref)).toMatchObject({ refused: expect.stringMatching(/does not match/) });
    // Other size: refused, and the issue-time stat check sees it too.
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any', Buffer.from('longer msi package bytes'));
    expect(await prepareSoftwarePackage(store, pref)).toMatchObject({ refused: expect.stringMatching(/does not match/) });
    expect(await softwarePackageAvailable(store, 'vlc', 'windows')).toBe(false);

    // Other kinds: signed over the SR-07 artefact signing bytes, never raw.
    const rref = parseArtifactRef('ARTIFACT_KIND_RULE_BUNDLE', '2')!;
    const sha = (b: string) => require('crypto').createHash('sha256').update(b).digest('hex');
    expect(await artifactToSign(store, rref, Buffer.from('x'))).toEqual({
      toSign: Buffer.from(`22:securityiq-artifact-v1\n25:ARTIFACT_KIND_RULE_BUNDLE\n1:2\n0:\n0:\n64:${sha('x')}\n`) });
    const yref = parseArtifactRef('ARTIFACT_KIND_YARA_SET', '3', 'windows', 'arm64')!;
    expect(await artifactToSign(store, yref, Buffer.from('rule y {}'))).toEqual({
      toSign: Buffer.from(`22:securityiq-artifact-v1\n22:ARTIFACT_KIND_YARA_SET\n1:3\n7:windows\n5:arm64\n64:${sha('rule y {}')}\n`) });
  });

  it('refuses an invalid manifest, a package without a manifest, a manifest for another platform, and one over the cap', async () => {
    const store = storeFor(dir);
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'orphan', 'any-any', pkg);
    const oref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'orphan', 'windows', 'amd64')!;
    expect(await prepareSoftwarePackage(store, oref)).toMatchObject({ refused: expect.stringMatching(/without a manifest/) });
    expect(await softwarePackageAvailable(store, 'orphan', 'windows')).toBe(false);

    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'any-any', manifest({ uninstall: {} }));
    const mref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows', 'amd64')!;
    expect(await artifactToSign(store, mref, (await store.get(mref))!)).toMatchObject({ refused: expect.stringMatching(/msi_product_code/) });

    const lref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'linux', 'amd64')!;
    expect(await artifactToSign(store, lref, Buffer.from(manifest()))).toMatchObject({ refused: expect.stringMatching(/platform 'windows'/) });

    const capped = storeFor(dir, { AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(100 * MiB) });
    expect(await artifactToSign(capped, mref, Buffer.from(manifest({ size: 150 * MiB })))).toMatchObject({ refused: expect.stringMatching(/size must be/) });
    expect(await artifactToSign(store, mref, Buffer.from(manifest({ size: 150 * MiB })))).toEqual({ toSign: manifestSigningBytes(Buffer.from(manifest({ size: 150 * MiB }))) });
    expect(ARTIFACT_MAX_BYTES.ARTIFACT_KIND_SOFTWARE_MANIFEST).toBe(64 * 1024);
  });

  it('streams a 150 MB package (sparse) with Content-Length, no signature header, and flat memory', async () => {
    const size = 150 * MiB;
    mkdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'big'), { recursive: true });
    const file = join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'big', 'linux-any');
    writeFileSync(file, '');
    truncateSync(file, size);
    const zeros = createHash('sha256');
    const block = Buffer.alloc(MiB);
    for (let i = 0; i < size / MiB; i++) zeros.update(block);
    const digest = zeros.digest('hex');
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'big', 'linux-any', JSON.stringify({
      id: 'big', platform: 'linux', format: 'deb', sha256: digest, size, product: { name: 'Big' }, uninstall: {} }));
    const store = storeFor(dir);
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'big', 'linux', 'amd64')!;
    const server = createServer(async (_req, res) => {
      const p = await prepareSoftwarePackage(store, ref);
      if ('refused' in p) { res.statusCode = 404; res.end(p.refused); return; }
      await sendSoftwarePackage(res, p.opened);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    try {
      if (global.gc) global.gc();
      const rssBefore = process.memoryUsage().rss;
      let peak = rssBefore;
      const sampler = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 5);
      const got = await new Promise<{ status: number; headers: any; n: number; sha: string }>((resolve, reject) => {
        httpGet({ host: '127.0.0.1', port: (server.address() as AddressInfo).port, path: '/' }, (res) => {
          const h = createHash('sha256');
          let n = 0;
          res.on('data', (c: Buffer) => { n += c.length; h.update(c); });
          res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, n, sha: h.digest('hex') }));
          res.on('error', reject);
        }).on('error', reject);
      });
      clearInterval(sampler);
      expect(got.status).toBe(200);
      expect(got.headers['content-length']).toBe(String(size));
      expect(got.headers['content-type']).toBe('application/octet-stream');
      expect(got.headers['x-securityiq-artifact-signature']).toBeUndefined();
      expect(got.n).toBe(size);
      expect(got.sha).toBe(digest);
      // Client and server share this process: neither held the package.
      expect(peak - rssBefore).toBeLessThan(64 * MiB);
    } finally {
      server.close();
    }
  });
});

describe('software package upload (streamed; manifest from computed values)', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-up-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const chunks = (total: number, chunk = MiB) => Readable.from((function* () {
    for (let sent = 0; sent < total; sent += chunk) yield Buffer.alloc(Math.min(chunk, total - sent), sent % 251);
  })());
  const msi = { platform: 'windows', arch: 'amd64', format: 'msi', product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' },
    msiProductCode: '{23170F69-40C1-2702-2408-000001000000}' };

  it('computes sha256 and size while writing, generates the manifest, and the package is then served', async () => {
    const files = new ArtifactFiles(dir);
    const body = Buffer.concat([Buffer.alloc(3 * MiB, 7), Buffer.from('tail')]);
    const out = await files.publishSoftwarePackage({ softwareId: '7zip.7zip-24.08', ...msi, body: Readable.from([body.subarray(0, MiB), body.subarray(MiB)]), declaredLength: body.length });
    expect(out.manifest).toEqual({
      id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64', format: 'msi', sha256: sha(body), size: body.length,
      product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' },
      uninstall: { msi_product_code: '{23170F69-40C1-2702-2408-000001000000}' },
    });
    expect(JSON.parse(out.manifestBody.toString())).toEqual(out.manifest);
    expect(readdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', '7zip.7zip-24.08'))).toEqual(['windows-amd64']);
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', '7zip.7zip-24.08', 'windows', 'amd64')!;
    const p = await prepareSoftwarePackage(files, ref);
    if (!('opened' in p)) throw new Error(p.refused);
    expect((await drain(p.opened.stream)).equals(body)).toBe(true);
    const mref = { ...ref, kind: 'ARTIFACT_KIND_SOFTWARE_MANIFEST' as const };
    expect(await artifactToSign(files, mref, (await files.get(mref))!)).toEqual({ toSign: manifestSigningBytes(out.manifestBody) });
    expect(await softwarePackageAvailable(files, '7zip.7zip-24.08', 'windows')).toBe(true);
    // An arch-neutral upload: the manifest names no arch.
    const deb = await files.publishSoftwarePackage({ softwareId: 'jq', platform: 'linux', format: 'deb', product: { name: 'jq' }, body: chunks(10) });
    expect(deb.manifest).toEqual({ id: 'jq', platform: 'linux', format: 'deb', sha256: deb.manifest.sha256, size: 10, product: { name: 'jq' }, uninstall: {} });
    expect(deb.leaf).toBe('linux-any');
  });

  it('is immutable: a second upload for the same id/platform/arch is refused (409)', async () => {
    const files = new ArtifactFiles(dir);
    await files.publishSoftwarePackage({ softwareId: 'vlc', ...msi, body: chunks(100) });
    await expect(files.publishSoftwarePackage({ softwareId: 'vlc', ...msi, body: chunks(200) })).rejects.toMatchObject({ status: 409 });
    expect((await files.stat(parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!))?.size).toBe(100);
  });

  it('enforces the configurable cap: by Content-Length before reading, and while streaming, leaving nothing behind', async () => {
    const files = new ArtifactFiles(dir, { softwarePackageMaxBytes: 4 * MiB });
    let pulled = 0;
    const counted = Readable.from((function* () { for (;;) { pulled++; yield Buffer.alloc(MiB); } })());
    await expect(files.publishSoftwarePackage({ softwareId: 'big', ...msi, body: counted, declaredLength: 4 * MiB + 1 }))
      .rejects.toMatchObject({ status: 413 });
    expect(pulled).toBe(0);
    counted.destroy();
    await expect(files.publishSoftwarePackage({ softwareId: 'big', ...msi, body: chunks(5 * MiB) })).rejects.toMatchObject({ status: 413 });
    expect(readdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'big'))).toEqual([]);
    expect(readdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_MANIFEST', 'big'))).toEqual([]);
    // Exactly at the cap is fine.
    await expect(files.publishSoftwarePackage({ softwareId: 'big', ...msi, body: chunks(4 * MiB) })).resolves.toMatchObject({ manifest: { size: 4 * MiB } });
  });

  it.each([
    ['an MSI without a product code', { msiProductCode: undefined }, /msi_product_code/],
    ['an unknown format', { format: 'exe' }, /format must be/],
    ['platform any', { platform: 'any' }, /platform/],
    ['an upper-case id', { softwareId: 'VLC' }, /id must be a catalogue id/],
    ['a path in the id', { softwareId: '../etc' }, /invalid/],
    ['no product name', { product: { name: '' } }, /product\.name/],
  ])('refuses %s before reading the body (400)', async (_n, over, re) => {
    const files = new ArtifactFiles(dir);
    let pulled = 0;
    const body = Readable.from((function* () { pulled++; yield Buffer.from('x'); })());
    const err = await files.publishSoftwarePackage({ softwareId: 'vlc', ...msi, ...(over as object), body } as any).catch((e) => e);
    expect(err).toBeInstanceOf(PublishError);
    expect(err.status).toBe(400);
    expect(err.message).toMatch(re as RegExp);
    expect(pulled).toBe(0);
    expect(existsSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows-amd64'))).toBe(false);
  });

  it('refuses an empty body and a body shorter than its Content-Length; fails closed with no store', async () => {
    const files = new ArtifactFiles(dir);
    await expect(files.publishSoftwarePackage({ softwareId: 'vlc', ...msi, body: chunks(0) })).rejects.toMatchObject({ status: 400 });
    await expect(files.publishSoftwarePackage({ softwareId: 'vlc', ...msi, body: chunks(10), declaredLength: 11 })).rejects.toMatchObject({ status: 400 });
    expect(readdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc'))).toEqual([]);
    await expect(new ArtifactFiles('').publishSoftwarePackage({ softwareId: 'vlc', ...msi, body: chunks(10) })).rejects.toMatchObject({ status: 503 });
  });
});
