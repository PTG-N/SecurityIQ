import { createHash, randomBytes, randomUUID } from 'crypto';
import * as http from 'http';
import { AddressInfo } from 'net';
import { Readable } from 'stream';
import { loadAgentControlConfig } from '../agent-control.config';
import { completeUpload, newHooks, receiveChunk, uploadStatus } from './artefact-upload-flow';
import { MemoryUploadTenant } from './artefact-upload-memory';
import { AzureBlobClient, blockId, sharedKeySignature } from './azure-blob';
import { AzureBlobArtefactUploadStore, AzureBlobArtifactFiles } from './azure-blob-stores';
import { artifactToSign, prepareSoftwarePackage, softwarePackageAvailable } from './artifact-serving';
import { parseArtifactRef } from './artifact-ref';
import { createArtefactUploadStore, createArtifactFiles } from './storage-backend';
import { FilesystemArtefactUploadStore } from './artefact-upload-store';
import { ArtifactFiles } from './artifact-files';
import { ARTEFACT_BUNDLE_FORMAT, ARTEFACT_CHUNK_BYTES } from '../wire/artefact-upload';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const OTHER = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const DEV = 'DEV-0123456789ABCDEF';
const TOKEN = 'fake-entra-token';
const ACCOUNT = 'devstoreaccount1';
const KEY = randomBytes(32).toString('base64');
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

interface FakeBlob { data: Buffer; etag: string; metadata: Record<string, string> }

/**
 * A fake Azure Blob service: Put Block, Put Block List (with If-None-Match),
 * Get Blob (streamed in 64 KiB pieces, If-Match), Get Blob Properties,
 * Delete Blob, List Blobs (paged) and a managed-identity token endpoint
 * (App Service style). It checks the Bearer token or the Shared Key
 * signature on every storage call, and records what it saw.
 */
function fakeBlobServer() {
  const containers = new Map<string, Map<string, FakeBlob>>();
  const uncommitted = new Map<string, Map<string, Buffer>>();
  const log: Array<{ method: string; path: string; comp?: string; auth: string }> = [];
  const tokenRequests: URLSearchParams[] = [];
  let etagSeq = 0;
  let failNextGet = 0;
  let maxBody = 0;
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x');
    const parts: Buffer[] = [];
    for await (const c of req) parts.push(c as Buffer);
    const body = Buffer.concat(parts);
    maxBody = Math.max(maxBody, body.length);
    const fail = (status: number, code: string) => { res.writeHead(status, { 'x-ms-error-code': code }); res.end(`<Error><Code>${code}</Code></Error>`); };

    if (url.pathname === '/msi/token') {
      tokenRequests.push(url.searchParams);
      if (req.headers['x-identity-header'] !== 'id-header') return fail(401, 'NoIdentityHeader');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ access_token: TOKEN, expires_on: String(Math.floor(Date.now() / 1000) + 3600) }));
    }

    const auth = String(req.headers.authorization ?? '');
    const query: Record<string, string> = {};
    url.searchParams.forEach((v, k) => { query[k] = v; });
    log.push({ method: req.method ?? '', path: url.pathname, comp: query.comp, auth: auth.split(' ')[0] });
    if (!req.headers['x-ms-version'] || !req.headers['x-ms-date']) return fail(400, 'MissingRequiredHeader');
    if (auth.startsWith('Bearer ')) {
      if (auth !== `Bearer ${TOKEN}`) return fail(403, 'AuthenticationFailed');
    } else if (auth.startsWith('SharedKey ')) {
      const hdrs: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (k !== 'authorization' && typeof v === 'string') hdrs[k] = v;
      const expected = sharedKeySignature(Buffer.from(KEY, 'base64'), ACCOUNT, req.method ?? '', url.pathname, query, hdrs);
      if (auth !== `SharedKey ${ACCOUNT}:${expected}`) return fail(403, 'AuthenticationFailed');
    } else {
      return fail(401, 'NoAuthenticationInformation');
    }

    const [, container, ...nameParts] = url.pathname.split('/').map(decodeURIComponent);
    const name = nameParts.join('/');
    if (!containers.has(container)) containers.set(container, new Map());
    const blobs = containers.get(container) as Map<string, FakeBlob>;
    const key = `${container}/${name}`;

    if (req.method === 'GET' && query.restype === 'container' && query.comp === 'list') {
      const all = [...blobs.keys()].filter((n) => n.startsWith(query.prefix ?? '')).sort();
      const start = query.marker ? all.indexOf(query.marker) : 0;
      const max = Number(query.maxresults ?? 5000);
      const page = all.slice(start, start + max);
      const next = all[start + max] ?? '';
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      return res.end(`<?xml version="1.0"?><EnumerationResults><Blobs>${page.map((n) => `<Blob><Name>${n}</Name></Blob>`).join('')}</Blobs><NextMarker>${next}</NextMarker></EnumerationResults>`);
    }
    if (req.method === 'PUT' && query.comp === 'block') {
      if (Number(req.headers['content-length']) !== body.length) return fail(400, 'InvalidHeaderValue');
      if (!uncommitted.has(key)) uncommitted.set(key, new Map());
      (uncommitted.get(key) as Map<string, Buffer>).set(query.blockid, body);
      res.writeHead(201);
      return res.end();
    }
    if (req.method === 'PUT' && query.comp === 'blocklist') {
      if (req.headers['if-none-match'] === '*' && blobs.has(name)) return fail(409, 'BlobAlreadyExists');
      const ids = [...body.toString('utf8').matchAll(/<(?:Uncommitted|Latest)>([^<]*)<\//g)].map((m) => m[1]);
      const staged = uncommitted.get(key) ?? new Map<string, Buffer>();
      if (ids.some((id) => !staged.has(id))) return fail(400, 'InvalidBlockList');
      const metadata: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (k.startsWith('x-ms-meta-')) metadata[k.slice(10)] = String(v);
      const etag = `"0x${(++etagSeq).toString(16)}"`;
      blobs.set(name, { data: Buffer.concat(ids.map((id) => staged.get(id) as Buffer)), etag, metadata });
      uncommitted.delete(key);
      res.writeHead(201, { ETag: etag });
      return res.end();
    }
    const blob = blobs.get(name);
    if (req.method === 'HEAD') {
      if (!blob) { res.writeHead(404, { 'x-ms-error-code': 'BlobNotFound' }); return res.end(); }
      const h: Record<string, string> = { 'Content-Length': String(blob.data.length), ETag: blob.etag };
      for (const [k, v] of Object.entries(blob.metadata)) h[`x-ms-meta-${k}`] = v;
      res.writeHead(200, h);
      return res.end();
    }
    if (req.method === 'GET') {
      if (!blob) return fail(404, 'BlobNotFound');
      if (req.headers['if-match'] && req.headers['if-match'] !== blob.etag) return fail(412, 'ConditionNotMet');
      if (failNextGet > 0) { failNextGet--; return fail(500, 'InternalError'); }
      res.writeHead(200, { 'Content-Length': String(blob.data.length), ETag: blob.etag, 'Content-Type': 'application/octet-stream' });
      // Streamed in pieces, so a client that buffered would still pass but
      // the spec can watch the stream arrive.
      for (let i = 0; i < blob.data.length; i += 64 * 1024) {
        if (!res.write(blob.data.subarray(i, i + 64 * 1024))) await new Promise((r) => res.once('drain', r));
      }
      return res.end();
    }
    if (req.method === 'DELETE') {
      if (!blob) return fail(404, 'BlobNotFound');
      blobs.delete(name);
      res.writeHead(202);
      return res.end();
    }
    return fail(400, 'UnsupportedHttpVerb');
  });
  return {
    server, containers, log, tokenRequests,
    blobs: (c: string) => containers.get(c) ?? new Map<string, FakeBlob>(),
    failNextGet: (n: number) => { failNextGet = n; },
    maxBody: () => maxBody,
    /** Replace a blob's bytes behind the API's back (new ETag). */
    tamper: (c: string, n: string, data: Buffer) => { const b = containers.get(c)?.get(n); if (b) Object.assign(b, { data, etag: `"0x${(++etagSeq).toString(16)}"` }); },
    async listen(): Promise<string> {
      await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
      return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

const tokens = { getToken: async () => TOKEN };

describe('Azure Blob storage backend (fake Blob server)', () => {
  let fake: ReturnType<typeof fakeBlobServer>;
  let url: string;
  beforeEach(async () => { fake = fakeBlobServer(); url = await fake.listen(); });
  afterEach(async () => { await fake.close(); });

  const client = (container = 'uploads') => new AzureBlobClient({ accountUrl: url, container, auth: 'managed-identity', production: false, tokens });

  describe('client and configuration', () => {
    it('managed identity: an Entra token for https://storage.azure.com with the configured client id, cached', async () => {
      const saved = { e: process.env.IDENTITY_ENDPOINT, h: process.env.IDENTITY_HEADER };
      process.env.IDENTITY_ENDPOINT = `${url}/msi/token`;
      process.env.IDENTITY_HEADER = 'id-header';
      try {
        const c = new AzureBlobClient({ accountUrl: url, container: 'uploads', auth: 'managed-identity', clientId: '11111111-2222-3333-4444-555555555555', production: false });
        await c.putBlock('a/b', blockId('x'), Buffer.from('hello'));
        await c.putBlockList('a/b', [blockId('x')]);
        expect((await c.properties('a/b'))?.size).toBe(5);
        expect(fake.tokenRequests).toHaveLength(1);
        expect(fake.tokenRequests[0].get('resource')).toBe('https://storage.azure.com');
        expect(fake.tokenRequests[0].get('client_id')).toBe('11111111-2222-3333-4444-555555555555');
        expect(fake.log.every((l) => l.auth === 'Bearer')).toBe(true);
      } finally {
        if (saved.e === undefined) delete process.env.IDENTITY_ENDPOINT; else process.env.IDENTITY_ENDPOINT = saved.e;
        if (saved.h === undefined) delete process.env.IDENTITY_HEADER; else process.env.IDENTITY_HEADER = saved.h;
      }
    });

    it('a wrong token is refused by the service and surfaces as an error without the token or URL', async () => {
      const c = new AzureBlobClient({ accountUrl: url, container: 'uploads', auth: 'managed-identity', production: false, tokens: { getToken: async () => 'stolen' } });
      const err = await c.putBlock('a', blockId('x'), Buffer.from('x')).catch((e) => e);
      expect(err.status).toBe(403);
      expect(err.code).toBe('AuthenticationFailed');
      expect(String(err.message)).not.toMatch(/stolen|127\.0\.0\.1|\/uploads/);
    });

    it('shared key works for local testing (the fake checks the signature) and is refused in production', async () => {
      const c = new AzureBlobClient({ accountUrl: url, container: 'uploads', auth: 'shared-key', accountName: ACCOUNT, accountKey: KEY, production: false });
      await c.putBlock('k/1.chunk', blockId('a'), Buffer.from('abc'));
      await c.putBlockList('k/1.chunk', [blockId('a')], { createOnly: true, metadata: { sha256: sha(Buffer.from('abc')) } });
      expect((await c.read('k/1.chunk', 10))?.toString()).toBe('abc');
      expect(await c.list('k/')).toEqual(['k/1.chunk']);
      expect(fake.log.every((l) => l.auth === 'SharedKey')).toBe(true);
      const bad = new AzureBlobClient({ accountUrl: url, container: 'uploads', auth: 'shared-key', accountName: ACCOUNT, accountKey: randomBytes(32).toString('base64'), production: false });
      await expect(bad.properties('k/1.chunk')).rejects.toMatchObject({ status: 403 });
      expect(() => new AzureBlobClient({ accountUrl: 'https://a.blob.core.windows.net', container: 'uploads', auth: 'shared-key', accountName: ACCOUNT, accountKey: KEY, production: true }))
        .toThrow(/refused when NODE_ENV=production/);
    });

    it('config: local disk by default; azure-blob needs a URL; production refuses shared key, account keys and http', () => {
      const d = loadAgentControlConfig({});
      expect(d.storageBackend).toBe('filesystem');
      expect(createArtefactUploadStore(d)).toBeInstanceOf(FilesystemArtefactUploadStore);
      expect(createArtifactFiles(d)).toBeInstanceOf(ArtifactFiles);
      expect(() => loadAgentControlConfig({ AGENT_STORAGE_BACKEND: 'azure-blob' })).toThrow(/ACCOUNT_URL/);
      expect(() => loadAgentControlConfig({ AGENT_STORAGE_BACKEND: 's3' })).toThrow(/unknown AGENT_STORAGE_BACKEND/);
      const prod = { NODE_ENV: 'production', AGENT_STORAGE_BACKEND: 'azure-blob', AGENT_AZURE_BLOB_ACCOUNT_URL: 'https://acct.blob.core.windows.net' };
      expect(loadAgentControlConfig(prod).azureBlob).toMatchObject({ auth: 'managed-identity', uploadContainer: 'agent-artefact-uploads', artifactContainer: 'agent-artifacts' });
      expect(() => loadAgentControlConfig({ ...prod, AGENT_AZURE_BLOB_AUTH: 'shared-key' })).toThrow(/production/);
      expect(() => loadAgentControlConfig({ ...prod, AGENT_AZURE_BLOB_ACCOUNT_KEY: KEY })).toThrow(/production/);
      expect(() => loadAgentControlConfig({ ...prod, AGENT_AZURE_BLOB_ACCOUNT_URL: 'http://acct.blob.core.windows.net' })).toThrow(/https/);
      const blob = loadAgentControlConfig({ AGENT_STORAGE_BACKEND: 'azure-blob', AGENT_AZURE_BLOB_ACCOUNT_URL: url, AGENT_AZURE_BLOB_PREFIX: 'siq/' });
      expect(createArtefactUploadStore(blob, tokens)).toBeInstanceOf(AzureBlobArtefactUploadStore);
      expect(createArtifactFiles(blob, tokens)).toBeInstanceOf(AzureBlobArtifactFiles);
      expect(() => createArtefactUploadStore({ ...blob, azureBlob: { ...blob.azureBlob, prefix: '../x/' } }, tokens)).toThrow(/PREFIX/);
    });
  });

  describe('AzureBlobArtefactUploadStore', () => {
    const CMD = randomUUID();
    const store = () => new AzureBlobArtefactUploadStore(client('uploads'), 'siq/');

    it('chunks under the tenant prefix: stored, identical on retransmit, conflict on other bytes; racing writers', async () => {
      const s = store();
      const a = randomBytes(1000);
      await expect(s.putChunk(TENANT, CMD, 0, a)).resolves.toBe('stored');
      await expect(s.putChunk(TENANT, CMD, 0, a)).resolves.toBe('identical');
      await expect(s.putChunk(TENANT, CMD, 0, randomBytes(1000))).resolves.toBe('conflict');
      expect([...fake.blobs('uploads').keys()]).toEqual([`siq/tenants/${TENANT}/incoming/${CMD}/0.chunk`]);
      // Two writers with different bytes for one index: exactly one commit wins.
      const [x, y] = [randomBytes(500), randomBytes(500)];
      const results = await Promise.all([s.putChunk(TENANT, CMD, 1, x), s.putChunk(TENANT, CMD, 1, y)]);
      expect(results.sort()).toEqual(['conflict', 'stored']);
      await expect(s.putChunk(TENANT, '../etc', 0, a)).rejects.toThrow(/command/);
      await expect(s.putChunk('not-a-uuid', CMD, 0, a)).rejects.toThrow(/tenant/);
    });

    it('upload, resume, streamed download and delete through the real upload flow', async () => {
      const s = store();
      const t = new MemoryUploadTenant();
      const cmd = randomUUID();
      t.commands.set(cmd, { id: cmd, deviceId: DEV, type: 'COLLECT_ARTEFACT', status: 'accepted', issuedAt: new Date(),
        expiresAt: new Date(Date.now() + 300_000), finalDeadlineAt: new Date(Date.now() + 7_200_000), result: null, responseActionId: null });
      const device = { tenantId: TENANT, deviceId: DEV };
      const bundle = randomBytes(ARTEFACT_CHUNK_BYTES * 2 + 12345); // 3 chunks
      const chunks = [0, 1, 2].map((i) => bundle.subarray(i * ARTEFACT_CHUNK_BYTES, (i + 1) * ARTEFACT_CHUNK_BYTES));
      const opts = { maxBytes: 200 * 1024 * 1024, retentionDays: 30 };
      const send = (i: number) => receiveChunk(t.repo(), s, device, { commandId: cmd, index: String(i), body: chunks[i], headers: {
        'x-securityiq-upload-total-size': String(bundle.length), 'x-securityiq-upload-sha256': sha(bundle), 'x-securityiq-chunk-sha256': sha(chunks[i]) } }, opts);
      await expect(send(0)).resolves.toMatchObject({ status: 200 });
      await expect(send(2)).resolves.toMatchObject({ status: 200 });
      // Interrupted: status says resume at 1, and complete refuses until it arrives.
      await expect(uploadStatus(t.repo(), s, device, cmd)).resolves.toMatchObject({ status: 200, body: { next: 1, complete: false } });
      const complete = { chunks: 3, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT };
      await expect(completeUpload(t.repo(), s, device, cmd, complete, opts, newHooks())).resolves.toMatchObject({ status: 409 });
      await expect(send(1)).resolves.toMatchObject({ status: 200 });
      await expect(send(1)).resolves.toMatchObject({ status: 200 }); // retransmit: identical
      await expect(uploadStatus(t.repo(), s, device, cmd)).resolves.toMatchObject({ body: { next: 3 } });
      const hooks = newHooks();
      const done = await completeUpload(t.repo(), s, device, cmd, complete, opts, hooks);
      expect(done.status).toBe(200);
      for (const h of hooks.afterCommit) await h();
      const row = t.uploads.get(cmd) as any;
      expect(row.storageKey).toBe(`azblob:${TENANT}/${(done.body as any).artefact_ref}`);
      const names = [...fake.blobs('uploads').keys()];
      expect(names).toEqual([`siq/tenants/${TENANT}/bundles/${(done.body as any).artefact_ref}.bundle`]); // chunks discarded
      // The bundle was assembled one chunk at a time, never as one request body.
      expect(fake.maxBody()).toBeLessThanOrEqual(ARTEFACT_CHUNK_BYTES + 4096);

      // Streamed download: several pieces arrive, the bytes are the bundle.
      const opened = await s.openBundle(TENANT, row.storageKey);
      expect(opened?.size).toBe(bundle.length);
      let pieces = 0;
      const got: Buffer[] = [];
      for await (const c of opened!.stream) { pieces++; got.push(c as Buffer); }
      expect(pieces).toBeGreaterThan(10);
      expect(Buffer.concat(got).equals(bundle)).toBe(true);
      // Another tenant cannot open it, nor a forged key.
      expect(await s.openBundle(OTHER, row.storageKey)).toBeNull();
      expect(await s.openBundle(TENANT, `azblob:${TENANT}/../x`)).toBeNull();
      await expect(s.deleteBundle(OTHER, row.storageKey)).rejects.toThrow(/another tenant/);
      // Delete, twice (idempotent); then it is gone.
      await s.deleteBundle(TENANT, row.storageKey);
      await s.deleteBundle(TENANT, row.storageKey);
      expect(await s.openBundle(TENANT, row.storageKey)).toBeNull();
      expect(fake.blobs('uploads').size).toBe(0);
    });

    it('assemble refuses over the cap and with a missing chunk; the bundle is not committed', async () => {
      const s = store();
      const cmd = randomUUID();
      await s.putChunk(TENANT, cmd, 0, randomBytes(100));
      await s.putChunk(TENANT, cmd, 1, randomBytes(100));
      await expect(s.assemble(TENANT, cmd, 2, randomUUID(), 150)).rejects.toThrow(/exceeds 150/);
      await expect(s.assemble(TENANT, cmd, 3, randomUUID(), 1000)).rejects.toThrow(/chunk 2 is missing/);
      expect([...fake.blobs('uploads').keys()].some((n) => n.includes('/bundles/'))).toBe(false);
      const ok = await s.assemble(TENANT, cmd, 2, randomUUID(), 1000);
      expect(ok.size).toBe(200);
    });

    it('discardChunks pages through List Blobs and deletes every chunk of the upload only', async () => {
      const c = client('uploads');
      const s = new AzureBlobArtefactUploadStore(c, '');
      const cmd = randomUUID();
      const keep = randomUUID();
      for (let i = 0; i < 7; i++) await s.putChunk(TENANT, cmd, i, Buffer.from([i]));
      await s.putChunk(TENANT, keep, 0, Buffer.from('k'));
      (c as any).list = ((orig) => (prefix: string) => orig.call(c, prefix, 3))(c.list); // force paging
      await s.discardChunks(TENANT, cmd);
      expect([...fake.blobs('uploads').keys()]).toEqual([`tenants/${TENANT}/incoming/${keep}/0.chunk`]);
      await expect(s.nextMissing(TENANT, cmd, 7)).resolves.toBe(0);
    });

    it('a storage failure surfaces as an error (the flow answers 500 and the agent retries); no internals in it', async () => {
      const s = store();
      const cmd = randomUUID();
      await s.putChunk(TENANT, cmd, 0, randomBytes(10));
      fake.failNextGet(1);
      const err = await s.assemble(TENANT, cmd, 1, randomUUID(), 100).catch((e) => e);
      expect(err.status).toBe(500);
      expect(String(err.message)).not.toMatch(/tenants|127\.0\.0\.1|Bearer/);
      await expect(s.assemble(TENANT, cmd, 1, randomUUID(), 100)).resolves.toMatchObject({ size: 10 });
    });
  });

  describe('AzureBlobArtifactFiles (software packages)', () => {
    const files = (max?: number) => new AzureBlobArtifactFiles(client('artifacts'), { prefix: 'siq/', softwarePackageMaxBytes: max });
    const body = (size: number, seed = 7) => {
      let left = size;
      return Readable.from((function* () { while (left > 0) { const n = Math.min(left, 1024 * 1024); left -= n; yield Buffer.alloc(n, seed); } })());
    };
    const input = (extra: Record<string, unknown> = {}) => ({
      softwareId: 'acme-agent-1.2.3', platform: 'linux', arch: 'amd64', format: 'deb', product: { name: 'Acme Agent', version: '1.2.3' },
      body: body(20 * 1024 * 1024), ...extra,
    });

    it('publishes a streamed 20 MiB package in 8 MiB blocks, then serves it streamed, matching its manifest', async () => {
      const f = files();
      const published = await f.publishSoftwarePackage(input() as any);
      expect(published.manifest).toMatchObject({ id: 'acme-agent-1.2.3', size: 20 * 1024 * 1024, sha256: sha(Buffer.alloc(20 * 1024 * 1024, 7)) });
      expect(fake.maxBody()).toBeLessThanOrEqual(8 * 1024 * 1024 + 1024 * 1024);
      expect(fake.log.filter((l) => l.comp === 'block').length).toBe(4); // 3 package blocks + 1 manifest block
      expect([...fake.blobs('artifacts').keys()].sort()).toEqual([
        'siq/artifacts/ARTIFACT_KIND_SOFTWARE_MANIFEST/acme-agent-1.2.3/linux-amd64',
        'siq/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/acme-agent-1.2.3/linux-amd64',
      ]);
      const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'acme-agent-1.2.3', 'linux', 'amd64')!;
      const pkg = await prepareSoftwarePackage(f, ref);
      expect('opened' in pkg).toBe(true);
      const h = createHash('sha256');
      let n = 0;
      for await (const c of (pkg as any).opened.stream) { h.update(c); n += c.length; }
      expect(n).toBe(20 * 1024 * 1024);
      expect(h.digest('hex')).toBe(published.manifest.sha256);
      await expect(softwarePackageAvailable(f, 'acme-agent-1.2.3', 'linux')).resolves.toBe(true);
      // A tenant capped below the package size: not available to its devices.
      await expect(softwarePackageAvailable(f, 'acme-agent-1.2.3', 'linux', 10 * 1024 * 1024)).resolves.toBe(false);
      // The manifest is served signed over its signing bytes.
      const manRef = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'acme-agent-1.2.3', 'linux', 'amd64')!;
      const manBytes = await f.get(manRef);
      expect(manBytes?.equals(published.manifestBody)).toBe(true);
      expect('toSign' in await artifactToSign(f, manRef, manBytes!)).toBe(true);
    });

    it('a package replaced in storage after publishing is refused (digest recomputed for the new ETag)', async () => {
      const f = files();
      await f.publishSoftwarePackage(input({ body: body(3 * 1024 * 1024) }) as any);
      fake.tamper('artifacts', 'siq/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/acme-agent-1.2.3/linux-amd64', Buffer.alloc(3 * 1024 * 1024, 9));
      const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'acme-agent-1.2.3', 'linux', 'amd64')!;
      await expect(prepareSoftwarePackage(f, ref)).resolves.toMatchObject({ refused: expect.stringMatching(/does not match its manifest/) });
    });

    it('immutable (409), capped by the tenant (413, nothing committed), empty and short bodies refused', async () => {
      const f = files();
      await f.publishSoftwarePackage(input({ body: body(1024) }) as any);
      await expect(f.publishSoftwarePackage(input({ body: body(1024) }) as any)).rejects.toMatchObject({ status: 409 });
      await expect(f.publishSoftwarePackage(input({ softwareId: 'big-1', body: body(5 * 1024 * 1024), maxBytes: 4 * 1024 * 1024 }) as any))
        .rejects.toMatchObject({ status: 413 });
      await expect(f.publishSoftwarePackage(input({ softwareId: 'big-2', body: body(1024), declaredLength: 5 * 1024 * 1024, maxBytes: 4 * 1024 * 1024 }) as any))
        .rejects.toMatchObject({ status: 413 });
      // A tenant value can never raise the server cap.
      await expect(files(2 * 1024 * 1024).publishSoftwarePackage(input({ softwareId: 'big-3', body: body(3 * 1024 * 1024), maxBytes: 1024 ** 3 }) as any))
        .rejects.toMatchObject({ status: 413 });
      await expect(f.publishSoftwarePackage(input({ softwareId: 'empty-1', body: body(0) }) as any)).rejects.toMatchObject({ status: 400 });
      await expect(f.publishSoftwarePackage(input({ softwareId: 'short-1', body: body(10), declaredLength: 11 }) as any)).rejects.toMatchObject({ status: 400 });
      expect([...fake.blobs('artifacts').keys()].filter((n) => /big-|empty-|short-/.test(n))).toEqual([]);
    });
  });
});
