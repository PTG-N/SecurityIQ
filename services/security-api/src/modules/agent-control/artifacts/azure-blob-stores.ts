/**
 * Azure Blob implementations of the two agent-control storage interfaces,
 * chosen with AGENT_STORAGE_BACKEND=azure-blob (local disk stays the default).
 *
 * 1. AzureBlobArtefactUploadStore (ArtefactUploadStore): bundles agents upload.
 *    Per tenant, under `<prefix>tenants/<tenant>/`:
 *      incoming/<command>/<index>.chunk   one blob per received chunk
 *      bundles/<artefact>.bundle          the assembled bundle
 *    - putChunk commits a chunk create-only (Put Block + Put Block List with
 *      If-None-Match: *), with its SHA-256 as metadata: a retransmitted
 *      identical chunk is 'identical', different bytes 'conflict' (the same
 *      rule as the filesystem store's no-clobber link). Racing writers of one
 *      index: exactly one commit wins.
 *    - assemble streams chunk blobs one at a time (each at most one 4 MiB
 *      chunk in memory) through SHA-256 and a byte cap into blocks of the
 *      bundle blob, then commits it create-only. The bundle is never in
 *      memory.
 *    - storage key `azblob:<tenant>/<artefact>`: opened or deleted only for
 *      the same tenant, like the filesystem store's `fs:` keys.
 *    The retention sweep (AgentArtefactUploadService.sweepTenant) works
 *    unchanged: it calls discardChunks (List Blobs under the upload prefix,
 *    Delete each) and deleteBundle (Delete Blob).
 *
 * 2. AzureBlobArtifactFiles (ArtifactSource + publish): release-approved
 *    artefacts and software packages, `<prefix>artifacts/<KIND>/<version>/<leaf>`
 *    with the same `<platform>-<arch>`, `<platform>-any`, `any-any` fallback.
 *    This store is shared by every tenant by design (the filesystem store is
 *    too); who may publish is AGENT_SOFTWARE_PUBLISH_TENANTS.
 *    - open() serves a package with the size and SHA-256 of exactly the blob
 *      version it streams: the digest is computed by streaming that version
 *      once (cached by ETag; publishing primes the cache) and the download
 *      is a Get Blob with If-Match on that ETag, so a blob replaced
 *      meanwhile is not served (412 → refused). Blob metadata is not trusted
 *      for the digest.
 *    - publishSoftwarePackage streams the request body into 8 MiB blocks
 *      (Put Block each) through SHA-256 and the byte cap, commits the package
 *      create-only, then the generated manifest create-only; a manifest
 *      never names a missing package.
 *
 * Dependency-free (Node standard library only).
 */
import { createHash, randomUUID } from 'node:crypto';
import { Readable } from 'node:stream';
import { ARTIFACT_MAX_BYTES, SOFTWARE_MANIFEST_KIND, SOFTWARE_PACKAGE_KIND, tenantPrefix } from './artifact-ref';
import type { ArtifactKind, ArtifactRef } from './artifact-ref';
import { ArtefactUploadStore, UploadStoreError } from './artefact-upload-store';
import type { AssembledBundle, ChunkPut, OpenedBundle } from './artefact-upload-store';
import { PublishError, artefactTooLarge, finalManifest, planSoftwarePublish, publishFailed, tooLarge } from './artifact-files';
import type { OpenedArtifact, PublishArtifactInput, PublishSoftwareInput, PublishedArtifact, PublishedSoftware } from './artifact-files';
import { AzureBlobClient, BLOB_STAGE_BYTES, blobExists, blockId, sha256Hex } from './azure-blob';
import { DEFAULT_MAX_PACKAGE_BYTES } from '../wire/software-manifest';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PREFIX_RE = /^(?:[0-9A-Za-z_-]{1,64}\/){0,8}$/;
export const AZBLOB_KEY_PREFIX = 'azblob:';
/** Largest chunk blob read back while assembling (one agent chunk is 4 MiB). */
const CHUNK_READ_MAX = 4 * 1024 * 1024;

export function checkBlobPrefix(prefix: string): string {
  if (!PREFIX_RE.test(prefix)) throw new Error(`AGENT_AZURE_BLOB_PREFIX '${prefix}' must be empty or path segments ending in '/'`);
  return prefix;
}

// ── 1. Agent artefact uploads ────────────────────────────────────────────────

export class AzureBlobArtefactUploadStore extends ArtefactUploadStore {
  readonly configured = true;
  private readonly blobs: AzureBlobClient;
  private readonly prefix: string;

  constructor(blobs: AzureBlobClient, prefix = '') {
    super();
    this.blobs = blobs;
    this.prefix = checkBlobPrefix(prefix);
  }

  /** `<prefix>tenants/<tenant>/` — every blob of a tenant lives under it. */
  tenantPrefix(tenantId: string): string {
    if (!UUID_RE.test(tenantId)) throw new UploadStoreError('invalid tenant id');
    return `${this.prefix}tenants/${tenantId.toLowerCase()}/`;
  }

  private incoming(tenantId: string, commandId: string): string {
    if (!UUID_RE.test(commandId)) throw new UploadStoreError('invalid command id');
    return `${this.tenantPrefix(tenantId)}incoming/${commandId.toLowerCase()}/`;
  }

  private chunkName(tenantId: string, commandId: string, index: number): string {
    if (!Number.isSafeInteger(index) || index < 0) throw new UploadStoreError('invalid chunk index');
    return `${this.incoming(tenantId, commandId)}${index}.chunk`;
  }

  /** storage key `azblob:<tenant>/<artefact>` → blob name, only for the same tenant. */
  private bundleName(tenantId: string, storageKey: string): string {
    if (!storageKey.startsWith(AZBLOB_KEY_PREFIX)) throw new UploadStoreError('not an Azure Blob storage key');
    const [keyTenant, artefactId, ...rest] = storageKey.slice(AZBLOB_KEY_PREFIX.length).split('/');
    if (rest.length || !UUID_RE.test(keyTenant ?? '') || !UUID_RE.test(artefactId ?? '')) throw new UploadStoreError('malformed storage key');
    if (keyTenant.toLowerCase() !== tenantId.toLowerCase()) throw new UploadStoreError('storage key belongs to another tenant');
    return `${this.tenantPrefix(tenantId)}bundles/${artefactId.toLowerCase()}.bundle`;
  }

  async putChunk(tenantId: string, commandId: string, index: number, bytes: Buffer): Promise<ChunkPut> {
    const name = this.chunkName(tenantId, commandId, index);
    const sha256 = sha256Hex(bytes);
    const held = await this.compare(name, sha256, bytes);
    if (held) return held;
    const id = blockId(sha256);
    await this.blobs.putBlock(name, id, bytes);
    try {
      await this.blobs.putBlockList(name, [id], { createOnly: true, metadata: { sha256 } });
      return 'stored';
    } catch (err) {
      if (!blobExists(err)) throw err;
      // Another request committed this index first: same rule as above.
      return (await this.compare(name, sha256, bytes)) ?? 'conflict';
    }
  }

  /** 'identical' / 'conflict' when a chunk blob is there, null when it is not. */
  private async compare(name: string, sha256: string, bytes: Buffer): Promise<ChunkPut | null> {
    const props = await this.blobs.properties(name);
    if (!props) return null;
    if (props.size !== bytes.length) return 'conflict';
    if (props.metadata.sha256 === sha256) return 'identical';
    // Metadata missing or different: decide on the bytes themselves.
    const held = await this.blobs.read(name, CHUNK_READ_MAX);
    return held && held.equals(bytes) ? 'identical' : 'conflict';
  }

  async nextMissing(tenantId: string, commandId: string, count: number): Promise<number> {
    for (let i = 0; i < count; i++) {
      if (!(await this.blobs.properties(this.chunkName(tenantId, commandId, i)))) return i;
    }
    return count;
  }

  async assemble(tenantId: string, commandId: string, count: number, artefactId: string, maxBytes: number): Promise<AssembledBundle> {
    if (!UUID_RE.test(artefactId)) throw new UploadStoreError('invalid artefact id');
    const storageKey = `${AZBLOB_KEY_PREFIX}${tenantId.toLowerCase()}/${artefactId.toLowerCase()}`;
    const dest = this.bundleName(tenantId, storageKey);
    if (await this.blobs.properties(dest)) throw new UploadStoreError('bundle already exists');
    const h = createHash('sha256');
    let size = 0;
    const ids: string[] = [];
    for (let i = 0; i < count; i++) {
      const chunk = await this.blobs.read(this.chunkName(tenantId, commandId, i), Math.min(CHUNK_READ_MAX, maxBytes - size + 1));
      if (!chunk) {
        // Missing, or bigger than what is left under the cap.
        if (await this.blobs.properties(this.chunkName(tenantId, commandId, i))) throw new UploadStoreError(`bundle exceeds ${maxBytes} bytes`);
        throw new UploadStoreError(`chunk ${i} is missing`);
      }
      size += chunk.length;
      if (size > maxBytes) throw new UploadStoreError(`bundle exceeds ${maxBytes} bytes`);
      h.update(chunk);
      const id = blockId(`b${String(i).padStart(8, '0')}`);
      await this.blobs.putBlock(dest, id, chunk);
      ids.push(id);
    }
    const sha256 = h.digest('hex');
    try {
      await this.blobs.putBlockList(dest, ids, { createOnly: true, metadata: { sha256, tenant: tenantId.toLowerCase(), command: commandId.toLowerCase() } });
    } catch (err) {
      if (blobExists(err)) throw new UploadStoreError('bundle already exists');
      throw err;
    }
    return { size, sha256, storageKey };
  }

  async openBundle(tenantId: string, storageKey: string): Promise<OpenedBundle | null> {
    let name: string;
    try {
      name = this.bundleName(tenantId, storageKey);
    } catch {
      return null;
    }
    const opened = await this.blobs.open(name);
    return opened ? { stream: opened.stream, size: opened.size } : null;
  }

  async discardChunks(tenantId: string, commandId: string): Promise<void> {
    for (const name of await this.blobs.list(this.incoming(tenantId, commandId))) await this.blobs.delete(name);
  }

  async deleteBundle(tenantId: string, storageKey: string): Promise<void> {
    await this.blobs.delete(this.bundleName(tenantId, storageKey));
  }
}

// ── 2. Release artefacts and software packages ───────────────────────────────

const DIGEST_CACHE_MAX = 1024;

export class AzureBlobArtifactFiles {
  readonly softwarePackageMaxBytes: number;
  private readonly blobs: AzureBlobClient;
  private readonly prefix: string;
  private readonly digests = new Map<string, { etag: string; sha256: Promise<string> }>();

  constructor(blobs: AzureBlobClient, opts: { prefix?: string; softwarePackageMaxBytes?: number } = {}) {
    this.blobs = blobs;
    this.prefix = checkBlobPrefix(opts.prefix ?? '');
    this.softwarePackageMaxBytes = opts.softwarePackageMaxBytes ?? DEFAULT_MAX_PACKAGE_BYTES;
  }

  maxBytes(kind: ArtifactKind): number {
    return kind === SOFTWARE_PACKAGE_KIND ? this.softwarePackageMaxBytes : ARTIFACT_MAX_BYTES[kind];
  }

  /** `<prefix>artifacts/<KIND>/<version>/<leaf>`; parts come from parseArtifactRef's closed sets. */
  blobName(kind: string, version: string, leaf: string): string {
    return `${this.prefix}artifacts/${kind}/${version}/${leaf}`;
  }

  private candidates(ref: ArtifactRef): string[] {
    // A registry release lives under `tenants/<uuid>/` (artifact-ref.ts).
    const scope = tenantPrefix(ref);
    if (scope === null) return [];
    return [`${ref.platform}-${ref.arch}`, `${ref.platform}-any`, 'any-any'].map((leaf) => this.blobName(scope + ref.kind, ref.version, leaf));
  }

  /** A pushed-artefact release: staged blocks, create-only commit (409 if present). */
  async publishArtifact(input: PublishArtifactInput): Promise<PublishedArtifact> {
    const name = this.candidates(input.ref)[0];
    if (!name || input.ref.tenant === undefined) throw new PublishError(400, 'Invalid artefact reference.');
    const max = this.maxBytes(input.ref.kind);
    if (input.declaredLength !== undefined && input.declaredLength > max) throw artefactTooLarge(max);
    const conflict = () => new PublishError(409, `${input.ref.kind} ${input.ref.version} (${input.ref.platform}-${input.ref.arch}) is already stored.`);
    if (await this.blobs.properties(name)) throw conflict();
    try {
      const h = createHash('sha256');
      let size = 0;
      const ids: string[] = [];
      const attempt = randomUUID().replace(/-/g, '').slice(0, 16);
      let pending: Buffer[] = [];
      let pendingBytes = 0;
      const stage = async () => {
        if (pendingBytes === 0) return;
        const block = Buffer.concat(pending, pendingBytes);
        pending = [];
        pendingBytes = 0;
        const id = blockId(`${attempt}-${String(ids.length).padStart(8, '0')}`);
        await this.blobs.putBlock(name, id, block);
        ids.push(id);
      };
      const source = input.body instanceof Readable ? input.body : Readable.from(input.body);
      for await (const c of source) {
        const chunk = typeof c === 'string' ? Buffer.from(c) : (c as Buffer);
        size += chunk.length;
        if (size > max) {
          (source as Readable).destroy?.();
          throw artefactTooLarge(max);
        }
        h.update(chunk);
        pending.push(chunk);
        pendingBytes += chunk.length;
        if (pendingBytes >= BLOB_STAGE_BYTES) await stage();
      }
      await stage();
      if (size === 0) throw new PublishError(400, 'Artefact is empty.');
      if (input.declaredLength !== undefined && input.declaredLength !== size) throw new PublishError(400, 'Artefact body is shorter than its Content-Length.');
      const sha256 = h.digest('hex');
      try {
        await this.blobs.putBlockList(name, ids, { createOnly: true, metadata: { sha256 } });
      } catch (err) {
        if (blobExists(err)) throw conflict();
        throw err;
      }
      return { sha256, size, leaf: `${input.ref.platform}-${input.ref.arch}` };
    } catch (err) {
      if (err instanceof PublishError) throw err;
      throw publishFailed(err);
    }
  }

  async unpublishArtifact(ref: ArtifactRef): Promise<void> {
    const name = this.candidates(ref)[0];
    if (name && ref.tenant !== undefined) await this.blobs.delete(name).catch(() => undefined);
  }

  async stat(ref: ArtifactRef): Promise<{ name: string; size: number; etag: string } | null> {
    for (const name of this.candidates(ref)) {
      const p = await this.blobs.properties(name);
      if (p && p.size <= this.maxBytes(ref.kind)) return { name, size: p.size, etag: p.etag };
    }
    return null;
  }

  async exists(ref: ArtifactRef): Promise<boolean> {
    return (await this.stat(ref)) !== null;
  }

  async get(ref: ArtifactRef): Promise<Buffer | null> {
    if (ref.kind === SOFTWARE_PACKAGE_KIND) return null;
    for (const name of this.candidates(ref)) {
      const p = await this.blobs.properties(name);
      if (!p || p.size > this.maxBytes(ref.kind)) continue;
      const bytes = await this.blobs.read(name, this.maxBytes(ref.kind), { ifMatch: p.etag });
      if (bytes) return bytes;
    }
    return null;
  }

  async open(ref: ArtifactRef): Promise<OpenedArtifact | null> {
    for (const name of this.candidates(ref)) {
      const p = await this.blobs.properties(name);
      if (!p || p.size === 0 || p.size > this.maxBytes(ref.kind)) continue;
      const sha256 = await this.digest(name, p.etag, p.size);
      const opened = await this.blobs.open(name, { ifMatch: p.etag });
      if (!opened) return null; // replaced since the HEAD: refuse rather than mis-describe
      if (opened.size !== p.size) {
        opened.stream.destroy();
        return null;
      }
      return { stream: opened.stream, size: opened.size, sha256 };
    }
    return null;
  }

  /** SHA-256 of blob version `etag`, streamed once and cached. */
  private digest(name: string, etag: string, size: number): Promise<string> {
    const hit = this.digests.get(name);
    if (hit && hit.etag === etag) return hit.sha256;
    const sha256 = (async () => {
      const opened = await this.blobs.open(name, { ifMatch: etag });
      if (!opened) throw new Error('blob changed while hashing');
      const h = createHash('sha256');
      let n = 0;
      for await (const c of opened.stream) {
        n += (c as Buffer).length;
        h.update(c as Buffer);
      }
      if (n !== size) throw new Error('blob size changed while hashing');
      return h.digest('hex');
    })();
    this.remember(name, etag, sha256);
    sha256.catch(() => { if (this.digests.get(name)?.sha256 === sha256) this.digests.delete(name); });
    return sha256;
  }

  private remember(name: string, etag: string, sha256: Promise<string>): void {
    this.digests.delete(name);
    this.digests.set(name, { etag, sha256 });
    if (this.digests.size > DIGEST_CACHE_MAX) this.digests.delete(this.digests.keys().next().value as string);
  }

  async publishSoftwarePackage(input: PublishSoftwareInput): Promise<PublishedSoftware> {
    const plan = planSoftwarePublish(input, this.softwarePackageMaxBytes);
    const { leaf, max } = plan;
    const pkgName = this.blobName(SOFTWARE_PACKAGE_KIND, input.softwareId, leaf);
    const manName = this.blobName(SOFTWARE_MANIFEST_KIND, input.softwareId, leaf);
    const conflict = () => new PublishError(409, `${input.softwareId} (${leaf}) is already published; publish a new softwareId for a new version.`);
    if (await this.blobs.properties(pkgName) || await this.blobs.properties(manName)) throw conflict();

    let committedPackage = false;
    try {
      const h = createHash('sha256');
      let size = 0;
      const ids: string[] = [];
      // Unique per attempt, so a concurrent publish of the same id cannot
      // mix blocks into ours; only one create-only commit wins.
      const attempt = randomUUID().replace(/-/g, '').slice(0, 16);
      let pending: Buffer[] = [];
      let pendingBytes = 0;
      const stage = async () => {
        if (pendingBytes === 0) return;
        const block = Buffer.concat(pending, pendingBytes);
        pending = [];
        pendingBytes = 0;
        const id = blockId(`${attempt}-${String(ids.length).padStart(8, '0')}`);
        await this.blobs.putBlock(pkgName, id, block);
        ids.push(id);
      };
      const source = input.body instanceof Readable ? input.body : Readable.from(input.body);
      for await (const c of source) {
        const chunk = typeof c === 'string' ? Buffer.from(c) : (c as Buffer);
        size += chunk.length;
        if (size > max) {
          (source as Readable).destroy?.();
          throw tooLarge(max);
        }
        h.update(chunk);
        pending.push(chunk);
        pendingBytes += chunk.length;
        if (pendingBytes >= BLOB_STAGE_BYTES) await stage();
      }
      await stage();
      if (size === 0) throw new PublishError(400, 'Package is empty.');
      if (input.declaredLength !== undefined && input.declaredLength !== size) throw new PublishError(400, 'Package body is shorter than its Content-Length.');

      const sha256 = h.digest('hex');
      const { manifest, manifestBody } = finalManifest(plan, sha256, size);
      let etag: string;
      try {
        etag = await this.blobs.putBlockList(pkgName, ids, { createOnly: true, metadata: { sha256 } });
      } catch (err) {
        if (blobExists(err)) throw conflict();
        throw err;
      }
      committedPackage = true;
      const manId = blockId(`${attempt}-manifest`);
      await this.blobs.putBlock(manName, manId, manifestBody);
      try {
        await this.blobs.putBlockList(manName, [manId], { createOnly: true, contentType: 'application/json' });
      } catch (err) {
        if (blobExists(err)) throw conflict();
        throw err;
      }
      committedPackage = false; // published: never undo from here on
      if (etag) this.remember(pkgName, etag, Promise.resolve(sha256));
      return { manifest, manifestBody, leaf };
    } catch (err) {
      if (committedPackage) await this.blobs.delete(pkgName).catch(() => undefined);
      if (err instanceof PublishError) throw err;
      throw publishFailed(err);
    }
  }
}
