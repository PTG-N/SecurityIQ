/**
 * Storage for artefact bundles uploaded by agents (docs/agent/WIRE.md
 * "Artefact upload"). Agent → server, per tenant: unrelated to ArtifactStore,
 * which holds release-approved artefacts served to every tenant's agents.
 *
 * ArtefactUploadStore is the interface; FilesystemArtefactUploadStore keeps
 * everything under one configured directory (AGENT_ARTEFACT_UPLOAD_DIR).
 * An object-storage implementation (tenant-scoped bucket, server-side
 * encryption) implements the same methods: chunks as objects under an
 * upload prefix, `assemble` as a streamed copy (or multipart compose), and
 * `storageKey` as the object key.
 *
 * Dependency-free (Node standard library only), so the Go interop server
 * runs this same code without node_modules.
 *
 * Memory: a chunk (at most 4 MiB) is handled in memory, because its request
 * signature (Ed25519 over the raw bytes) can only be checked on the whole
 * chunk. The bundle is never held in memory: assembly copies one chunk file
 * at a time and hashes as it goes.
 */
import { createHash, randomUUID } from 'node:crypto';
import { constants as fsc, promises as fs } from 'node:fs';
import * as path from 'node:path';
import type { Readable } from 'node:stream';

export type ChunkPut = 'stored' | 'identical' | 'conflict';

export interface AssembledBundle {
  size: number;
  sha256: string;
  /** Where the bundle lives; recorded in agent_artefact_upload.storage_key. */
  storageKey: string;
}

export interface OpenedBundle {
  stream: Readable;
  size: number;
}

export abstract class ArtefactUploadStore {
  /** False when no storage is configured: uploads are refused (503). */
  abstract readonly configured: boolean;

  /**
   * Store chunk `index` of the upload for `commandId`, atomically and
   * without overwriting: an identical chunk already there is 'identical',
   * different bytes are 'conflict'.
   */
  abstract putChunk(tenantId: string, commandId: string, index: number, bytes: Buffer): Promise<ChunkPut>;

  /** The first chunk index in [0, count) the store does not hold (count when all are held). */
  abstract nextMissing(tenantId: string, commandId: string, count: number): Promise<number>;

  /**
   * Concatenate chunks 0..count-1 into the bundle for `artefactId`, streamed,
   * computing size and SHA-256 of what was written. Refuses (throws) beyond
   * `maxBytes` or when a chunk is missing. The chunks stay until discardChunks.
   */
  abstract assemble(tenantId: string, commandId: string, count: number, artefactId: string, maxBytes: number): Promise<AssembledBundle>;

  /** Open a stored bundle of `tenantId` for streaming; null if it is not there. */
  abstract openBundle(tenantId: string, storageKey: string): Promise<OpenedBundle | null>;

  /** Delete every chunk of an upload. Deleting what is not there is not an error. */
  abstract discardChunks(tenantId: string, commandId: string): Promise<void>;

  /** Delete a stored bundle. Deleting what is not there is not an error. */
  abstract deleteBundle(tenantId: string, storageKey: string): Promise<void>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY_PREFIX = 'fs:';

/** A refusal from the store: missing chunk, over the cap, bad key. */
export class UploadStoreError extends Error {}

/**
 * `<root>/<tenant>/incoming/<command>/<index>.chunk` while receiving and
 * `<root>/<tenant>/bundles/<artefact>.bundle` once complete. Every path part
 * is a validated UUID or integer and the result is re-checked to stay under
 * the root. Directories 0700, files 0600.
 */
export class FilesystemArtefactUploadStore extends ArtefactUploadStore {
  readonly root: string;

  constructor(root: string) {
    super();
    this.root = root ? path.resolve(root) : '';
  }

  get configured(): boolean {
    return this.root !== '';
  }

  private under(...parts: string[]): string {
    if (!this.root) throw new UploadStoreError('No artefact upload directory is configured (AGENT_ARTEFACT_UPLOAD_DIR).');
    const p = path.resolve(this.root, ...parts);
    if (!p.startsWith(this.root + path.sep)) throw new UploadStoreError('path escapes the upload directory');
    return p;
  }

  private incoming(tenantId: string, commandId: string): string {
    if (!UUID_RE.test(tenantId) || !UUID_RE.test(commandId)) throw new UploadStoreError('invalid tenant or command id');
    return this.under(tenantId.toLowerCase(), 'incoming', commandId.toLowerCase());
  }

  private chunkFile(tenantId: string, commandId: string, index: number): string {
    if (!Number.isSafeInteger(index) || index < 0) throw new UploadStoreError('invalid chunk index');
    return path.join(this.incoming(tenantId, commandId), `${index}.chunk`);
  }

  /** storage key `fs:<tenant>/<artefact>` → file, only for the same tenant. */
  private bundleFile(tenantId: string, storageKey: string): string {
    if (!storageKey.startsWith(KEY_PREFIX)) throw new UploadStoreError('not a filesystem storage key');
    const [keyTenant, artefactId, ...rest] = storageKey.slice(KEY_PREFIX.length).split('/');
    if (rest.length || !UUID_RE.test(keyTenant ?? '') || !UUID_RE.test(artefactId ?? '')) throw new UploadStoreError('malformed storage key');
    if (keyTenant.toLowerCase() !== tenantId.toLowerCase()) throw new UploadStoreError('storage key belongs to another tenant');
    return this.under(keyTenant.toLowerCase(), 'bundles', `${artefactId.toLowerCase()}.bundle`);
  }

  async putChunk(tenantId: string, commandId: string, index: number, bytes: Buffer): Promise<ChunkPut> {
    const file = this.chunkFile(tenantId, commandId, index);
    const existing = await readIfPresent(file);
    if (existing) return existing.equals(bytes) ? 'identical' : 'conflict';
    await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = path.join(path.dirname(file), `.${index}.${randomUUID()}.tmp`);
    try {
      const fh = await fs.open(tmp, 'wx', 0o600);
      try {
        await fh.writeFile(bytes);
        await fh.sync();
      } finally {
        await fh.close();
      }
      try {
        await fs.link(tmp, file);
        return 'stored';
      } catch (err: any) {
        if (err?.code !== 'EEXIST') throw err;
        // Another request stored this index first: same rule as above.
        const now = await readIfPresent(file);
        return now?.equals(bytes) ? 'identical' : 'conflict';
      }
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
    }
  }

  async nextMissing(tenantId: string, commandId: string, count: number): Promise<number> {
    for (let i = 0; i < count; i++) {
      try {
        const st = await fs.stat(this.chunkFile(tenantId, commandId, i));
        if (!st.isFile()) return i;
      } catch {
        return i;
      }
    }
    return count;
  }

  async assemble(tenantId: string, commandId: string, count: number, artefactId: string, maxBytes: number): Promise<AssembledBundle> {
    if (!UUID_RE.test(artefactId)) throw new UploadStoreError('invalid artefact id');
    const storageKey = `${KEY_PREFIX}${tenantId.toLowerCase()}/${artefactId.toLowerCase()}`;
    const dest = this.bundleFile(tenantId, storageKey);
    await fs.mkdir(path.dirname(dest), { recursive: true, mode: 0o700 });
    const tmp = path.join(path.dirname(dest), `.assemble-${randomUUID()}.tmp`);
    const h = createHash('sha256');
    let size = 0;
    try {
      const out = await fs.open(tmp, 'wx', 0o600);
      try {
        for (let i = 0; i < count; i++) {
          let chunk: Buffer;
          try {
            chunk = await fs.readFile(this.chunkFile(tenantId, commandId, i));
          } catch {
            throw new UploadStoreError(`chunk ${i} is missing`);
          }
          size += chunk.length;
          if (size > maxBytes) throw new UploadStoreError(`bundle exceeds ${maxBytes} bytes`);
          h.update(chunk);
          await out.write(chunk, 0, chunk.length, null);
        }
        await out.sync();
      } finally {
        await out.close();
      }
      try {
        await fs.link(tmp, dest);
      } catch (err: any) {
        if (err?.code === 'EEXIST') throw new UploadStoreError('bundle already exists');
        if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'ENOSYS'].includes(err?.code)) throw err;
        await fs.copyFile(tmp, dest, fsc.COPYFILE_EXCL);
      }
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
    }
    return { size, sha256: h.digest('hex'), storageKey };
  }

  async openBundle(tenantId: string, storageKey: string): Promise<OpenedBundle | null> {
    let file: string;
    try {
      file = this.bundleFile(tenantId, storageKey);
    } catch {
      return null;
    }
    try {
      const fh = await fs.open(file, 'r');
      const st = await fh.stat();
      if (!st.isFile()) {
        await fh.close();
        return null;
      }
      // Bounded to the size seen now; an empty file yields an empty stream.
      const stream = (st.size > 0
        ? fh.createReadStream({ start: 0, end: st.size - 1, autoClose: true })
        : fh.createReadStream({ autoClose: true })) as unknown as Readable;
      return { stream, size: st.size };
    } catch {
      return null;
    }
  }

  async discardChunks(tenantId: string, commandId: string): Promise<void> {
    await fs.rm(this.incoming(tenantId, commandId), { recursive: true, force: true });
  }

  async deleteBundle(tenantId: string, storageKey: string): Promise<void> {
    await fs.rm(this.bundleFile(tenantId, storageKey), { force: true });
  }
}

async function readIfPresent(file: string): Promise<Buffer | null> {
  try {
    return await fs.readFile(file);
  } catch (err: any) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}
