/**
 * Filesystem artefact storage: `<root>/<KIND>/<version>/<platform>-<arch>`,
 * falling back to `<platform>-any` then `any-any`. Paths are built only from
 * validated parts and re-checked to stay under the root.
 *
 * Dependency-free (Node standard library only): FilesystemArtifactStore (the
 * Nest provider) delegates here, and the Go interop check serves the real
 * agent from this same code without node_modules.
 *
 * Two ways out:
 * - get(): small kinds, read into memory and signed raw by the controller.
 *   Never software packages.
 * - open(): software packages (kind 6), streamed from an open file handle
 *   with the size and SHA-256 of exactly the bytes that will be sent. The
 *   digest is computed once per file version (streamed, 1 MiB at a time) and
 *   cached; publishSoftwarePackage primes the cache.
 *
 * And one way in: publishSoftwarePackage() streams an upload to storage,
 * computing size and SHA-256 while writing, and generates the manifest from
 * those computed values. The uploader never supplies a hash or a size.
 */
import { createHash, randomUUID } from 'node:crypto';
import { constants as fsc, createWriteStream, promises as fs } from 'node:fs';
import type { Stats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import * as path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { ARTIFACT_MAX_BYTES, SOFTWARE_MANIFEST_KIND, SOFTWARE_PACKAGE_KIND, parseArtifactRef, tenantPrefix } from './artifact-ref';
import type { ArtifactKind, ArtifactRef } from './artifact-ref';
import { DEFAULT_MAX_PACKAGE_BYTES, SOFTWARE_FORMATS, parseSoftwareManifest } from '../wire/software-manifest';
import type { SoftwareManifest } from '../wire/software-manifest';

/** A software package opened for streaming. Destroy `stream` if not sent. */
export interface OpenedArtifact {
  stream: Readable;
  size: number;
  /** SHA-256 (lower-case hex) of exactly the `size` bytes `stream` yields. */
  sha256: string;
}

export interface PublishSoftwareInput {
  softwareId: string;
  /** windows | darwin | linux */
  platform: string;
  /** amd64 | arm64 | any (default any: the manifest then names no arch). */
  arch?: string;
  /** msi | msix | pkg | deb | rpm */
  format: string;
  product: { name: string; version?: string; publisher?: string };
  /** Required for MSI ({GUID}); UNINSTALL_SOFTWARE needs it. */
  msiProductCode?: string;
  /** The package bytes, streamed (an HTTP request in production). */
  body: Readable | AsyncIterable<Buffer>;
  /** Content-Length when the client sent one: refused at once if over the cap. */
  declaredLength?: number;
  /** The uploader tenant's max_software_package_bytes: lowers the server cap, never raises it. */
  maxBytes?: number | null;
}

export interface PublishArtifactInput {
  /** kind, version, platform, arch and tenant (required) of the release. */
  ref: ArtifactRef;
  body: Readable | AsyncIterable<Buffer>;
  declaredLength?: number;
}

export interface PublishedArtifact {
  sha256: string;
  size: number;
  leaf: string;
}

export const artefactTooLarge = (max: number) => new PublishError(413, `Artefact is larger than the ${max}-byte limit for its kind.`);

export interface PublishedSoftware {
  manifest: SoftwareManifest;
  /** The manifest exactly as stored and served (signed on every download). */
  manifestBody: Buffer;
  leaf: string;
}

/** A publish refusal with the HTTP status the admin controller answers. */
export class PublishError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const HASH_CHUNK = 1024 * 1024;
const DIGEST_CACHE_MAX = 1024;

export class ArtifactFiles {
  readonly root: string;
  readonly softwarePackageMaxBytes: number;
  private readonly digests = new Map<string, { key: string; sha256: Promise<string> }>();

  constructor(root: string, opts: { softwarePackageMaxBytes?: number } = {}) {
    this.root = root;
    this.softwarePackageMaxBytes = opts.softwarePackageMaxBytes ?? DEFAULT_MAX_PACKAGE_BYTES;
  }

  /** Largest artefact of this kind that is served (and, for packages, accepted on upload). */
  maxBytes(kind: ArtifactKind): number {
    return kind === SOFTWARE_PACKAGE_KIND ? this.softwarePackageMaxBytes : ARTIFACT_MAX_BYTES[kind];
  }

  /** Candidate files, most specific first; null if any would escape the root. */
  private candidates(ref: ArtifactRef): string[] | null {
    if (!this.root) return null;
    const scope = tenantPrefix(ref);
    if (scope === null) return null;
    const base = path.resolve(this.root);
    const out: string[] = [];
    for (const leaf of [`${ref.platform}-${ref.arch}`, `${ref.platform}-any`, 'any-any']) {
      const file = path.resolve(base, scope + ref.kind, ref.version, leaf);
      if (!file.startsWith(base + path.sep)) return null;
      out.push(file);
    }
    return out;
  }

  /** First candidate that is a regular file within the kind's limit. */
  async stat(ref: ArtifactRef): Promise<{ file: string; size: number } | null> {
    for (const file of this.candidates(ref) ?? []) {
      try {
        const st = await fs.stat(file);
        if (st.isFile() && st.size <= this.maxBytes(ref.kind)) return { file, size: st.size };
      } catch {
        continue;
      }
    }
    return null;
  }

  async exists(ref: ArtifactRef): Promise<boolean> {
    return (await this.stat(ref)) !== null;
  }

  /** In-memory read for the small, raw-signed kinds. Never a software package. */
  async get(ref: ArtifactRef): Promise<Buffer | null> {
    if (ref.kind === SOFTWARE_PACKAGE_KIND) return null;
    for (const file of this.candidates(ref) ?? []) {
      try {
        const st = await fs.stat(file);
        if (!st.isFile() || st.size > this.maxBytes(ref.kind)) continue;
        return await fs.readFile(file);
      } catch {
        continue;
      }
    }
    return null;
  }

  /**
   * Open an artefact for streaming. The size and digest describe the file
   * version behind the open handle, and the stream is bounded to that size,
   * so a file replaced or grown meanwhile cannot change what is sent.
   */
  async open(ref: ArtifactRef): Promise<OpenedArtifact | null> {
    for (const file of this.candidates(ref) ?? []) {
      let fh: FileHandle | undefined;
      try {
        fh = await fs.open(file, 'r');
        const st = await fh.stat();
        if (!st.isFile() || st.size === 0 || st.size > this.maxBytes(ref.kind)) {
          await fh.close();
          continue;
        }
        const sha256 = await this.digest(file, fh, st);
        const stream = fh.createReadStream({ start: 0, end: st.size - 1, autoClose: true }) as unknown as Readable;
        return { stream, size: st.size, sha256 };
      } catch {
        await fh?.close().catch(() => undefined);
        continue;
      }
    }
    return null;
  }

  private static versionKey(st: Stats): string {
    return `${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}:${st.ctimeMs}`;
  }

  /** SHA-256 of the file version `st` describes, streamed and cached. */
  private digest(file: string, fh: FileHandle, st: Stats): Promise<string> {
    const key = ArtifactFiles.versionKey(st);
    const hit = this.digests.get(file);
    if (hit && hit.key === key) return hit.sha256;
    const sha256 = (async () => {
      const h = createHash('sha256');
      const buf = Buffer.allocUnsafe(Math.min(HASH_CHUNK, st.size));
      let pos = 0;
      while (pos < st.size) {
        const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, st.size - pos), pos);
        if (bytesRead === 0) throw new Error('file shrank while hashing');
        h.update(buf.subarray(0, bytesRead));
        pos += bytesRead;
      }
      return h.digest('hex');
    })();
    this.remember(file, key, sha256);
    sha256.catch(() => { if (this.digests.get(file)?.sha256 === sha256) this.digests.delete(file); });
    return sha256;
  }

  private remember(file: string, key: string, sha256: Promise<string>): void {
    this.digests.delete(file);
    this.digests.set(file, { key, sha256 });
    if (this.digests.size > DIGEST_CACHE_MAX) this.digests.delete(this.digests.keys().next().value as string);
  }

  /**
   * Store the bytes of a pushed-artefact release (artifacts/artifact-release.ts)
   * at `tenants/<tenant>/<KIND>/<version>/<platform>-<arch>`: streamed to a
   * 0600 temporary file through SHA-256 and a byte counter (the kind's cap),
   * then linked into place without overwriting (409 if present). Returns
   * the computed SHA-256 and size; the caller records them in the registry.
   */
  async publishArtifact(input: PublishArtifactInput): Promise<PublishedArtifact> {
    if (!this.root) throw new PublishError(503, 'No artefact store is configured (AGENT_ARTIFACT_DIR).');
    const files = this.candidates(input.ref);
    if (!files || input.ref.tenant === undefined) throw new PublishError(400, 'Invalid artefact reference.');
    const dest = files[0];
    const max = this.maxBytes(input.ref.kind);
    if (input.declaredLength !== undefined && input.declaredLength > max) throw artefactTooLarge(max);
    const conflict = () => new PublishError(409, `${input.ref.kind} ${input.ref.version} (${input.ref.platform}-${input.ref.arch}) is already stored.`);
    if (await present(dest)) throw conflict();
    await fs.mkdir(path.dirname(dest), { recursive: true, mode: 0o750 });
    const tmp = path.join(path.dirname(dest), `.upload-${randomUUID()}.tmp`);
    try {
      const h = createHash('sha256');
      let size = 0;
      const meter = new Transform({
        transform(chunk: Buffer, _enc, cb) {
          size += chunk.length;
          if (size > max) return cb(artefactTooLarge(max));
          h.update(chunk);
          cb(null, chunk);
        },
      });
      const source = input.body instanceof Readable ? input.body : Readable.from(input.body);
      await pipeline(source, meter, createWriteStream(tmp, { flags: 'wx', mode: 0o600 }));
      if (size === 0) throw new PublishError(400, 'Artefact is empty.');
      if (input.declaredLength !== undefined && input.declaredLength !== size) throw new PublishError(400, 'Artefact body is shorter than its Content-Length.');
      const fh = await fs.open(tmp, 'r');
      try { await fh.sync(); } finally { await fh.close(); }
      await linkNoClobber(tmp, dest, conflict);
      return { sha256: h.digest('hex'), size, leaf: `${input.ref.platform}-${input.ref.arch}` };
    } catch (err) {
      if (err instanceof PublishError) throw err;
      throw publishFailed(err);
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
    }
  }

  /** Remove a release's bytes that the registry then refused (never a recorded one). */
  async unpublishArtifact(ref: ArtifactRef): Promise<void> {
    const files = this.candidates(ref);
    if (files && ref.tenant !== undefined) await fs.unlink(files[0]).catch(() => undefined);
  }

  /**
   * Store an uploaded software package and its manifest (decision 4).
   *
   * The metadata is checked before a byte is read. The body is streamed to a
   * 0600 temporary file through SHA-256 and a byte counter that refuses
   * anything over the cap at once. The manifest is then generated from the
   * COMPUTED sha256 and size, validated exactly as it will be at serve time,
   * and both files are linked into place without overwriting: a published
   * softwareId/platform/arch is immutable (publish a new id for a new
   * version). The package goes in first, so a manifest never names a missing
   * package.
   */
  async publishSoftwarePackage(input: PublishSoftwareInput): Promise<PublishedSoftware> {
    if (!this.root) throw new PublishError(503, 'No artefact store is configured (AGENT_ARTIFACT_DIR).');
    const plan = planSoftwarePublish(input, this.softwarePackageMaxBytes);
    const { leaf, max } = plan;
    const base = path.resolve(this.root);
    const pkgDir = path.resolve(base, SOFTWARE_PACKAGE_KIND, input.softwareId);
    const manDir = path.resolve(base, SOFTWARE_MANIFEST_KIND, input.softwareId);
    if (!pkgDir.startsWith(base + path.sep) || !manDir.startsWith(base + path.sep)) throw new PublishError(400, 'Invalid softwareId.');
    const pkgFile = path.join(pkgDir, leaf);
    const manFile = path.join(manDir, leaf);
    const conflict = () => new PublishError(409, `${input.softwareId} (${leaf}) is already published; publish a new softwareId for a new version.`);
    if (await present(pkgFile) || await present(manFile)) throw conflict();

    await fs.mkdir(pkgDir, { recursive: true, mode: 0o750 });
    await fs.mkdir(manDir, { recursive: true, mode: 0o750 });
    const tmp = path.join(pkgDir, `.upload-${randomUUID()}.tmp`);
    const manTmp = path.join(manDir, `.upload-${randomUUID()}.tmp`);
    let linkedPackage = false;
    try {
      const h = createHash('sha256');
      let size = 0;
      const meter = new Transform({
        transform(chunk: Buffer, _enc, cb) {
          size += chunk.length;
          if (size > max) return cb(tooLarge(max));
          h.update(chunk);
          cb(null, chunk);
        },
      });
      const source = input.body instanceof Readable ? input.body : Readable.from(input.body);
      await pipeline(source, meter, createWriteStream(tmp, { flags: 'wx', mode: 0o600 }));
      if (size === 0) throw new PublishError(400, 'Package is empty.');
      if (input.declaredLength !== undefined && input.declaredLength !== size) throw new PublishError(400, 'Package body is shorter than its Content-Length.');
      const fh = await fs.open(tmp, 'r');
      try { await fh.sync(); } finally { await fh.close(); }

      const sha256 = h.digest('hex');
      const { manifest, manifestBody } = finalManifest(plan, sha256, size);

      await linkNoClobber(tmp, pkgFile, conflict);
      linkedPackage = true;
      await fs.writeFile(manTmp, manifestBody, { flag: 'wx', mode: 0o640 });
      await linkNoClobber(manTmp, manFile, conflict);
      linkedPackage = false; // published: never undo from here on
      const st = await fs.stat(pkgFile).catch(() => null);
      if (st?.size === size) this.remember(pkgFile, ArtifactFiles.versionKey(st), Promise.resolve(sha256));
      return { manifest, manifestBody, leaf };
    } catch (err) {
      if (linkedPackage) await fs.unlink(pkgFile).catch(() => undefined);
      if (err instanceof PublishError) throw err;
      // The cause stays server-side: a filesystem error names server paths.
      throw publishFailed(err);
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
      await fs.unlink(manTmp).catch(() => undefined);
    }
  }
}

/** The per-publish limit: the server cap, lowered by the tenant's setting. */
export function publishLimit(serverMax: number, tenantMax?: number | null): number {
  return tenantMax && tenantMax > 0 ? Math.min(serverMax, tenantMax) : serverMax;
}

/**
 * A failure that is not a refusal (storage error, client aborted): 400 with
 * a fixed message; the cause is kept on the error for the server log only.
 */
export function publishFailed(cause: unknown): PublishError {
  const e = new PublishError(400, 'Package upload failed (the request body ended early or storage refused it); nothing was published.');
  (e as { cause?: unknown }).cause = cause;
  return e;
}

export const tooLarge = (max: number) =>
  new PublishError(413, `Package is larger than the ${max}-byte limit (AGENT_SOFTWARE_PACKAGE_MAX_BYTES or the tenant's max_software_package_bytes).`);

export interface SoftwarePublishPlan {
  ref: ArtifactRef;
  arch: string;
  /** `<platform>-<arch>`, the storage leaf of package and manifest. */
  leaf: string;
  /** The effective byte cap for this upload. */
  max: number;
  expect: { id: string; platform: string; arch: string; maxPackageBytes: number };
  /** The manifest JSON for a package of this SHA-256 and size. */
  build(sha256: string, size: number): Buffer;
}

/**
 * Everything about a software package upload that can be checked before a
 * byte is read: ids, platform, arch, format, metadata (validated with a
 * placeholder hash and size) and Content-Length against the cap. Shared by
 * every storage backend, so the manifest the agent verifies is built the
 * same way whichever backend holds the bytes.
 */
export function planSoftwarePublish(input: PublishSoftwareInput, serverMax: number): SoftwarePublishPlan {
  const max = publishLimit(serverMax, input.maxBytes);
  const arch = input.arch || 'any';
  const ref = parseArtifactRef(SOFTWARE_PACKAGE_KIND, input.softwareId, input.platform, arch);
  if (!ref || ref.platform === 'any') throw new PublishError(400, 'softwareId, platform (windows|darwin|linux) or arch (amd64|arm64|any) is invalid.');
  if (!(SOFTWARE_FORMATS as readonly string[]).includes(input.format)) throw new PublishError(400, `format must be one of ${SOFTWARE_FORMATS.join(', ')}.`);
  if (input.declaredLength !== undefined && input.declaredLength > max) throw tooLarge(max);
  const build = (sha256: string, size: number): Buffer => Buffer.from(JSON.stringify({
    id: input.softwareId,
    platform: ref.platform,
    ...(arch !== 'any' ? { arch } : {}),
    format: input.format,
    sha256,
    size,
    product: {
      name: input.product?.name,
      ...(input.product?.version ? { version: input.product.version } : {}),
      ...(input.product?.publisher ? { publisher: input.product.publisher } : {}),
    },
    uninstall: input.msiProductCode ? { msi_product_code: input.msiProductCode } : {},
  }));
  // The manifest is validated against the SERVER cap (what agents accept);
  // the tenant's lower cap is enforced on the bytes received.
  const expect = { id: input.softwareId, platform: ref.platform, arch, maxPackageBytes: serverMax };
  const draft = parseSoftwareManifest(build('0'.repeat(64), 1), expect);
  if (!draft.manifest) throw new PublishError(400, `Invalid package metadata: ${draft.errors.join('; ')}`);
  return { ref, arch, leaf: `${ref.platform}-${arch}`, max, expect, build };
}

/** Validate the final manifest exactly as it will be at serve time. */
export function finalManifest(plan: SoftwarePublishPlan, sha256: string, size: number): { manifest: SoftwareManifest; manifestBody: Buffer } {
  const manifestBody = plan.build(sha256, size);
  const parsed = parseSoftwareManifest(manifestBody, plan.expect);
  if (!parsed.manifest) throw new PublishError(400, `Invalid manifest: ${parsed.errors.join('; ')}`);
  return { manifest: parsed.manifest, manifestBody };
}

async function present(file: string): Promise<boolean> {
  try {
    await fs.lstat(file);
    return true;
  } catch {
    return false;
  }
}

/**
 * Put `tmp` at `dest` only if nothing is there (hard link, atomic). Storage
 * without hard links falls back to an exclusive copy.
 */
async function linkNoClobber(tmp: string, dest: string, conflict: () => Error): Promise<void> {
  try {
    await fs.link(tmp, dest);
  } catch (err: any) {
    if (err?.code === 'EEXIST') throw conflict();
    if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'ENOSYS'].includes(err?.code)) throw err;
    try {
      await fs.copyFile(tmp, dest, fsc.COPYFILE_EXCL);
    } catch (e: any) {
      if (e?.code === 'EEXIST') throw conflict();
      throw e;
    }
  }
}
