/**
 * What the artefact endpoint may serve, and how (WIRE.md "Software packages").
 * Dependency-free so the Go interop check runs the real agent against it.
 *
 * - SOFTWARE_MANIFEST (7): in memory, only a manifest the agent will accept
 *   for this id and platform/arch, signed over manifestSigningBytes(body).
 * - SOFTWARE_PACKAGE (6): streamed from storage, never loaded, NOT signed;
 *   only when its size and SHA-256 equal the manifest's for the same
 *   id/platform/arch. The agent verifies the same against the signed manifest.
 * - every other kind: in memory, signed over artifactSigningBytes (SR-07:
 *   domain `securityiq-artifact-v1`, kind, version, platform, arch, SHA-256
 *   of the body), never over the raw bytes.
 */
import type { ServerResponse } from 'node:http';
import type { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { SOFTWARE_MANIFEST_KIND, SOFTWARE_PACKAGE_KIND, parseArtifactRef } from './artifact-ref';
import type { ArtifactKind, ArtifactRef } from './artifact-ref';
import type { OpenedArtifact } from './artifact-files';
import { manifestSigningBytes, parseSoftwareManifest } from '../wire/software-manifest';
import { artifactSigningBytes } from '../wire/canonical';
import type { SoftwareManifest } from '../wire/software-manifest';

/** The store operations serving needs (ArtifactStore and ArtifactFiles both fit). */
export interface ArtifactSource {
  get(ref: ArtifactRef): Promise<Buffer | null>;
  open(ref: ArtifactRef): Promise<OpenedArtifact | null>;
  stat(ref: ArtifactRef): Promise<{ size: number } | null>;
  maxBytes(kind: ArtifactKind): number;
}

/**
 * What to sign for an in-memory artefact, or why it must not be served (the
 * caller answers 404 either way: no oracle). Software packages are never
 * signed: use prepareSoftwarePackage.
 */
export async function artifactToSign(
  store: ArtifactSource, ref: ArtifactRef, bytes: Buffer,
): Promise<{ toSign: Buffer } | { refused: string }> {
  if (ref.kind === SOFTWARE_MANIFEST_KIND) {
    const parsed = parseSoftwareManifest(bytes, {
      id: ref.version, platform: ref.platform, arch: ref.arch, maxPackageBytes: store.maxBytes(SOFTWARE_PACKAGE_KIND),
    });
    if (!parsed.manifest) return { refused: `invalid software manifest: ${parsed.errors.join('; ')}` };
    return { toSign: manifestSigningBytes(bytes) };
  }
  if (ref.kind === SOFTWARE_PACKAGE_KIND) return { refused: 'software packages are streamed unsigned (prepareSoftwarePackage), never signed raw' };
  // SR-07: never the raw stored bytes. The signature binds kind, version,
  // platform and arch as requested, and the body's SHA-256.
  return { toSign: artifactSigningBytes({ kind: ref.kind, version: ref.version, platform: ref.platform, arch: ref.arch, body: bytes }) };
}

/** The valid manifest for a package ref's id/platform/arch, or why not. */
export async function manifestFor(
  store: ArtifactSource, ref: ArtifactRef,
): Promise<{ manifest: SoftwareManifest } | { refused: string }> {
  const body = await store.get({ ...ref, kind: SOFTWARE_MANIFEST_KIND });
  if (!body) return { refused: 'software package without a manifest' };
  const parsed = parseSoftwareManifest(body, {
    id: ref.version, platform: ref.platform, arch: ref.arch, maxPackageBytes: store.maxBytes(SOFTWARE_PACKAGE_KIND),
  });
  if (!parsed.manifest) return { refused: `invalid software manifest: ${parsed.errors.join('; ')}` };
  return { manifest: parsed.manifest };
}

/**
 * Open a software package for streaming, only if it matches its manifest
 * (size and SHA-256). No signature: the signed manifest binds the hash.
 */
export async function prepareSoftwarePackage(
  store: ArtifactSource, ref: ArtifactRef,
): Promise<{ opened: OpenedArtifact; manifest: SoftwareManifest } | { refused: string }> {
  if (ref.kind !== SOFTWARE_PACKAGE_KIND) return { refused: 'not a software package' };
  const m = await manifestFor(store, ref);
  if ('refused' in m) return m;
  const opened = await store.open(ref);
  if (!opened) return { refused: 'software package not found or over the size limit' };
  if (opened.size !== m.manifest.size || opened.sha256 !== m.manifest.sha256) {
    opened.stream.destroy();
    return { refused: 'software package does not match its manifest (size or SHA-256)' };
  }
  return { opened, manifest: m.manifest };
}

/**
 * Issue-time check for INSTALL_SOFTWARE: for this platform and at least one
 * architecture, a valid manifest and a package of the manifest's size (stat
 * only; the SHA-256 is checked when the package is served), no larger
 * than `maxSize` when given.
 */
export async function softwarePackageAvailable(
  store: ArtifactSource, softwareId: string, platform: string, maxSize?: number,
): Promise<boolean> {
  for (const arch of ['amd64', 'arm64']) {
    const ref = parseArtifactRef(SOFTWARE_PACKAGE_KIND, softwareId, platform, arch);
    if (!ref) return false;
    const m = await manifestFor(store, ref);
    if ('refused' in m) continue;
    const st = await store.stat(ref);
    // maxSize: the device tenant's max_software_package_bytes, if lower.
    if (st && st.size === m.manifest.size && (maxSize === undefined || st.size <= maxSize)) return true;
  }
  return false;
}

/**
 * Stream an opened package as the 200 response: Content-Length, no
 * X-SecurityIQ-Artifact-Signature. Resolves when the last byte is handed to
 * the socket; rejects (and destroys the response, so the agent sees a short
 * body and discards it) if the file or the client fails midway.
 */
export async function sendSoftwarePackage(res: ServerResponse, opened: OpenedArtifact): Promise<void> {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Length', String(opened.size));
  res.setHeader('Cache-Control', 'no-store');
  res.removeHeader('X-SecurityIQ-Artifact-Signature');
  await pipeline(opened.stream as Readable, res);
}
