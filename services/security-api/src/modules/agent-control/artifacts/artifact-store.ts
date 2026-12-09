import { Inject, Injectable } from '@nestjs/common';
import { promises as fs } from 'fs';
import * as path from 'path';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import { manifestSigningBytes, packageMatchesManifest, parseSoftwareManifest } from '../wire/software-manifest';

export const ARTIFACT_KINDS = [
  'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
  'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE',
  // Decision 4: an approved software package; version = the softwareId of
  // INSTALL_SOFTWARE. Signed with the command key like every artefact.
  'ARTIFACT_KIND_SOFTWARE_PACKAGE',
  // Its signed manifest (proto 7): JSON, signed over the
  // securityiq-software-manifest-v1 signing bytes, not raw. See
  // wire/software-manifest.ts.
  'ARTIFACT_KIND_SOFTWARE_MANIFEST',
] as const;
export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

/**
 * Largest artefact the agent accepts per kind (internal/agent/update.go
 * artifactLimits). Serving more is pointless: the agent refuses it after the
 * download. Software packages are verified in memory, hence 100 MB.
 */
export const ARTIFACT_MAX_BYTES: Record<ArtifactKind, number> = {
  ARTIFACT_KIND_AGENT_BINARY: 200 * 1024 * 1024,
  ARTIFACT_KIND_RULE_BUNDLE: 10 * 1024 * 1024,
  ARTIFACT_KIND_YARA_SET: 50 * 1024 * 1024,
  ARTIFACT_KIND_PATCH_CATALOGUE: 20 * 1024 * 1024,
  ARTIFACT_KIND_QUERY_CATALOGUE: 5 * 1024 * 1024,
  ARTIFACT_KIND_SOFTWARE_PACKAGE: 100 * 1024 * 1024,
  ARTIFACT_KIND_SOFTWARE_MANIFEST: 64 * 1024,
};

const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const PLATFORMS = ['windows', 'darwin', 'linux', 'any'];
const ARCHES = ['amd64', 'arm64', 'any'];

export interface ArtifactRef {
  kind: ArtifactKind;
  version: string;
  platform: string;
  arch: string;
}

/** Validate an artefact request. Null when any part is outside the closed sets. */
export function parseArtifactRef(kind: string, version: string, platform?: string, arch?: string): ArtifactRef | null {
  if (!(ARTIFACT_KINDS as readonly string[]).includes(kind)) return null;
  if (!VERSION_RE.test(version) || version.includes('..')) return null;
  const p = platform || 'any';
  const a = arch || 'any';
  if (!PLATFORMS.includes(p) || !ARCHES.includes(a)) return null;
  return { kind: kind as ArtifactKind, version, platform: p, arch: a };
}

/**
 * Where artefact bytes come from. The control plane signs whatever the store
 * returns with the command key, so the store is trusted to hold only
 * artefacts the release process approved.
 * TODO(control-plane): object-storage implementation with release-lane
 * provenance; precomputed signatures so the key is not used per download.
 */
export abstract class ArtifactStore {
  abstract get(ref: ArtifactRef): Promise<Buffer | null>;

  /** Whether get(ref) would return bytes, without reading them (issue-time checks). */
  async exists(ref: ArtifactRef): Promise<boolean> {
    return (await this.get(ref)) !== null;
  }
}

/**
 * Development store: `<AGENT_ARTIFACT_DIR>/<KIND>/<version>/<platform>-<arch>`,
 * falling back to `<platform>-any` then `any-any`. Paths are built only from
 * validated parts and re-checked to stay under the root.
 */
@Injectable()
export class FilesystemArtifactStore extends ArtifactStore {
  constructor(@Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig) {
    super();
  }

  async get(ref: ArtifactRef): Promise<Buffer | null> {
    const root = this.config.artifactDir;
    if (!root) return null;
    const base = path.resolve(root);
    const candidates = [`${ref.platform}-${ref.arch}`, `${ref.platform}-any`, 'any-any'];
    for (const leaf of candidates) {
      const file = path.resolve(base, ref.kind, ref.version, leaf);
      if (!file.startsWith(base + path.sep)) return null;
      try {
        const stat = await fs.stat(file);
        if (!stat.isFile() || stat.size > ARTIFACT_MAX_BYTES[ref.kind]) continue;
        return await fs.readFile(file);
      } catch {
        continue;
      }
    }
    return null;
  }

  async exists(ref: ArtifactRef): Promise<boolean> {
    const root = this.config.artifactDir;
    if (!root) return false;
    const base = path.resolve(root);
    for (const leaf of [`${ref.platform}-${ref.arch}`, `${ref.platform}-any`, 'any-any']) {
      const file = path.resolve(base, ref.kind, ref.version, leaf);
      if (!file.startsWith(base + path.sep)) return false;
      try {
        const stat = await fs.stat(file);
        if (stat.isFile() && stat.size <= ARTIFACT_MAX_BYTES[ref.kind]) return true;
      } catch {
        continue;
      }
    }
    return false;
  }
}

/**
 * What to sign for an artefact the agent asked for, or why it must not be
 * served (the caller answers 404 either way: no oracle).
 *
 * - SOFTWARE_MANIFEST: only a manifest the agent will accept for this id and
 *   platform/arch, signed over manifestSigningBytes(body) — never raw.
 * - SOFTWARE_PACKAGE: only bytes that match the size and SHA-256 of the
 *   manifest for the same id/platform/arch, signed raw.
 * - every other kind: raw, as before.
 */
export async function artifactToSign(
  store: ArtifactStore, ref: ArtifactRef, bytes: Buffer,
): Promise<{ toSign: Buffer } | { refused: string }> {
  if (ref.kind === 'ARTIFACT_KIND_SOFTWARE_MANIFEST') {
    const parsed = parseSoftwareManifest(bytes, { id: ref.version, platform: ref.platform, arch: ref.arch });
    if (!parsed.manifest) return { refused: `invalid software manifest: ${parsed.errors.join('; ')}` };
    return { toSign: manifestSigningBytes(bytes) };
  }
  if (ref.kind === 'ARTIFACT_KIND_SOFTWARE_PACKAGE') {
    const body = await store.get({ ...ref, kind: 'ARTIFACT_KIND_SOFTWARE_MANIFEST' });
    if (!body) return { refused: 'software package without a manifest' };
    const parsed = parseSoftwareManifest(body, { id: ref.version, platform: ref.platform, arch: ref.arch });
    if (!parsed.manifest) return { refused: `invalid software manifest: ${parsed.errors.join('; ')}` };
    if (!packageMatchesManifest(bytes, parsed.manifest)) return { refused: 'software package does not match its manifest (size or SHA-256)' };
    return { toSign: bytes };
  }
  return { toSign: bytes };
}

/**
 * Issue-time check for INSTALL_SOFTWARE: is there, for this platform and at
 * least one architecture, a valid manifest AND a package matching it?
 */
export async function softwarePackageAvailable(store: ArtifactStore, softwareId: string, platform: string): Promise<boolean> {
  for (const arch of ['amd64', 'arm64']) {
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', softwareId, platform, arch);
    if (!ref) return false;
    const bytes = await store.get(ref);
    if (bytes && 'toSign' in (await artifactToSign(store, ref, bytes))) return true;
  }
  return false;
}
