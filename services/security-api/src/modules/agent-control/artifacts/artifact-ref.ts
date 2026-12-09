/**
 * Artefact kinds, per-kind size limits and request validation. Dependency-free
 * (Node standard library only) so the self-check and the Go interop check can
 * run the serving code without node_modules.
 */
import { DEFAULT_MAX_PACKAGE_BYTES } from '../wire/software-manifest';

export const ARTIFACT_KINDS = [
  'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
  'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE',
  // Decision 4: an approved software package; version = the softwareId of
  // INSTALL_SOFTWARE. Streamed from storage and NOT signed: the signed
  // manifest binds its SHA-256 and size (WIRE.md "Software packages").
  'ARTIFACT_KIND_SOFTWARE_PACKAGE',
  // Its signed manifest (proto 7): JSON, signed over the
  // securityiq-software-manifest-v1 signing bytes, not raw. See
  // wire/software-manifest.ts.
  'ARTIFACT_KIND_SOFTWARE_MANIFEST',
] as const;
export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

/** The streamed kind. Every other kind is read into memory and signed raw. */
export const SOFTWARE_PACKAGE_KIND: ArtifactKind = 'ARTIFACT_KIND_SOFTWARE_PACKAGE';
export const SOFTWARE_MANIFEST_KIND: ArtifactKind = 'ARTIFACT_KIND_SOFTWARE_MANIFEST';

/**
 * Largest artefact the agent accepts per kind (internal/agent/update.go
 * artifactLimits). Serving more is pointless: the agent refuses it.
 *
 * Every kind except software packages is held in memory and signed raw, so
 * these are also the server's in-memory limits. Software packages are
 * streamed (never loaded) and verified by the agent against the signed
 * manifest; their cap is the agent's default `max_software_package_bytes`
 * (2 GB) and is configurable on the server with
 * AGENT_SOFTWARE_PACKAGE_MAX_BYTES (this table holds the default).
 */
export const ARTIFACT_MAX_BYTES: Record<ArtifactKind, number> = {
  ARTIFACT_KIND_AGENT_BINARY: 200 * 1024 * 1024,
  ARTIFACT_KIND_RULE_BUNDLE: 10 * 1024 * 1024,
  ARTIFACT_KIND_YARA_SET: 50 * 1024 * 1024,
  ARTIFACT_KIND_PATCH_CATALOGUE: 20 * 1024 * 1024,
  ARTIFACT_KIND_QUERY_CATALOGUE: 5 * 1024 * 1024,
  ARTIFACT_KIND_SOFTWARE_PACKAGE: DEFAULT_MAX_PACKAGE_BYTES,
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
