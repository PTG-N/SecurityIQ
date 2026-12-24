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
  // Proto 8 (core round 6): a prevent hash set, pushed and signed over the
  // securityiq-artifact-v1 bytes like kinds 1-5; modules read it through
  // module.VerifiedArtefacts.
  'ARTIFACT_KIND_HASH_SET',
  // Proto 9 (decision 14, batch Z): webfilter category lists, format
  // securityiq.web-categories/v1; pushed and signed like kind 8.
  'ARTIFACT_KIND_WEB_CATEGORIES',
  // Proto 10 (lane ti): threat-intelligence indicator set, format
  // securityiq.indicator-set/v1 (docs/agent/THREAT-INTEL.md 3.1); pushed and
  // signed like kind 8.
  'ARTIFACT_KIND_INDICATOR_SET',
  // Proto 11 (lane detcontent): Sigma-style behaviour rule set, format
  // securityiq.detection-rules/v1 (docs/agent/DETECTION-CONTENT.md 3).
  'ARTIFACT_KIND_DETECTION_RULES',
] as const;
export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

/**
 * Kinds announced to agents by an UpdateNotice and installed under the SR-07
 * rollback rule (internal/agent/update.go artifactLimits): every kind except
 * software packages and manifests, which INSTALL_SOFTWARE fetches on demand.
 * Published through the release registry (artifacts/artifact-release.ts).
 */
export const PUSHED_ARTIFACT_KINDS = [
  'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
  'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET',
  'ARTIFACT_KIND_WEB_CATEGORIES', 'ARTIFACT_KIND_INDICATOR_SET', 'ARTIFACT_KIND_DETECTION_RULES',
] as const satisfies readonly ArtifactKind[];
export type PushedArtifactKind = (typeof PUSHED_ARTIFACT_KINDS)[number];

export function isPushedKind(kind: string): kind is PushedArtifactKind {
  return (PUSHED_ARTIFACT_KINDS as readonly string[]).includes(kind);
}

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
  ARTIFACT_KIND_HASH_SET: 50 * 1024 * 1024,
  ARTIFACT_KIND_WEB_CATEGORIES: 50 * 1024 * 1024,
  ARTIFACT_KIND_INDICATOR_SET: 48 * 1024 * 1024,
  ARTIFACT_KIND_DETECTION_RULES: 4 * 1024 * 1024,
};

const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const PLATFORMS = ['windows', 'darwin', 'linux', 'any'];
const ARCHES = ['amd64', 'arm64', 'any'];

export interface ArtifactRef {
  kind: ArtifactKind;
  version: string;
  platform: string;
  arch: string;
  /**
   * Set for a release published through the registry: its bytes live under
   * the tenant's own prefix (`tenants/<uuid>/...`), so tenants never share or
   * squat versions. Unset: the shared layout (software, hand-placed files).
   */
  tenant?: string;
}

const TENANT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The storage path segment for a ref: `tenants/<uuid>/` or '' (shared); null if the tenant id is malformed. */
export function tenantPrefix(ref: ArtifactRef): string | null {
  if (ref.tenant === undefined) return '';
  return TENANT_RE.test(ref.tenant) ? `tenants/${ref.tenant}/` : null;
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
