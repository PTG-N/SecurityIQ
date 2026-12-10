/**
 * Releases of pushed artefacts (kinds 1–5 and 8: agent binary, rule bundle,
 * YARA set, patch and query catalogues, hash set). Dependency-free, so the
 * Go interop check publishes and serves with this same code.
 *
 * Publishing (`publishRelease`):
 * 1. the kind must be a pushed kind; version, platform and arch must parse
 *    (artifact-ref.ts) and the version must be dotted numeric and strictly
 *    increasing for the tenant and kind (wire/artifact-version.ts checkRelease,
 *    SR-07): 409 otherwise, before a byte is read;
 * 2. the body is streamed to the store under the tenant's own prefix
 *    (`tenants/<uuid>/<KIND>/<version>/<platform>-<arch>`), size and SHA-256
 *    computed while writing, never overwriting;
 * 3. the registry records it. Its insert re-checks the rule under a lock
 *    (the database trigger), so two racing publishes cannot both win; the
 *    loser's bytes are removed.
 *
 * Serving (`releaseToServe`): only bytes from the device tenant's prefix
 * whose SHA-256 equals a registry row of that tenant covering the requested
 * platform/arch, signed over the securityiq-artifact-v1 bytes (SR-07).
 */
import { createHash } from 'node:crypto';
import type { Readable } from 'node:stream';
import { artifactSigningBytes } from '../wire/canonical';
import { checkRelease } from '../wire/artifact-version';
import type { ReleaseRow } from '../wire/artifact-version';
import { isPushedKind, parseArtifactRef } from './artifact-ref';
import type { ArtifactRef } from './artifact-ref';
import { PublishError } from './artifact-files';
import type { PublishArtifactInput, PublishedArtifact } from './artifact-files';

/** Where release rows live: Postgres (AgentArtifactReleaseService) or memory. */
export interface ReleaseRegistry {
  /** Every build of this tenant and kind. */
  builds(tenant: string, kind: string): Promise<ReleaseRow[]>;
  /** Record a build. Throws ReleaseConflict when the publish rule refuses it. */
  insert(tenant: string, row: ReleaseRow, actor: string): Promise<void>;
}

export class ReleaseConflict extends Error {}

/** The store operations a release needs (ArtifactStore and ArtifactFiles both fit). */
export interface ReleaseStore {
  publishArtifact(input: PublishArtifactInput): Promise<PublishedArtifact>;
  unpublishArtifact(ref: ArtifactRef): Promise<void>;
  get(ref: ArtifactRef): Promise<Buffer | null>;
}

export interface PublishReleaseInput {
  tenant: string;
  kind: string;
  version: string;
  platform?: string;
  arch?: string;
  body: Readable | AsyncIterable<Buffer>;
  declaredLength?: number;
  actor: string;
}

export async function publishRelease(store: ReleaseStore, registry: ReleaseRegistry, input: PublishReleaseInput): Promise<ReleaseRow> {
  if (!isPushedKind(input.kind)) {
    throw new PublishError(400, `${input.kind} is not a pushed artefact kind (software packages are published as software packages).`);
  }
  const ref = parseArtifactRef(input.kind, input.version, input.platform || 'any', input.arch || 'any');
  if (!ref) throw new PublishError(400, 'kind, version, platform (windows|darwin|linux|any) or arch (amd64|arm64|any) is invalid.');
  const candidate = { version: ref.version, platform: ref.platform, arch: ref.arch };
  const early = checkRelease(await registry.builds(input.tenant, ref.kind), candidate);
  if (early) throw new PublishError(409, early);

  const scoped: ArtifactRef = { ...ref, tenant: input.tenant };
  let stored: PublishedArtifact;
  try {
    stored = await store.publishArtifact({ ref: scoped, body: input.body, declaredLength: input.declaredLength });
  } catch (err) {
    // Bytes under the tenant's own prefix that no registry row names (the
    // rule above passed) are left by an earlier attempt whose transaction
    // rolled back: only this tenant writes there, so replace them once. A
    // racing publish of the same version can at worst leave a row whose
    // bytes do not match, which releaseToServe refuses (fail closed).
    if (!(err instanceof PublishError) || err.status !== 409) throw err;
    await store.unpublishArtifact(scoped);
    stored = await store.publishArtifact({ ref: scoped, body: input.body, declaredLength: input.declaredLength });
  }
  const row: ReleaseRow = { kind: ref.kind, ...candidate, sha256: stored.sha256, size: stored.size };
  try {
    await registry.insert(input.tenant, row, input.actor);
  } catch (err) {
    await store.unpublishArtifact(scoped);
    if (err instanceof ReleaseConflict) throw new PublishError(409, err.message);
    throw err;
  }
  return row;
}

/**
 * What to send for a pushed kind requested by a device of `tenant`, or why
 * not (the caller answers 404 either way).
 */
export async function releaseToServe(
  store: ReleaseStore, rows: ReleaseRow[], tenant: string, ref: ArtifactRef,
): Promise<{ bytes: Buffer; toSign: Buffer } | { refused: string }> {
  if (!isPushedKind(ref.kind)) return { refused: 'not a pushed artefact kind' };
  const covering = rows.filter((r) => r.kind === ref.kind && r.version === ref.version
    && (r.platform === ref.platform || r.platform === 'any') && (r.arch === ref.arch || r.arch === 'any'));
  if (!covering.length) return { refused: 'no release of this version published by the device tenant' };
  const bytes = await store.get({ ...ref, tenant });
  if (!bytes) return { refused: 'release bytes missing from storage' };
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (!covering.some((r) => r.sha256 === sha256 && r.size === bytes.length)) return { refused: 'stored bytes do not match the published SHA-256' };
  return { bytes, toSign: artifactSigningBytes({ kind: ref.kind, version: ref.version, platform: ref.platform, arch: ref.arch, body: bytes }) };
}

/** In-memory registry (self-checks and specs), with the trigger's rule. */
export class MemoryReleaseRegistry implements ReleaseRegistry {
  readonly rows = new Map<string, ReleaseRow[]>();

  async builds(tenant: string, kind: string): Promise<ReleaseRow[]> {
    return [...(this.rows.get(`${tenant}/${kind}`) ?? [])];
  }

  async insert(tenant: string, row: ReleaseRow, _actor: string): Promise<void> {
    const key = `${tenant}/${row.kind}`;
    const existing = this.rows.get(key) ?? [];
    const bad = checkRelease(existing, row);
    if (bad) throw new ReleaseConflict(bad);
    this.rows.set(key, [...existing, row]);
  }

  /** Every row of a tenant (all kinds). */
  forTenant(tenant: string): ReleaseRow[] {
    return [...this.rows.entries()].filter(([k]) => k.startsWith(`${tenant}/`)).flatMap(([, v]) => v);
  }
}

