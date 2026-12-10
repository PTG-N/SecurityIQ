import { Inject, Injectable } from '@nestjs/common';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from '../agent-control.config';
import type { ArtifactKind, ArtifactRef } from './artifact-ref';
import { ArtifactFiles, PublishError } from './artifact-files';
import type { AzureBlobArtifactFiles } from './azure-blob-stores';
import type { OpenedArtifact, PublishArtifactInput, PublishSoftwareInput, PublishedArtifact, PublishedSoftware } from './artifact-files';

export { ARTIFACT_KINDS, ARTIFACT_MAX_BYTES, parseArtifactRef } from './artifact-ref';
export type { ArtifactKind, ArtifactRef } from './artifact-ref';
export { artifactToSign, prepareSoftwarePackage, sendSoftwarePackage, softwarePackageAvailable } from './artifact-serving';
export { PublishError } from './artifact-files';
export type { OpenedArtifact, PublishArtifactInput, PublishSoftwareInput, PublishedArtifact, PublishedSoftware } from './artifact-files';

/**
 * Where artefact bytes come from. The control plane signs whatever the store
 * returns from get() with the command key, and serves open() streams (software
 * packages) unsigned once they match their signed manifest, so the store is
 * trusted to hold only artefacts the release process approved.
 * TODO(control-plane): object-storage implementation with release-lane
 * provenance; precomputed signatures so the key is not used per download.
 */
export abstract class ArtifactStore {
  /** In-memory bytes of a small, raw-signed kind. Null for software packages. */
  abstract get(ref: ArtifactRef): Promise<Buffer | null>;

  /** A software package opened for streaming, with the size and SHA-256 of what it yields. */
  abstract open(ref: ArtifactRef): Promise<OpenedArtifact | null>;

  /** Size of the artefact that would be served, without reading it (issue-time checks). */
  abstract stat(ref: ArtifactRef): Promise<{ size: number } | null>;

  /** Largest artefact of this kind that is served or accepted on upload. */
  abstract maxBytes(kind: ArtifactKind): number;

  /** Store an uploaded package and its generated manifest (admin upload). */
  async publishSoftwarePackage(_input: PublishSoftwareInput): Promise<PublishedSoftware> {
    throw new PublishError(501, 'This artefact store does not accept uploads.');
  }

  /** Store the bytes of a pushed-artefact release under its tenant's prefix (artifact-release.ts). */
  async publishArtifact(_input: PublishArtifactInput): Promise<PublishedArtifact> {
    throw new PublishError(501, 'This artefact store does not accept uploads.');
  }

  /** Remove the bytes of a release the registry refused after they were stored. */
  async unpublishArtifact(_ref: ArtifactRef): Promise<void> {
    return undefined;
  }

  /** Whether an artefact would be served, without reading it. */
  async exists(ref: ArtifactRef): Promise<boolean> {
    return (await this.stat(ref)) !== null;
  }
}

/**
 * Development store: `<AGENT_ARTIFACT_DIR>/<KIND>/<version>/<platform>-<arch>`,
 * falling back to `<platform>-any` then `any-any` (artifact-files.ts).
 */
@Injectable()
export class FilesystemArtifactStore extends ArtifactStore {
  private readonly files: ArtifactFiles;

  constructor(@Inject(AGENT_CONTROL_CONFIG) config: AgentControlConfig) {
    super();
    this.files = new ArtifactFiles(config.artifactDir, { softwarePackageMaxBytes: config.softwarePackageMaxBytes });
  }

  get(ref: ArtifactRef) { return this.files.get(ref); }
  open(ref: ArtifactRef) { return this.files.open(ref); }
  stat(ref: ArtifactRef) { return this.files.stat(ref); }
  maxBytes(kind: ArtifactKind) { return this.files.maxBytes(kind); }
  publishSoftwarePackage(input: PublishSoftwareInput) { return this.files.publishSoftwarePackage(input); }
  publishArtifact(input: PublishArtifactInput) { return this.files.publishArtifact(input); }
  unpublishArtifact(ref: ArtifactRef) { return this.files.unpublishArtifact(ref); }
}

/**
 * Azure Blob store (AGENT_STORAGE_BACKEND=azure-blob):
 * `<container>/<prefix>artifacts/<KIND>/<version>/<platform>-<arch>`, same
 * fallback (azure-blob-stores.ts). Built by the module's factory.
 */
export class BlobArtifactStore extends ArtifactStore {
  constructor(private readonly files: AzureBlobArtifactFiles) {
    super();
  }

  get(ref: ArtifactRef) { return this.files.get(ref); }
  open(ref: ArtifactRef) { return this.files.open(ref); }
  stat(ref: ArtifactRef) { return this.files.stat(ref); }
  maxBytes(kind: ArtifactKind) { return this.files.maxBytes(kind); }
  publishSoftwarePackage(input: PublishSoftwareInput) { return this.files.publishSoftwarePackage(input); }
  publishArtifact(input: PublishArtifactInput) { return this.files.publishArtifact(input); }
  unpublishArtifact(ref: ArtifactRef) { return this.files.unpublishArtifact(ref); }
}
