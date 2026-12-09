/**
 * Builds the configured storage backend (AGENT_STORAGE_BACKEND): local disk
 * (default) or Azure Blob. Dependency-free, so specs and self-checks build
 * stores exactly as the module does.
 */
import type { AgentControlConfig } from '../agent-control.config';
import type { AccessTokenSource } from '../keys/azure-key-vault';
import { ArtefactUploadStore, FilesystemArtefactUploadStore } from './artefact-upload-store';
import { ArtifactFiles } from './artifact-files';
import { AzureBlobClient } from './azure-blob';
import { AzureBlobArtefactUploadStore, AzureBlobArtifactFiles } from './azure-blob-stores';

type StorageConfig = Pick<AgentControlConfig, 'production' | 'storageBackend' | 'azureBlob' | 'artefactUploadDir' | 'artifactDir' | 'softwarePackageMaxBytes'>;

export function azureBlobClient(config: StorageConfig, container: string, tokens?: AccessTokenSource): AzureBlobClient {
  const b = config.azureBlob;
  return new AzureBlobClient({
    accountUrl: b.accountUrl, container, auth: b.auth, clientId: b.clientId,
    accountName: b.accountName, accountKey: b.accountKey, production: config.production, tokens,
  });
}

export function createArtefactUploadStore(config: StorageConfig, tokens?: AccessTokenSource): ArtefactUploadStore {
  if (config.storageBackend === 'azure-blob') {
    return new AzureBlobArtefactUploadStore(azureBlobClient(config, config.azureBlob.uploadContainer, tokens), config.azureBlob.prefix);
  }
  return new FilesystemArtefactUploadStore(config.artefactUploadDir);
}

export function createArtifactFiles(config: StorageConfig, tokens?: AccessTokenSource): ArtifactFiles | AzureBlobArtifactFiles {
  if (config.storageBackend === 'azure-blob') {
    return new AzureBlobArtifactFiles(azureBlobClient(config, config.azureBlob.artifactContainer, tokens), {
      prefix: config.azureBlob.prefix, softwarePackageMaxBytes: config.softwarePackageMaxBytes,
    });
  }
  return new ArtifactFiles(config.artifactDir, { softwarePackageMaxBytes: config.softwarePackageMaxBytes });
}
