import { mkdirSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from '../agent-control.config';
import { ARTIFACT_KINDS, ARTIFACT_MAX_BYTES, FilesystemArtifactStore, parseArtifactRef } from './artifact-store';

describe('artefact kinds', () => {
  it('include the software package kind (proto ARTIFACT_KIND_SOFTWARE_PACKAGE = 6)', () => {
    expect(ARTIFACT_KINDS).toContain('ARTIFACT_KIND_SOFTWARE_PACKAGE');
    expect(ARTIFACT_MAX_BYTES.ARTIFACT_KIND_SOFTWARE_PACKAGE).toBe(100 * 1024 * 1024);
    expect(parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', '7zip.7zip-24.08', 'windows', 'amd64'))
      .toEqual({ kind: 'ARTIFACT_KIND_SOFTWARE_PACKAGE', version: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' });
  });

  it.each([
    ['ARTIFACT_KIND_SCRIPT', '1'],
    ['ARTIFACT_KIND_SOFTWARE_PACKAGE', '../x'],
    ['ARTIFACT_KIND_SOFTWARE_PACKAGE', 'a'.repeat(65)],
  ])('refuses %s %s', (kind, version) => {
    expect(parseArtifactRef(kind as string, version as string)).toBeNull();
  });
});

describe('FilesystemArtifactStore', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-art-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('serves a software package by softwareId with platform fallback, within the agent limit', async () => {
    const store = new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir }));
    mkdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc'), { recursive: true });
    writeFileSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any'), 'msi bytes');
    const ref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!;
    expect((await store.get(ref))?.toString()).toBe('msi bytes');
    expect(await store.exists(ref)).toBe(true);
    expect(await store.exists(parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'linux', 'amd64')!)).toBe(false);

    // Larger than the agent accepts: not served (sparse file, no real 100 MB written).
    mkdirSync(join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'huge'), { recursive: true });
    const huge = join(dir, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'huge', 'any-any');
    writeFileSync(huge, '');
    truncateSync(huge, ARTIFACT_MAX_BYTES.ARTIFACT_KIND_SOFTWARE_PACKAGE + 1);
    const hugeRef = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'huge')!;
    expect(await store.exists(hugeRef)).toBe(false);
    expect(await store.get(hugeRef)).toBeNull();
  });
});
