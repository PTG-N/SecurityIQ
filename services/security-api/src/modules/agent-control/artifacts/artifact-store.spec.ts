import { createHash } from 'crypto';
import { mkdirSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from '../agent-control.config';
import { manifestSigningBytes } from '../wire/software-manifest';
import {
  ARTIFACT_KINDS, ARTIFACT_MAX_BYTES, FilesystemArtifactStore, artifactToSign, parseArtifactRef, softwarePackageAvailable,
} from './artifact-store';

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

describe('software manifest and package serving (decision 4)', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-sw-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const pkg = Buffer.from('msi package bytes');
  const put = (kind: string, id: string, leaf: string, data: Buffer | string) => {
    mkdirSync(join(dir, kind, id), { recursive: true });
    writeFileSync(join(dir, kind, id, leaf), data);
  };
  const manifest = (over: object = {}) => JSON.stringify({ id: 'vlc', platform: 'windows', format: 'msi',
    sha256: createHash('sha256').update(pkg).digest('hex'), size: pkg.length, product: { name: 'VLC' },
    uninstall: { msi_product_code: '{12345678-1234-1234-1234-123456789ABC}' }, ...over });

  it('signs a manifest over its signing bytes and a matching package raw; refuses a mismatched package', async () => {
    const store = new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir }));
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows-any', manifest());
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows-any', pkg);
    const mref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows', 'amd64')!;
    const mbytes = (await store.get(mref))!;
    expect(await artifactToSign(store, mref, mbytes)).toEqual({ toSign: manifestSigningBytes(mbytes) });
    const pref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'vlc', 'windows', 'amd64')!;
    expect(await artifactToSign(store, pref, pkg)).toEqual({ toSign: pkg });
    expect(await artifactToSign(store, pref, Buffer.from('tampered package!'))).toMatchObject({ refused: expect.stringMatching(/does not match/) });
    expect(await softwarePackageAvailable(store, 'vlc', 'windows')).toBe(true);
    expect(await softwarePackageAvailable(store, 'vlc', 'linux')).toBe(false);
    // Other kinds stay raw.
    const rref = parseArtifactRef('ARTIFACT_KIND_RULE_BUNDLE', '2')!;
    expect(await artifactToSign(store, rref, Buffer.from('x'))).toEqual({ toSign: Buffer.from('x') });
  });

  it('refuses an invalid manifest, a package without a manifest, and a manifest for another platform', async () => {
    const store = new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir }));
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'orphan', 'any-any', pkg);
    const oref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'orphan', 'windows', 'amd64')!;
    expect(await artifactToSign(store, oref, pkg)).toMatchObject({ refused: expect.stringMatching(/without a manifest/) });
    expect(await softwarePackageAvailable(store, 'orphan', 'windows')).toBe(false);

    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'any-any', manifest({ uninstall: {} }));
    const mref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'windows', 'amd64')!;
    expect(await artifactToSign(store, mref, (await store.get(mref))!)).toMatchObject({ refused: expect.stringMatching(/msi_product_code/) });

    const lref = parseArtifactRef('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'vlc', 'linux', 'amd64')!;
    expect(await artifactToSign(store, lref, Buffer.from(manifest()))).toMatchObject({ refused: expect.stringMatching(/platform 'windows'/) });
    expect(ARTIFACT_MAX_BYTES.ARTIFACT_KIND_SOFTWARE_MANIFEST).toBe(64 * 1024);
    expect(ARTIFACT_KINDS).toContain('ARTIFACT_KIND_SOFTWARE_MANIFEST');
  });
});
