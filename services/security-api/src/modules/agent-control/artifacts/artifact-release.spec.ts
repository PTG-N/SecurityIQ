import { createHash, generateKeyPairSync, sign, verify } from 'crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Readable } from 'stream';
import { artifactSigningBytes } from '../wire/canonical';
import { ArtifactFiles, PublishError } from './artifact-files';
import { MemoryReleaseRegistry, publishRelease, releaseToServe } from './artifact-release';

const T1 = '11111111-1111-4111-8111-111111111111';
const T2 = '22222222-2222-4222-8222-222222222222';
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const body = (s: string) => Readable.from([Buffer.from(s)]);

describe('pushed artefact releases (SR-07)', () => {
  let dir: string;
  let files: ArtifactFiles;
  let reg: MemoryReleaseRegistry;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'siq-rel-'));
    files = new ArtifactFiles(dir);
    reg = new MemoryReleaseRegistry();
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const publish = (tenant: string, kind: string, version: string, content: string, platform = 'any', arch = 'any') =>
    publishRelease(files, reg, { tenant, kind, version, platform, arch, body: body(content), actor: 'op' });

  it('publishes a hash set (kind 8) under the tenant prefix with the computed SHA-256 and size', async () => {
    const row = await publish(T1, 'ARTIFACT_KIND_HASH_SET', '2026.12.10.1', '{"entries":[]}');
    expect(row).toEqual({ kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.10.1', platform: 'any', arch: 'any', sha256: sha(Buffer.from('{"entries":[]}')), size: 14 });
    expect(existsSync(join(dir, 'tenants', T1, 'ARTIFACT_KIND_HASH_SET', '2026.12.10.1', 'any-any'))).toBe(true);
    expect(existsSync(join(dir, 'ARTIFACT_KIND_HASH_SET'))).toBe(false);
  });

  it('refuses a non-increasing version per tenant and kind (409), before storing anything', async () => {
    await publish(T1, 'ARTIFACT_KIND_RULE_BUNDLE', '5', 'a');
    for (const v of ['4', '5', '5.0', '1.99']) {
      const err = await publish(T1, 'ARTIFACT_KIND_RULE_BUNDLE', v, 'b').catch((e) => e);
      expect(err).toBeInstanceOf(PublishError);
      expect(err.status).toBe(409);
    }
    expect(existsSync(join(dir, 'tenants', T1, 'ARTIFACT_KIND_RULE_BUNDLE', '4'))).toBe(false);
    // Another kind and another tenant are independent.
    await publish(T1, 'ARTIFACT_KIND_HASH_SET', '1', 'c');
    await publish(T2, 'ARTIFACT_KIND_RULE_BUNDLE', '5', 'other tenant');
    await publish(T1, 'ARTIFACT_KIND_RULE_BUNDLE', '5.1', 'd');
  });

  it('a racing publish refused by the registry leaves no bytes behind', async () => {
    const racing = new MemoryReleaseRegistry();
    const real = racing.insert.bind(racing);
    // Another publish of version 7 wins between our check and our insert.
    racing.insert = async (tenant, row, actor) => {
      await real(tenant, { ...row, sha256: 'ff'.repeat(32) }, actor);
      return real(tenant, row, actor);
    };
    const err = await publishRelease(files, racing, { tenant: T1, kind: 'ARTIFACT_KIND_YARA_SET', version: '7', body: body('x'), actor: 'op' }).catch((e) => e);
    expect(err.status).toBe(409);
    expect(existsSync(join(dir, 'tenants', T1, 'ARTIFACT_KIND_YARA_SET', '7', 'any-any'))).toBe(false);
  });

  it.each([
    ['ARTIFACT_KIND_SOFTWARE_PACKAGE', '1', /not a pushed artefact kind/],
    ['ARTIFACT_KIND_HASH_SET', 'latest', /dotted numeric/],
    ['ARTIFACT_KIND_HASH_SET', '../1', /invalid/],
  ])('refuses %s %s', async (kind, version, re) => {
    await expect(publish(T1, kind as string, version as string, 'x')).rejects.toThrow(re as RegExp);
  });

  it('serves only the device tenant\'s release, signed over securityiq-artifact-v1 bytes; tampered bytes are refused', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    await publish(T1, 'ARTIFACT_KIND_HASH_SET', '3', 'hash set of tenant 1');
    const ref = { kind: 'ARTIFACT_KIND_HASH_SET' as const, version: '3', platform: 'linux', arch: 'amd64' };
    const served = await releaseToServe(files, reg.forTenant(T1), T1, ref);
    if ('refused' in served) throw new Error(served.refused);
    expect(served.bytes.toString()).toBe('hash set of tenant 1');
    expect(served.toSign).toEqual(artifactSigningBytes({ ...ref, body: served.bytes }));
    expect(verify(null, served.toSign, publicKey, sign(null, served.toSign, privateKey))).toBe(true);

    // Tenant 2 has no such release: nothing, even though tenant 1's bytes exist.
    expect(await releaseToServe(files, reg.forTenant(T2), T2, ref)).toEqual({ refused: 'no release of this version published by the device tenant' });
    // Bytes changed in storage after publishing: refused.
    writeFileSync(join(dir, 'tenants', T1, 'ARTIFACT_KIND_HASH_SET', '3', 'any-any'), 'hash set of tenant X');
    expect(await releaseToServe(files, reg.forTenant(T1), T1, ref)).toEqual({ refused: 'stored bytes do not match the published SHA-256' });
  });

  it('caps the body at the kind limit (hash set: 50 MiB) without storing it', async () => {
    const err = await publishRelease(files, reg, {
      tenant: T1, kind: 'ARTIFACT_KIND_QUERY_CATALOGUE', version: '1', body: Readable.from([Buffer.alloc(5 * 1024 * 1024 + 1)]), actor: 'op',
    }).catch((e) => e);
    expect(err.status).toBe(413);
    expect(existsSync(join(dir, 'tenants', T1, 'ARTIFACT_KIND_QUERY_CATALOGUE', '1', 'any-any'))).toBe(false);
    expect(await reg.builds(T1, 'ARTIFACT_KIND_QUERY_CATALOGUE')).toEqual([]);
  });

  it('replaces orphaned bytes (no registry row) left by a rolled-back attempt', async () => {
    const orphanDir = join(dir, 'tenants', T1, 'ARTIFACT_KIND_RULE_BUNDLE', '9');
    require('fs').mkdirSync(orphanDir, { recursive: true });
    writeFileSync(join(orphanDir, 'any-any'), 'orphan');
    const row = await publish(T1, 'ARTIFACT_KIND_RULE_BUNDLE', '9', 'real');
    expect(row.sha256).toBe(sha(Buffer.from('real')));
  });
});
