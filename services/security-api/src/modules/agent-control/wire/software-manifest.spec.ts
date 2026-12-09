import { createHash, generateKeyPairSync } from 'crypto';
import {
  DEFAULT_MAX_PACKAGE_BYTES, GOLDEN_MANIFEST_BODY, GOLDEN_MANIFEST_SIGNING_BYTES, manifestSigningBytes, packageMatchesManifest, parseSoftwareManifest,
} from './software-manifest';
import { commandPublicKeyBytes, signWithKey, verifyCommandSignature } from './sigkey';

const pkg = Buffer.from('package bytes');
const valid = (over: Record<string, unknown> = {}) => ({
  id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64', format: 'msi',
  sha256: createHash('sha256').update(pkg).digest('hex'), size: pkg.length,
  product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' },
  uninstall: { msi_product_code: '{23170F69-40C1-2702-2408-000001000000}' }, ...over,
});
const body = (o: object) => Buffer.from(JSON.stringify(o));

describe('software manifest signing bytes (decision 4)', () => {
  it('matches the golden vector shared with the agent', () => {
    expect(manifestSigningBytes(Buffer.from(GOLDEN_MANIFEST_BODY)).toString('utf8')).toBe(GOLDEN_MANIFEST_SIGNING_BYTES);
    expect(GOLDEN_MANIFEST_SIGNING_BYTES).toBe('31:securityiq-software-manifest-v1\n10:{"id":"x"}\n');
    // Lengths are bytes, not characters.
    expect(manifestSigningBytes(Buffer.from('é')).toString('utf8')).toBe('31:securityiq-software-manifest-v1\n2:é\n');
  });

  it('a raw signature over the body is NOT a manifest signature (domain separation)', () => {
    for (const key of [generateKeyPairSync('ed25519').privateKey, generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey]) {
      const b = body(valid());
      const pub = commandPublicKeyBytes(key);
      expect(verifyCommandSignature(pub, manifestSigningBytes(b), signWithKey(key, manifestSigningBytes(b)))).toBe(true);
      expect(verifyCommandSignature(pub, manifestSigningBytes(b), signWithKey(key, b))).toBe(false);
    }
  });
});

describe('manifest validation mirrors the agent', () => {
  it('accepts a complete manifest, with or without arch', () => {
    expect(parseSoftwareManifest(body(valid()), { id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' }).errors).toEqual([]);
    expect(parseSoftwareManifest(body(valid({ arch: undefined })), { id: '7zip.7zip-24.08', platform: 'windows', arch: 'arm64' }).errors).toEqual([]);
    expect(parseSoftwareManifest(body(valid({ format: 'deb', platform: 'linux', uninstall: {} })), { id: '7zip.7zip-24.08', platform: 'linux' }).errors).toEqual([]);
  });

  it.each([
    ['another id', valid({ id: 'vlc' }), /not '7zip/],
    ['another platform', valid({ platform: 'linux' }), /platform 'linux'/],
    ['another arch', valid({ arch: 'arm64' }), /architecture 'arm64'/],
    ['unknown format', valid({ format: 'exe' }), /format/],
    ['upper-case sha256', valid({ sha256: 'AB'.repeat(32) }), /sha256/],
    ['zero size', valid({ size: 0 }), /size/],
    ['size over the default 2 GB cap', valid({ size: 2 * 1024 ** 3 + 1 }), /size must be 1–2147483648/],
    ['no product name', valid({ product: {} }), /product\.name/],
    ['MSI without product code', valid({ uninstall: {} }), /MSI manifest must carry/],
    ['malformed product code', valid({ uninstall: { msi_product_code: 'not-a-guid' } }), /GUID/],
  ])('refuses %s', (_n, m, re) => {
    expect(parseSoftwareManifest(body(m as object), { id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' }).errors.join('; '))
      .toMatch(re as RegExp);
  });

  it('accepts sizes up to the 2 GB default (the agent streams packages) and honours a configured cap', () => {
    expect(DEFAULT_MAX_PACKAGE_BYTES).toBe(2 * 1024 ** 3);
    const expectFor = { id: '7zip.7zip-24.08', platform: 'windows', arch: 'amd64' };
    expect(parseSoftwareManifest(body(valid({ size: 150 * 1024 * 1024 })), expectFor).errors).toEqual([]);
    expect(parseSoftwareManifest(body(valid({ size: 2 * 1024 ** 3 })), expectFor).errors).toEqual([]);
    expect(parseSoftwareManifest(body(valid({ size: 150 * 1024 * 1024 })), { ...expectFor, maxPackageBytes: 100 * 1024 * 1024 }).errors.join())
      .toMatch(/size must be 1–104857600/);
  });

  it('refuses non-JSON and oversized bodies', () => {
    expect(parseSoftwareManifest(Buffer.from('nope'), { id: 'x' }).errors).toEqual(['manifest is not JSON']);
    expect(parseSoftwareManifest(Buffer.alloc(64 * 1024 + 1, 0x20), { id: 'x' }).errors[0]).toMatch(/bytes/);
  });

  it('checks package bytes against size and SHA-256', () => {
    const m = parseSoftwareManifest(body(valid()), { id: '7zip.7zip-24.08' }).manifest!;
    expect(packageMatchesManifest(pkg, m)).toBe(true);
    expect(packageMatchesManifest(Buffer.from('package bytez'), m)).toBe(false);
    expect(packageMatchesManifest(Buffer.concat([pkg, Buffer.from('x')]), m)).toBe(false);
  });
});
