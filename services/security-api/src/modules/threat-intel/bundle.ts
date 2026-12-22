import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BUNDLE_FORMAT, BundleManifest, readBundleDir, sha256hex, validateManifest } from '../soc/threat-intel/feeds';
import { parseBuiltin } from './parsers';
import { builtinFeed } from './catalogue';

/**
 * Signed offline bundles of built-in feeds (THREAT-INTEL.md 1.4), the
 * vuln-intel tool pattern: build on a connected machine, verify, import on
 * an air-gapped server through the soc lane's verified bundle import.
 */

export interface BundleInput { feed: string; data: Buffer }

/** Raw 32-byte Ed25519 public key (base64) of a PKCS#8 PEM private key. */
export function publicKeyB64(privatePem: string): string {
  const der = createPublicKey(createPrivateKey(privatePem)).export({ format: 'der', type: 'spki' });
  return Buffer.from(der).subarray(-32).toString('base64');
}

export function generateKey(): { privatePem: string; publicKey: string } {
  const { privateKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  return { privatePem, publicKey: publicKeyB64(privatePem) };
}

/**
 * Build the manifest and its Ed25519 signature. Every file must parse with
 * its feed's own parser and yield at least one indicator, so a broken
 * download is never signed.
 */
export function buildBundle(files: BundleInput[], privatePem: string, publisher = 'securityiq threat-intel build-bundle', now = new Date()) {
  if (!files.length) throw new Error('no feed files to bundle');
  const entries = files.map((f) => {
    const def = builtinFeed(f.feed);
    if (!def) throw new Error(`${f.feed} is not a built-in feed`);
    const parsed = parseBuiltin(f.feed, f.data);
    if (!parsed.indicators.length) throw new Error(`${f.feed}: the file holds no valid indicator (${parsed.rejectReasons.slice(0, 3).join('; ')})`);
    return { path: `${f.feed}.dat`, feed: f.feed, name: def.name, format: 'builtin' as const, sha256: sha256hex(f.data), scope: 'full' as const, valid_days: def.validDays };
  });
  const manifest: BundleManifest = validateManifest({ format: BUNDLE_FORMAT, created_at: now.toISOString(), publisher, files: entries });
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');
  const signature = cryptoSign(null, manifestBytes, createPrivateKey(privatePem));
  return { manifest: manifestBytes, signature, files: files.map((f) => ({ path: `${f.feed}.dat`, data: f.data })) };
}

export function writeBundle(dir: string, b: ReturnType<typeof buildBundle>) {
  mkdirSync(dir, { recursive: true });
  for (const f of b.files) writeFileSync(join(dir, f.path), f.data);
  writeFileSync(join(dir, 'manifest.json'), b.manifest);
  writeFileSync(join(dir, 'manifest.sig'), `${b.signature.toString('base64')}\n`);
}

/** Verify a bundle directory with one public key (base64 raw Ed25519). */
export function verifyBundleDir(dir: string, publicKey: string) {
  const raw = Buffer.from(publicKey, 'base64');
  if (raw.length !== 32) throw new Error('public key must be a raw 32-byte Ed25519 key (base64)');
  const keyId = sha256hex(raw).slice(0, 16);
  const vb = readBundleDir(dir, [{ keyId, raw }]);
  return vb.files.map((f) => {
    const parsed = f.format === 'builtin' ? parseBuiltin(f.feed, f.data) : null;
    return { path: f.path, feed: f.feed, sha256: f.sha256, indicators: parsed?.indicators.length ?? null, rejected: parsed?.rejected ?? null };
  });
}
