/**
 * Threat-intelligence feeds from the command line (THREAT-INTEL.md 1.4):
 *
 *   node dist/modules/threat-intel/cli.js keygen <private.pem>
 *       New Ed25519 publisher key; prints the public key to register on the
 *       server (TI_BUNDLE_PUBLIC_KEYS or the console's trusted bundle keys).
 *   node dist/modules/threat-intel/cli.js build-bundle <out-dir> --key <private.pem> [--feeds a,b] [--from-dir <dir>]
 *       On a machine WITH internet access: download the built-in feeds
 *       (default: those on by default; licence-gated feeds only when named
 *       and TI_ABUSECH_AUTH_KEY is set), check each parses, and write a
 *       signed bundle. --from-dir takes files named <feed-id> instead.
 *   node dist/modules/threat-intel/cli.js verify-bundle <dir> --public-key <base64>
 *       Check the signature, every file's SHA-256 and that each parses.
 *
 * Copy the directory into TI_FEED_BUNDLE_DIR on the air-gapped server and
 * import it with POST /api/v1/integrations/threat-intel/sync {"bundle": "<name>"}.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildBundle, BundleInput, generateKey, verifyBundleDir, writeBundle } from './bundle';
import { BUILTIN_FEEDS, builtinFeed } from './catalogue';

function opt(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function fetchFile(id: string): Promise<Buffer> {
  const f = builtinFeed(id)!;
  const headers: Record<string, string> = { 'User-Agent': 'SecurityIQ-threat-intel/1' };
  if (f.auth === 'abusech') {
    if (!process.env.TI_ABUSECH_AUTH_KEY) throw new Error(`${id} needs TI_ABUSECH_AUTH_KEY (and a licence for commercial use)`);
    headers['Auth-Key'] = process.env.TI_ABUSECH_AUTH_KEY;
  }
  const res = await fetch(f.url, { headers, signal: AbortSignal.timeout(120_000) });
  if (!res.ok) throw new Error(`${id}: HTTP ${res.status}`);
  const b = Buffer.from(await res.arrayBuffer());
  if (b.length > f.maxBytes) throw new Error(`${id}: larger than ${f.maxBytes} bytes`);
  return b;
}

async function main(argv: string[]) {
  const [cmd, target, ...rest] = argv;
  if (cmd === 'keygen' && target) {
    const k = generateKey();
    writeFileSync(target, k.privatePem, { mode: 0o600 });
    console.log(JSON.stringify({ private_key: target, public_key: k.publicKey }));
    return;
  }
  if (cmd === 'build-bundle' && target) {
    const key = opt(rest, '--key');
    if (!key) throw new Error('--key <private.pem> is required');
    const feeds = (opt(rest, '--feeds')?.split(',').map((s) => s.trim()).filter(Boolean)) ?? BUILTIN_FEEDS.filter((f) => f.defaultEnabled).map((f) => f.id);
    const unknown = feeds.filter((f) => !builtinFeed(f));
    if (unknown.length) throw new Error(`unknown feed(s): ${unknown.join(', ')}`);
    const fromDir = opt(rest, '--from-dir');
    const files: BundleInput[] = [];
    for (const id of feeds) files.push({ feed: id, data: fromDir ? readFileSync(join(fromDir, id)) : await fetchFile(id) });
    const b = buildBundle(files, readFileSync(key, 'utf8'));
    writeBundle(target, b);
    console.log(JSON.stringify({ bundle: target, files: b.files.map((f) => ({ path: f.path, bytes: f.data.length })) }));
    return;
  }
  if (cmd === 'verify-bundle' && target) {
    const pk = opt(rest, '--public-key');
    if (!pk) throw new Error('--public-key <base64> is required');
    console.log(JSON.stringify({ verified: true, files: verifyBundleDir(target, pk) }, null, 2));
    return;
  }
  throw new Error('usage: cli.js keygen <private.pem> | build-bundle <out-dir> --key <private.pem> [--feeds a,b] [--from-dir dir] | verify-bundle <dir> --public-key <base64>');
}

if (require.main === module) {
  main(process.argv.slice(2)).catch((err) => { console.error((err as Error).message); process.exit(1); });
}
