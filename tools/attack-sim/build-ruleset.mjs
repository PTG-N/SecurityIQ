// Builds a securityiq.detection-rules/v1 rule set with every library rule of
// one platform `active`, for the attack-simulation harness and the test
// control plane (devcp signs it when the agent fetches it). The agent
// validates it like any pushed set. Disposable machines only.
//
//   node tools/attack-sim/build-ruleset.mjs --platform windows --version 1.123 --out <file>
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const arg = (name) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : undefined; };
const platform = arg('platform'), version = arg('version'), out = arg('out');
if (!['windows', 'linux'].includes(platform) || !/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(version ?? '') || !out) {
  console.error('usage: build-ruleset.mjs --platform windows|linux --version <v> --out <file>');
  process.exit(2);
}
const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'content', 'detections');
const lib = JSON.parse(readFileSync(join(root, 'library.json'), 'utf8'));
const rules = readdirSync(join(root, 'rules', platform)).filter((n) => n.endsWith('.json')).sort()
  .map((n) => ({ ...JSON.parse(readFileSync(join(root, 'rules', platform, n), 'utf8')), lifecycle: 'active' }));
const doc = { format: 'securityiq.detection-rules/v1', version, issued_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), library_version: lib.version, rules, exceptions: [] };
writeFileSync(out, JSON.stringify(doc));
console.log(`rule set ${version}: ${rules.length} ${platform} rules active (library ${lib.version})`);
