// Writes content/detections/library.json (library version, SHA-256 of every
// rule and test file, counts by tactic) and the counts table in
// content/detections/README.md. CI (agent go test and API jest) recomputes
// both and fails when they are stale: run this after changing a rule.
//
//   node tools/detection-content/manifest.mjs [--check]
//
// Node 22, no dependencies. Never part of the agent or an installer.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'content', 'detections');
const LIBRARY_VERSION = '1.0.0';
const TACTICS = ['reconnaissance', 'resource_development', 'initial_access', 'execution', 'persistence', 'privilege_escalation',
  'defense_evasion', 'credential_access', 'discovery', 'lateral_movement', 'collection', 'command_and_control', 'exfiltration', 'impact'];

const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');

export function buildManifest(root = ROOT) {
  const rules = {};
  const counts = {};
  for (const platform of ['windows', 'linux', 'darwin']) {
    let names = [];
    try { names = readdirSync(join(root, 'rules', platform)).filter((n) => n.endsWith('.json')).sort(); } catch { continue; }
    for (const n of names) {
      const id = n.slice(0, -5);
      const rel = `rules/${platform}/${n}`;
      const r = JSON.parse(readFileSync(join(root, rel), 'utf8'));
      if (r.id !== id) throw new Error(`${rel}: id ${r.id} does not match the file name`);
      rules[id] = { rule: rel, rule_sha256: sha(join(root, rel)), test: `tests/${id}.json`, test_sha256: sha(join(root, 'tests', `${id}.json`)),
        platform, tactic: r.attack.tactic, technique: r.attack.technique };
      counts[platform] ??= Object.fromEntries(TACTICS.map((t) => [t, 0]));
      counts[platform][r.attack.tactic] += 1;
    }
  }
  const sorted = Object.fromEntries(Object.keys(rules).sort().map((k) => [k, rules[k]]));
  return { format: 'securityiq.detection-library/v1', version: LIBRARY_VERSION, total: Object.keys(sorted).length, counts, rules: sorted };
}

export function countsTable(m) {
  const plats = Object.keys(m.counts);
  const lines = [`| Tactic | ${plats.join(' | ')} |`, `| --- | ${plats.map(() => '---').join(' | ')} |`];
  for (const t of TACTICS) {
    if (plats.every((p) => !m.counts[p][t])) continue;
    lines.push(`| ${t} | ${plats.map((p) => m.counts[p][t]).join(' | ')} |`);
  }
  lines.push(`| **total** | ${plats.map((p) => Object.values(m.counts[p]).reduce((a, b) => a + b, 0)).join(' | ')} |`);
  return lines.join('\n');
}

const BEGIN = '<!-- counts:begin -->';
const END = '<!-- counts:end -->';

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const m = buildManifest();
  const text = JSON.stringify(m, null, 2) + '\n';
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
  const a = readme.indexOf(BEGIN), b = readme.indexOf(END);
  if (a < 0 || b < a) throw new Error('README.md lacks the counts markers');
  const nextReadme = `${readme.slice(0, a + BEGIN.length)}\n${countsTable(m)}\n${readme.slice(b)}`;
  if (process.argv.includes('--check')) {
    const cur = readFileSync(join(ROOT, 'library.json'), 'utf8');
    if (cur !== text || readme !== nextReadme) { console.error('content/detections/library.json or README.md is stale: run node tools/detection-content/manifest.mjs'); process.exit(1); }
    console.log(`library ${m.version}: ${m.total} rules, manifest current`);
  } else {
    writeFileSync(join(ROOT, 'library.json'), text);
    writeFileSync(join(ROOT, 'README.md'), nextReadme);
    console.log(`library ${m.version}: ${m.total} rules written`);
  }
}
