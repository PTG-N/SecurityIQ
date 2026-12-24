// node --test tools/attack-sim/check.mjs
// The harness runners implement exactly the steps scenarios.json names, the
// Linux argv equal the emulated command lines the Go test checks against the
// library, and the rule-set builder produces a valid-looking set.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LINUX_STEPS } from './linux/attack-sim.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const sc = JSON.parse(readFileSync(join(here, 'scenarios.json'), 'utf8'));

test('every Linux step is hard-coded with the argv the Go test checks', () => {
  for (const s of sc.linux) {
    assert.ok(LINUX_STEPS[s.step], `no step ${s.step}`);
    assert.deepEqual(LINUX_STEPS[s.step], s.emulates[0].argv, s.id);
  }
  assert.equal(Object.keys(LINUX_STEPS).length, sc.linux.length);
});

test('every Windows step is implemented in the runner', () => {
  const ps = readFileSync(join(here, 'windows', 'Invoke-SiqAttackSim.ps1'), 'utf8');
  for (const s of sc.windows) assert.ok(ps.includes(`'${s.step}' {`), `runner lacks step ${s.step}`);
  assert.match(ps, /SIQ_DISPOSABLE_MACHINE/);
});

test('the rule-set builder writes every library rule of the platform as active', () => {
  const dir = mkdtempSync(join(tmpdir(), 'siq-rs-'));
  try {
    const out = join(dir, 'set.json');
    execFileSync(process.execPath, [join(here, 'build-ruleset.mjs'), '--platform', 'linux', '--version', '1.42', '--out', out]);
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    assert.equal(doc.format, 'securityiq.detection-rules/v1');
    assert.equal(doc.version, '1.42');
    assert.ok(doc.rules.length >= 10 && doc.rules.every((r) => r.lifecycle === 'active' && r.platforms.includes('linux')));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
