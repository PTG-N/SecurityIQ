// Decision 13: the console presents the SecurityIQ agent only. No page,
// component or helper may name the open-source tools it replaced.
// Run: node --test apps/security-web/src/lib/no-open-source.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');
const FORBIDDEN = /wazuh|greenbone|openvas|\bgvm\b|\bawx\b|ansible|velociraptor|osquery|clamav|netbird|openziti|headscale|nuclei/i;

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return files(p);
    return /\.(tsx?|css)$/.test(name) ? [p] : [];
  });
}

test('no console source names an open-source tool', () => {
  const hits = [];
  for (const f of files(SRC)) {
    readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
      if (FORBIDDEN.test(line)) hits.push(`${f.slice(SRC.length + 1)}:${i + 1}: ${line.trim().slice(0, 120)}`);
    });
  }
  assert.deepEqual(hits, []);
});

test('the console no longer calls the removed integration or scan routes', () => {
  // Decision 15 rebuilt two of these paths on the SecurityIQ agent's own
  // records: the incumbent-to-SecurityIQ coverage map and the inventory sync.
  // Only those exact routes are allowed; every other use still fails.
  const rebuilt = ['/api/v1/integrations/coverage', '/api/v1/endpoint-management/sync'];
  const all = files(SRC).map((f) => readFileSync(f, 'utf8')).join('\n').split(rebuilt[0]).join('').split(rebuilt[1]).join('');
  // '/vulnerability/scans' is served again by the SecurityIQ scanner (decision 15).
  for (const route of ['/api/v1/integrations', '/vulnerability/nuclei', '/vulnerability/trivy', '/vulnerability/greenbone', '/endpoint-management/sync']) {
    assert.ok(!all.includes(route), `still calls ${route}`);
  }
});
