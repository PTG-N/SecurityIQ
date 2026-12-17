// node --experimental-strip-types --test apps/security-web/src/lib/netscan.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JOB_STATUS_STYLE, NETSCAN_PROFILES, errorText, splitTargets } from './netscan.ts';

test('targets split on commas, spaces and new lines, without duplicates', () => {
  assert.deepEqual(splitTargets(' 10.0.0.0/24, app01.corp.example\n10.0.1.5;10.0.0.0/24 '), ['10.0.0.0/24', 'app01.corp.example', '10.0.1.5']);
  assert.deepEqual(splitTargets(''), []);
});

test('profiles are the closed set the scanner accepts', () => {
  assert.deepEqual(NETSCAN_PROFILES.map((p) => p.id).sort(), ['discovery', 'standard', 'tls-only', 'web']);
  for (const s of ['pending_approval', 'approved', 'dispatched', 'running', 'completed', 'partial', 'failed', 'refused', 'expired', 'cancelled']) {
    assert.ok(JOB_STATUS_STYLE[s], s);
  }
});

test('errors show the API problem detail', () => {
  assert.equal(errorText({ problem: { detail: '8.8.8.8 is outside every approved scan range' } }), '8.8.8.8 is outside every approved scan range');
  assert.equal(errorText({ problem: { message: ['a', 'b'] } }), 'a; b');
  assert.equal(errorText(new Error('boom')), 'boom');
});
