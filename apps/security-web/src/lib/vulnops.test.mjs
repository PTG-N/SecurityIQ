// node --experimental-strip-types --test apps/security-web/src/lib/vulnops.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DISPOSITIONS, completenessText, dispositionBody, findingHref } from './vulnops.ts';

test('dispositions are the closed set the API accepts', () => {
  assert.deepEqual(DISPOSITIONS.map((d) => d.id), ['accepted_risk', 'false_positive', 'fixed', 'open']);
});

test('the disposition form needs a reason, and an expiry to accept a risk', () => {
  assert.match(dispositionBody('fixed', 'no', '').error, /reason/);
  assert.match(dispositionBody('accepted_risk', 'internal only', '').error, /expiry/);
  const ok = dispositionBody('accepted_risk', 'internal only', '2027-01-31');
  assert.equal(ok.body.disposition, 'accepted_risk');
  assert.match(ok.body.expires_at, /^2027-01-31T/);
  assert.equal(dispositionBody('fixed', 'patched by change 42', '2027-01-31').body.expires_at, undefined);
});

test('links and completeness text', () => {
  assert.equal(findingHref('ns:10.0.0.1:http.x:80'), '/vulnerability/findings/ns%3A10.0.0.1%3Ahttp.x%3A80');
  assert.equal(completenessText({ state: 'incomplete', reasons: ['window closed'] }), 'Incomplete: window closed');
  assert.equal(completenessText(null), '—');
});
