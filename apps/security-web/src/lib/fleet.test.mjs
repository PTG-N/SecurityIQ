// Agent Fleet console: request building and response parsing.
// Runs without node_modules:
//   node --experimental-strip-types --no-warnings --test apps/security-web/src/lib/fleet.test.mjs
// Fixtures follow agent-control-admin.controller.ts, the services it calls and
// the examples in docs/agent/DEPLOY-SERVER.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as core from './fleet-core.ts';
import { PILOT_POLICY_TEMPLATE } from './fleet-pilot-policy.ts';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '../../../..');
const A = '/api/v1/agent-control/admin';
const R = core.fleetRequests;

test('existing admin routes: method, path, body', () => {
  assert.deepEqual(R.readiness(), { method: 'GET', path: `${A}/readiness` });
  assert.deepEqual(R.listTokens(true), { method: 'GET', path: `${A}/enrolment-tokens?include_inactive=true` });
  assert.deepEqual(R.listTokens(false), { method: 'GET', path: `${A}/enrolment-tokens` });
  assert.equal(R.tokenUses('a/b').path, `${A}/enrolment-tokens/a%2Fb/uses`);
  assert.deepEqual(R.revokeToken('t1'), { method: 'POST', path: `${A}/enrolment-tokens/t1/revoke`, json: {} });
  assert.equal(R.device('dev 1').path, `${A}/devices/dev%201`);
  assert.equal(R.deviceCommands('d', 50).path, `${A}/devices/d/commands?limit=50`);
  assert.equal(R.deviceArtefacts('d').path, `${A}/devices/d/artefacts?limit=100`);
  assert.deepEqual(R.revokeDevice('d', 'lost laptop'), { method: 'POST', path: `${A}/devices/d/revoke`, json: { reason: 'lost laptop' } });
  assert.deepEqual(R.reverse('d', 'RA-1', 'false positive'),
    { method: 'POST', path: `${A}/devices/d/reversals`, json: { response_action_key: 'RA-1', reason: 'false positive' } });
  assert.equal(R.downloadArtefact('ref/../x').path, `${A}/artefacts/ref%2F..%2Fx`);
  assert.deepEqual(R.publishPolicy({ posture: {} }, null).json, { sections: { posture: {} } });
  assert.deepEqual(R.publishPolicy({ posture: {} }, 'pilot-linux').json, { sections: { posture: {} }, device_group: 'pilot-linux' });
  assert.equal(R.listRotations().path, `${A}/command-key/rotations?limit=20`);
  assert.deepEqual(R.startRotation().json, {});
  assert.deepEqual(R.startRotation(3600).json, { not_before_in_seconds: 3600 });
});

test('uploads stream the raw body as application/octet-stream with metadata in the query', () => {
  const file = { size: 3 };
  const rel = R.publishRelease('ARTIFACT_KIND_RULE_BUNDLE', '2026.12.11.1', 'any', 'any', file);
  assert.equal(rel.path, `${A}/artifacts/ARTIFACT_KIND_RULE_BUNDLE/2026.12.11.1?platform=any&arch=any`);
  const init = core.toFetchInit(rel);
  assert.equal(init.body, file);
  assert.deepEqual(init.headers, { 'Content-Type': 'application/octet-stream' });

  const sw = R.uploadSoftware({ software_id: '7zip', platform: 'windows', arch: 'amd64', format: 'msi', product_name: '7-Zip',
    product_version: '24.08', msi_product_code: '{23170F69-40C1-2702-2408-000001000000}' }, file);
  const u = new URL(`http://x${sw.path}`);
  assert.equal(u.pathname, `${A}/software-packages/7zip`);
  assert.equal(u.searchParams.get('platform'), 'windows');
  assert.equal(u.searchParams.get('format'), 'msi');
  assert.equal(u.searchParams.get('product_name'), '7-Zip');
  assert.equal(u.searchParams.get('msi_product_code'), '{23170F69-40C1-2702-2408-000001000000}');
  assert.equal(u.searchParams.has('product_publisher'), false);

  const j = core.toFetchInit(R.createToken({ kind: 'single_use', expires_in_days: 30 }));
  assert.equal(j.body, '{"kind":"single_use","expires_in_days":30}');
  assert.equal(j.headers, undefined, 'api() supplies the JSON content type');
  assert.deepEqual(core.toFetchInit(R.readiness()), { method: 'GET' });
});

test('parses list responses and errors', () => {
  // GET enrolment-tokens (AgentEnrolmentService.listTokens)
  const tokens = core.itemsOf({ items: [{ id: 'u1', kind: 'reusable', label: 'pilot wave 1 linux', device_group: 'pilot-linux',
    max_devices: 10, use_count: 3, status: 'active', expires_at: '2026-12-25T00:00:00Z', created_by: 'u', created_at: 'x',
    last_used_at: null, revoked_at: null, revoked_by: null }] });
  assert.equal(tokens.length, 1);
  assert.equal(tokens[0].use_count, 3);
  assert.equal('token' in tokens[0], false);
  assert.deepEqual(core.itemsOf(null), []);
  assert.deepEqual(core.itemsOf({ items: 'no' }), []);

  // Capability guard (problem+json with detail)
  const denied = { status: 403, problem: { title: 'Missing capability', detail: "This action requires the 'endpoint:agent_manage' capability." } };
  assert.equal(core.errorMessage(denied), "This action requires the 'endpoint:agent_manage' capability. (HTTP 403)");
  // Nest ConflictException through ProblemFilter: { status, statusCode, message, error }
  const conflict = { status: 409, problem: { statusCode: 409, message: 'ARTIFACT_KIND_RULE_BUNDLE 1.0 (any-any) is not newer than what this tenant already published; publish a higher version.', error: 'Conflict' } };
  assert.match(core.errorMessage(conflict), /not newer .*\(HTTP 409\)$/);
  assert.equal(core.errorMessage({ status: 400, problem: { message: ['a', 'b'] } }), 'a; b (HTTP 400)');

  // Missing route vs missing resource
  assert.equal(core.isRouteMissing({ status: 404, problem: { message: `Cannot GET ${A}/devices?limit=50`, error: 'Not Found' } }), true);
  assert.equal(core.isRouteMissing({ status: 404, problem: { message: 'Device d has no enrolled agent.' } }), false);
  assert.equal(core.isRouteMissing({ status: 500, problem: {} }), false);
});

test('readiness and device detail fixtures', () => {
  const rep = { ready: false, checked_at: '2026-12-11T10:00:00Z', checks: [{ check: 'mtls', ok: false }, { check: 'migrations', ok: true }],
    problems: [{ check: 'mtls', severity: 'error', detail: 'AGENT_REQUIRE_CLIENT_CERT=false' }, { check: 'storage_reachable', severity: 'warning', detail: 'x' }] };
  assert.equal(rep.problems.filter((p) => p.severity === 'error').length, 1);

  const now = new Date('2026-12-11T10:00:00Z');
  const base = {
    agent: { deviceId: 'd', hostname: 'h', platform: 'linux', agentVersion: '0.9.0', keyBackend: 'software', status: 'active',
      enrolledAt: '2026-12-01T00:00:00Z', lastHeartbeatAt: '2026-12-11T09:59:00Z', deviceGroup: 'pilot-linux' },
    heartbeat: { receivedAt: '2026-12-11T09:59:00Z', isolated: false, moduleHealth: [] },
    commandKey: { reportedSha256: 'a'.repeat(64), needsReenrolment: false },
  };
  assert.deepEqual(core.deviceStates(base, now), ['online']);
  assert.deepEqual(core.deviceStates({ ...base, heartbeat: { ...base.heartbeat, receivedAt: '2026-12-11T09:50:00Z' } }, now), ['stale']);
  assert.deepEqual(core.deviceStates({ ...base, heartbeat: { ...base.heartbeat, isolated: true }, commandKey: { reportedSha256: null, needsReenrolment: true } }, now),
    ['online', 'isolated', 'reenrolment_needed']);
  assert.deepEqual(core.deviceStates({ ...base, agent: { ...base.agent, status: 'revoked' } }, now), ['revoked']);
  assert.deepEqual(core.deviceStates({ ...base, heartbeat: null, agent: { ...base.agent, lastHeartbeatAt: null } }, now), ['stale']);
});

test('reversal candidates follow wire/reversal.ts', () => {
  const cmd = (o) => ({ id: 'c', type: 'X', device_id: 'd', params: {}, approval_ref: '', issued_at: 't', expires_at: 't', signature: 's',
    status: 'succeeded', result: null, issued_by: 'u', delivered_at: 't', delivery_count: 1, finished_at: 't', accepted_at: null,
    final_deadline_at: null, response_action_id: null, ...o });
  const iso = cmd({ id: 'c1', type: 'ISOLATE_ENDPOINT', approval_ref: 'gate-1', response_action_id: 'ra-uuid' });
  const refused = cmd({ id: 'c2', type: 'BLOCK_HASH', approval_ref: 'gate-2', response_action_id: 'ra2', status: 'rejected' });
  const queued = cmd({ id: 'c3', type: 'QUARANTINE_FILE', approval_ref: 'gate-3', response_action_id: 'ra3', delivered_at: null, status: 'queued' });
  const refresh = cmd({ id: 'c4', type: 'REFRESH_POLICY' });
  const keys = core.actionKeyMap({ items: [{ id: 'ra-uuid', actionKey: 'RA-2026-0042' }] });
  let c = core.reversalCandidates([iso, refused, queued, refresh], keys);
  assert.equal(c.length, 1);
  assert.equal(c[0].reversalType, 'RELEASE_ISOLATION');
  assert.equal(c[0].actionKey, 'RA-2026-0042');
  assert.equal(c[0].existing, null);
  const rel = cmd({ id: 'c5', type: 'RELEASE_ISOLATION', approval_ref: 'gate-1', status: 'accepted' });
  c = core.reversalCandidates([iso, rel], {});
  assert.equal(c[0].existing.id, 'c5');
  assert.equal(c[0].actionKey, null);
  assert.equal(core.reversalCandidates([{ ...iso, response_action_key: 'K' }])[0].actionKey, 'K');

  assert.equal(core.validateReversal('RA-1', '  ').ok, false);
  assert.equal(core.validateReversal('', 'why').ok, false);
  const ok = core.validateReversal(' RA-1 ', ' false positive ');
  assert.deepEqual(ok.ok && ok.value, { key: 'RA-1', reason: 'false positive' });

  const tl = core.commandTimeline(cmd({ status: 'succeeded', accepted_at: 'a', finished_at: 'f' }));
  assert.deepEqual(tl.map((s) => s.step), ['issued', 'delivered', 'accepted', 'succeeded']);
  assert.equal(core.commandTimeline(cmd({ status: 'accepted', accepted_at: 'a', finished_at: null })).at(-1).done, false);
});

test('enrolment-token form mirrors parseTokenRequest', () => {
  const f = { kind: 'reusable', label: ' wave 1 ', device_group: 'pilot-linux', max_devices: '10', expires_in_days: '' };
  const v = core.validateTokenForm(f);
  assert.ok(v.ok);
  assert.deepEqual(v.value, { kind: 'reusable', label: 'wave 1', device_group: 'pilot-linux', max_devices: 10, expires_in_days: 30 });
  assert.equal(core.validateTokenForm({ ...f, expires_in_days: '91' }).ok, false);
  assert.equal(core.validateTokenForm({ ...f, expires_in_days: '90' }).ok, true);
  assert.equal(core.validateTokenForm({ ...f, device_group: 'Pilot' }).ok, false);
  assert.equal(core.validateTokenForm({ ...f, max_devices: '' }).ok, false);
  const single = core.validateTokenForm({ ...f, kind: 'single_use', max_devices: '5' });
  assert.ok(single.ok);
  assert.equal(single.value.max_devices, undefined, 'single-use tokens never send max_devices');
});

test('policy JSON validation and the pilot template', () => {
  const onDisk = JSON.parse(readFileSync(path.join(repo, 'agent/securityiq-agent/cmd/devcp/examples/pilot-policy.json'), 'utf8'));
  assert.deepEqual(PILOT_POLICY_TEMPLATE, onDisk, 'fleet-pilot-policy.ts is out of step with pilot-policy.json');

  const v = core.validatePolicyJson(JSON.stringify(PILOT_POLICY_TEMPLATE), '');
  assert.ok(v.ok, JSON.stringify(v));
  assert.deepEqual(Object.keys(v.value.sections).sort(), ['config', 'inventory', 'patch', 'posture', 'prevent', 'respond', 'software', 'telemetry']);
  assert.deepEqual(v.value.stripped, ['_comment', '_respond', '_software', '_prevent', '_telemetry', '_config']);
  assert.equal(v.value.device_group, null);
  assert.ok(v.warnings.some((w) => /CHANGE-ME/.test(w)));

  assert.equal(core.validatePolicyJson('{', '').ok, false);
  assert.equal(core.validatePolicyJson('[]', '').ok, false);
  const bad = core.validatePolicyJson('{"posture":{},"edr":{}}', '');
  assert.equal(bad.ok, false);
  assert.match(bad.errors[0], /Unknown policy section 'edr'/);
  assert.equal(core.validatePolicyJson('{"posture":5}', '').ok, false);
  assert.equal(core.validatePolicyJson('{"posture":{}}', 'Bad Group').ok, false);
  const wrapped = core.validatePolicyJson('{"sections":{"posture":{"interval_minutes":30}}}', 'pilot-linux');
  assert.ok(wrapped.ok);
  assert.deepEqual(wrapped.value.sections, { posture: { interval_minutes: 30 } });
  assert.equal(wrapped.value.device_group, 'pilot-linux');
  const big = core.validatePolicyJson(JSON.stringify({ telemetry: { exclude_process_names: Array(30000).fill('abcdefgh.exe') } }), '');
  assert.equal(big.ok, false);
});

test('release and software forms', () => {
  assert.equal(core.compareArtifactVersions('2026.12.11.1', '2026.12.9.9'), 1);
  assert.equal(core.compareArtifactVersions('v1.0', '1'), 0);
  assert.deepEqual(core.highestByKind([
    { kind: 'K', version: '2026.12.9' }, { kind: 'K', version: '2026.12.10' }, { kind: 'H', version: '1' },
  ]), { K: '2026.12.10', H: '1' });
  const f = { kind: 'ARTIFACT_KIND_HASH_SET', version: '2026.12.11.1', platform: 'any', arch: 'any', fileSize: 100 };
  assert.ok(core.validateReleaseForm(f).ok);
  assert.equal(core.validateReleaseForm({ ...f, version: '1.0-beta' }).ok, false);
  assert.equal(core.validateReleaseForm(f, '2026.12.12').ok, false);
  assert.equal(core.validateReleaseForm({ ...f, fileSize: 51 * 1024 * 1024 }).ok, false);
  assert.equal(core.validateReleaseForm({ ...f, fileSize: null }).ok, false);

  const m = { software_id: '7zip', platform: 'windows', arch: 'amd64', format: 'msi', product_name: '7-Zip' };
  assert.equal(core.validateSoftwareMeta(m, 10).ok, false, 'MSI needs a product code');
  assert.ok(core.validateSoftwareMeta({ ...m, msi_product_code: '{23170F69-40C1-2702-2408-000001000000}' }, 10).ok);
  assert.ok(core.validateSoftwareMeta({ ...m, format: 'deb', platform: 'linux' }, 10).ok);
  assert.equal(core.validateSoftwareMeta({ ...m, format: 'deb', software_id: '7Zip' }, 10).ok, false);
  assert.equal(core.validateSoftwareMeta({ ...m, format: 'exe' }, 10).ok, false);
});

test('capabilities and aggregates', () => {
  assert.equal(core.hasCap(['endpoint:read'], 'endpoint:read'), true);
  assert.equal(core.hasCap(['*'], 'response:execute'), true);
  assert.equal(core.hasCap(undefined, 'endpoint:read'), false);
  const matrix = core.moduleHealthMatrix([
    { module_health: [{ module: 'telemetry', state: 'ok' }, { module: 'prevent', state: 'degraded' }] },
    { module_health: [{ module: 'telemetry', state: 'ok' }] },
  ]);
  assert.deepEqual(matrix, [{ module: 'prevent', states: { degraded: 1 } }, { module: 'telemetry', states: { ok: 2 } }]);
  assert.equal(core.formatBytes(1536), '1.5 KB');
  assert.equal(core.formatBytes('12'), '12 B');
});

test('isolation: the server resolution, else the heartbeat flag; summaries name the source and method', () => {
  const now = new Date('2026-12-11T10:00:00Z');
  const base = {
    agent: { status: 'active', lastHeartbeatAt: '2026-12-11T09:59:00Z' }, commandKey: null,
    heartbeat: { receivedAt: '2026-12-11T09:59:00Z', isolated: false, moduleHealth: [] },
  };
  // Server resolution wins (e.g. an agent that does not report: from commands).
  const fromCommands = { isolated: true, source: 'commands', since: '2026-12-11T09:00:00Z', method: null };
  assert.deepEqual(core.deviceStates({ ...base, isolation: fromCommands }, now), ['online', 'isolated']);
  assert.deepEqual(core.deviceIsolation({ ...base, isolation: fromCommands }), fromCommands);
  assert.match(core.isolationSummary(fromCommands), /succeeded ISOLATE_ENDPOINT.*does not report/);
  assert.equal(core.isolationLabel(fromCommands), 'from commands');
  const reported = { isolated: true, source: 'heartbeat', since: '2026-12-11T09:30:00Z', method: 'wfp' };
  assert.match(core.isolationSummary(reported), /Isolated by Windows Filtering Platform, as the agent reports/);
  assert.equal(core.isolationLabel(reported), 'Windows Filtering Platform');
  assert.equal(core.isolationLabel({ ...reported, method: 'nft' }), 'nftables');
  // A reported "not isolated" overrides the legacy heartbeat flag.
  assert.deepEqual(core.deviceStates({ ...base, heartbeat: { ...base.heartbeat, isolated: true },
    isolation: { isolated: false, source: 'heartbeat', since: null, method: null } }, now), ['online']);
  assert.equal(core.isolationSummary({ isolated: false, source: 'heartbeat', since: null, method: null }), 'Not isolated.');
  // Older servers (no isolation field): the heartbeat columns.
  assert.deepEqual(core.deviceIsolation({ heartbeat: { ...base.heartbeat, isolated: true, isolatedSince: '2026-12-11T09:30:00Z', isolationMethod: 'pf' } }),
    { isolated: true, source: 'heartbeat', since: '2026-12-11T09:30:00Z', method: 'pf' });
  assert.deepEqual(core.deviceIsolation({ heartbeat: null }), { isolated: false, source: null, since: null, method: null });
});
