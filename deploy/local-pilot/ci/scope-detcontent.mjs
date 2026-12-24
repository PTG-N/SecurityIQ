// Lane detcontent: Sigma-style detection content (decision 17, SME EDR-02 and
// NFR-11; docs/agent/DETECTION-CONTENT.md) in the local pilot.
//
// 1. Every route of /api/v1/detection-content answers with its documented
//    shape (fails on 404, 5xx or a wrong shape); RBAC and separation of
//    duties hold (the admin cannot change a rule's lifecycle, the CISO cannot
//    approve one, a detection engineer cannot approve their own request).
// 2. End to end with the real Linux agent: one detection engineer moves the
//    Linux rules to shadow and requests activation, the other approves; the
//    signed rule set is published and the agent's detect module reports it;
//    the in-house attack-simulation harness (tools/attack-sim, Linux subset)
//    runs its safe emulations in the agent's namespace; every required
//    scenario raises ONE alert within 2 minutes (EDR-02.2) with technique,
//    severity, confidence, asset criticality and risk score (EDR-02.3); the
//    SERVER scores the simulation run; a disposition feeds the weekly
//    false-positive review; an exception is added and revoked.
//
// Called from e2e.mjs with one call.
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { runLinuxScenarios } from '../../../tools/attack-sim/linux/attack-sim.mjs';

const ROUTES = [
  ['status', (d) => typeof d.library?.loaded === 'boolean' && typeof d.engine?.backend === 'string' && 'ruleset' in d],
  ['rules', (d) => Array.isArray(d.items) && d.total >= 60 && typeof d.lifecycle_counts?.draft === 'number'
    && d.items.every((r) => /^SIQ-/.test(r.id) && /^T\d{4}/.test(r.technique) && typeof r.confidence === 'number' && r.test && r.fp_28d)],
  ['rules?platform=linux&tactic=credential_access', (d) => Array.isArray(d.items) && d.items.length > 0 && d.items.every((r) => r.platforms.includes('linux'))],
  ['rules/SIQ-LNX-CRED-001', (d) => d.id === 'SIQ-LNX-CRED-001' && d.definition && Array.isArray(d.test_cases?.fire) && d.shadow_metrics],
  ['rules/SIQ-LNX-CRED-001/shadow-metrics', (d) => typeof d.hits === 'number' && d.threshold === 0.05],
  ['lifecycle/requests', (d) => Array.isArray(d.items)],
  ['exceptions', (d) => Array.isArray(d.items)],
  ['coverage', (d) => Array.isArray(d.tactics) && typeof d.totals?.techniques === 'number'],
  ['fp-review?weeks=4', (d) => Array.isArray(d.items) && d.target === 0.05 && 'overall' in d],
  ['alerts', (d) => Array.isArray(d.items)],
  ['hits', (d) => Array.isArray(d.items)],
  ['devices', (d) => Array.isArray(d.items) && d.items.every((x) => ['high', 'medium', 'low'].includes(x.criticality))],
  ['ruleset', (d) => Array.isArray(d.items) && typeof d.devices === 'number'],
  ['simulations', (d) => Array.isArray(d.items)],
];

export async function scopeDetcontent(ctx) {
  const { call, until, prove, log, fail, sleep, inNs, login, admin, approver, dev, API, OUT } = ctx;
  const DC = `${API}/api/v1/detection-content`;
  const get = async (p, token = admin) => (await call('GET', `${DC}/${p}`, { token, ok: [200] })).data;
  const post = async (p, json, token, ok = [200, 201]) => (await call('POST', `${DC}/${p}`, { token, json, ok })).data;

  // ── 1. Routes, shapes, RBAC ──────────────────────────────────────────────
  for (const [path, shape] of ROUTES) {
    const d = await get(path);
    if (!shape(d)) fail(`GET detection-content/${path}: unexpected shape ${JSON.stringify(d).slice(0, 400)}`);
  }
  const st = await get('status');
  if (!st.library.loaded || st.library.tests_failing.length) fail(`detection library not healthy on the server: ${JSON.stringify(st.library)}`);
  const det1 = await login('pilot-detection-1@securityiq.dev');
  const det2 = await login('pilot-detection-2@securityiq.dev');
  await post('rules/SIQ-LNX-CRED-001/lifecycle', { to: 'shadow', reason: 'admin is not detection engineering' }, admin, [403]);
  await post('rules/SIQ-LNX-CRED-001/lifecycle', { to: 'shadow', reason: 'x' }, det1, [400]);
  await call('PUT', `${DC}/devices/${dev}/criticality`, { token: approver, json: { criticality: 'high', reason: 'ciso cannot' }, ok: [403] });
  await post('exceptions', { rule_id: 'SIQ-LNX-CRED-001', field: 'process.pid', op: 'equals', value: '1', reason: 'not a text field' }, admin, [400]);
  prove(`detection content: ${ROUTES.length} GET routes answer with their shape; library ${st.library.version} with ${st.library.rules} rules `
    + `(${st.library.windows} Windows, ${st.library.linux} Linux), every test case passing on the server; lifecycle needs rule:author (403), bad input refused (400)`);

  // ── 2. Lifecycle: shadow, request, second-person approval ────────────────
  const linux = (await get('rules?platform=linux', det1)).items.map((r) => r.id);
  const toShadow = await post('lifecycle/bulk', { rule_ids: linux, to: 'shadow', reason: 'local pilot CI: Linux rules into shadow' }, det1);
  if (toShadow.done !== linux.length) fail(`shadow: ${JSON.stringify(toShadow).slice(0, 400)}`);
  const req = await post('lifecycle/bulk', { rule_ids: linux, to: 'active', reason: 'local pilot CI: request activation' }, det1);
  if (req.done !== linux.length) fail(`activation requests: ${JSON.stringify(req).slice(0, 400)}`);
  const pending = (await get('lifecycle/requests?status=pending', det2)).items.filter((r) => linux.includes(r.rule_id));
  if (pending.length !== linux.length) fail(`expected ${linux.length} pending requests, got ${pending.length}`);
  await post(`lifecycle/requests/${pending[0].id}/approve`, { small_sample: true }, det1, [403]);
  await post(`lifecycle/requests/${pending[0].id}/approve`, { small_sample: true }, approver, [403]);
  await post(`lifecycle/requests/${pending[0].id}/approve`, {}, det2, [409]);
  for (const r of pending) await post(`lifecycle/requests/${r.id}/approve`, { small_sample: true, note: 'local pilot CI' }, det2);
  const after = await get('rules?platform=linux', det1);
  if (after.items.some((r) => r.lifecycle !== 'active' || r.approved_by !== 'pilot-detection-2@securityiq.dev')) fail('not every Linux rule is active and approved by the second engineer');
  prove(`detection content: ${linux.length} Linux rules draft -> shadow -> active; activation requested by one detection engineer and approved by another `
    + '(requester 403, CISO 403, small sample without confirmation 409)');

  // ── 3. Criticality and the signed rule set on the device ────────────────
  await call('PUT', `${DC}/devices/${dev}/criticality`, { token: admin, json: { criticality: 'high', reason: 'local pilot CI: pilot laptop is critical' } });
  const pub = await post('ruleset/publish', { reason: 'local pilot CI', force: true }, det1);
  if (!pub.published) fail(`rule set not published: ${JSON.stringify(pub)}`);
  const held = await until(`the agent to install rule set ${pub.version}`, 240, async () => {
    const d = (await get(`devices?q=${encodeURIComponent(dev)}`)).items.find((x) => x.device_id === dev);
    return d && d.ruleset_version === pub.version && d.detect_state === 'healthy' && String(d.detect_health).includes(`ruleset:${pub.version}`) ? d : null;
  }, 5000);
  prove(`detection content: rule set ${pub.version} (${pub.rules_active} active rules, ARTIFACT_KIND_DETECTION_RULES, signed) installed; detect module: ${String(held.detect_health).slice(0, 120)}`);

  // ── 4. Attack simulation (Linux subset), alerts within 2 minutes ─────────
  const started = new Date();
  const ran = await runLinuxScenarios({ exec: (cmd, args) => inNs(cmd, args), log, sleep });
  const finished = new Date();
  const required = ran.filter((s) => s.required);
  const want = [...new Set(required.flatMap((s) => s.expected_rules))];
  await until('an alert for every required scenario', 150, async () => {
    const alerts = (await get('alerts')).items.filter((a) => a.device_id === dev && new Date(a.last_seen_at) >= new Date(started.getTime() - 5000));
    const have = new Set(alerts.map((a) => a.rule_id));
    return want.every((r) => have.has(r)) ? alerts : null;
  }, 5000).catch(() => null);
  const sim = await post('simulations', { device_id: dev, platform: 'linux', label: 'local pilot CI: Linux attack simulation',
    started_at: started.toISOString(), finished_at: finished.toISOString(),
    scenarios: ran.map((s) => ({ id: s.id, name: s.name, technique: s.technique, expected_rules: s.expected_rules, ran_at: s.ran_at })) }, admin);
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, 'detcontent-simulation.json'), JSON.stringify(sim, null, 2));
  const lines = ['## Detection content: Linux attack simulation (local pilot, real agent)', '',
    `${sim.detected}/${sim.total} scenarios detected (${(sim.detection_rate * 100).toFixed(1)}%), scored by the server.`, '',
    '| Technique | Detected |', '| --- | --- |', ...sim.by_technique.map((t) => `| ${t.technique} | ${t.detected}/${t.total} |`), '',
    '| Scenario | Rule | Outcome | Source | Time to alert |', '| --- | --- | --- | --- | --- |',
    ...sim.results.flatMap((r) => r.rules.map((x) => `| ${r.id} | ${x.rule_id} | ${x.detected ? x.outcome : 'MISSED'} | ${x.source ?? '-'} | ${x.alert_latency_ms !== null ? `${Math.round(x.alert_latency_ms / 1000)} s` : '-'} |`))];
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join('\n')}\n`);
  const missed = sim.results.filter((r) => required.some((q) => q.id === r.id) && !r.detected).map((r) => r.id);
  if (missed.length) fail(`attack simulation: required scenarios not detected: ${missed.join(', ')} (${JSON.stringify(sim.results).slice(0, 600)})`);
  const slow = sim.results.flatMap((r) => r.rules).filter((x) => x.alert_latency_ms === null || x.alert_latency_ms > 120_000);
  if (slow.length) fail(`attack simulation: alerts later than 2 minutes or missing: ${JSON.stringify(slow)}`);
  const alerts = (await get('alerts')).items.filter((a) => a.device_id === dev && want.includes(a.rule_id));
  for (const r of want) {
    const mine = alerts.filter((a) => a.rule_id === r && new Date(a.last_seen_at) >= new Date(started.getTime() - 5000));
    if (mine.length !== 1) fail(`rule ${r}: ${mine.length} alerts for one seeded activity, want exactly 1`);
    const c = mine[0].detection_content;
    if (!c || !mine[0].mitre_technique || !mine[0].severity || typeof mine[0].confidence !== 'number' || c.criticality !== 'high' || typeof c.risk_score !== 'number') {
      fail(`alert for ${r} lacks technique, severity, confidence, criticality or risk: ${JSON.stringify(mine[0])}`);
    }
  }
  const worst = Math.max(...sim.results.flatMap((r) => r.rules).map((x) => x.alert_latency_ms));
  prove(`detection content: Linux attack simulation ${sim.detected}/${sim.total} detected (${sim.by_technique.map((t) => `${t.technique} ${t.detected}/${t.total}`).join(', ')}); `
    + `one alert per seeded activity, slowest ${Math.round(worst / 1000)} s (< 120 s), each with ATT&CK technique, severity, confidence, criticality high and a risk score`);

  // ── 5. Tuning: disposition, weekly review, exception ─────────────────────
  const a = alerts[0];
  await post(`alerts/${a.id}/disposition`, { disposition: 'false_positive', note: 'local pilot CI: tuning drill' }, approver, [403]);
  await post(`alerts/${a.id}/disposition`, { disposition: 'false_positive', note: 'local pilot CI: tuning drill' }, admin);
  const fp = await get('fp-review?weeks=1');
  const row = fp.items.flatMap((w) => w.rules).find((r) => r.rule_id === a.rule_id);
  if (!row || row.false_positives < 1 || !row.over_target) fail(`fp-review does not show the disposition: ${JSON.stringify(fp).slice(0, 400)}`);
  const exc = await post('exceptions', { rule_id: a.rule_id, field: 'process.process_name', op: 'equals', value: 'siq-ci-never', reason: 'local pilot CI: exception drill', expires_in_days: 1 }, admin);
  const ex2 = (await get(`exceptions?rule_id=${a.rule_id}`)).items.find((x) => x.id === exc.id);
  if (!ex2?.active) fail('exception not listed as active');
  await post(`exceptions/${exc.id}/revoke`, { reason: 'local pilot CI: drill over' }, admin);
  const cov = await get('coverage');
  prove(`detection content: false-positive disposition shows in the weekly review (${a.rule_id} ${(row.fp_rate * 100).toFixed(0)}%, over the 5% target); `
    + `exception added and revoked; ATT&CK coverage ${cov.totals.active_tested} techniques active and tested of ${cov.totals.techniques}`);
}
