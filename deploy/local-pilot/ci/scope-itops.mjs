// Decision 15, scope lane itops (docs/agent/scope/itops.md): every itops
// endpoint of docs/agent/scope/endpoints.tsv (build and exists rows) called
// against the local pilot stack as the seeded pilot users, with the real
// Linux agent. Fails on 404, 5xx or a response without its documented keys.
//
// New capabilities proven with the real agent:
//   - the posture table `hardware` reaches the asset inventory;
//   - ASSESS_PATCHES: the scan route sends it, the patch module completes it
//     and its patch_status (reason on_demand) is the device's assessment;
//   - read-only agent jobs (RUN_APPROVED_QUERY) return rows;
//   - an approved maintenance window is published in the group's signed
//     patch policy and the agent applies it; revoke republishes without it;
//   - a halted rollout's action cannot be approved again.
// Called from e2e.mjs; Node 22, no dependencies.

const ROWS_TSV = 'docs/agent/scope/endpoints.tsv';

function has(obj, keys, what, fail) {
  if (!obj || typeof obj !== 'object') fail(`${what}: not a JSON object: ${JSON.stringify(obj)?.slice(0, 300)}`);
  const missing = keys.filter((k) => !(k in obj));
  if (missing.length) fail(`${what}: missing ${missing.join(', ')} in ${JSON.stringify(obj).slice(0, 400)}`);
  return obj;
}

export async function scopeItops(h) {
  const { call, until, prove, log, fail, admin, approver, dev, API, ADMIN, device, readFile } = h;
  const V1 = `${API}/api/v1`;
  const D = encodeURIComponent(dev);
  const seen = new Set();
  const hit = (method, path) => seen.add(`${method} ${path}`);
  const get = async (path, keys, tsvPath, token = admin) => {
    const { data } = await call('GET', `${V1}/${path}`, { token });
    hit('GET', tsvPath ?? path);
    return keys ? has(data, keys, `GET ${path}`, fail) : data;
  };
  const post = async (path, json, keys, tsvPath, { token = admin, ok, method = 'POST' } = {}) => {
    const r = await call(method, `${V1}/${path}`, { token, json, ok: ok ?? [200, 201] });
    hit(method, tsvPath ?? path);
    if (r.status >= 400) return r;
    return keys ? has(r.data, keys, `${method} ${path}`, fail) : r.data;
  };

  // ── IT hygiene ───────────────────────────────────────────────────────────
  const asset = await until('the hardware posture table in the asset inventory', 240, async () => {
    const a = await get(`it-hygiene/assets/${D}`, ['deviceId', 'agent', 'hardware', 'risk', 'users', 'software'], 'it-hygiene/assets/:deviceId');
    return a.hardware?.reported && a.hardware.cpuCores > 0 && a.hardware.memoryMb > 0 ? a : null;
  }, 10_000);
  const assets = await get('it-hygiene/assets', ['total', 'items']);
  if (!assets.items.some((x) => x.deviceId === dev && x.agent.status === 'healthy')) fail('asset list does not show the agent healthy');
  prove(`asset inventory: ${dev} hardware from the agent's posture table (cpu ${asset.hardware.cpuCores} cores, ${asset.hardware.memoryMb} MB, `
    + `model ${asset.hardware.model ?? 'not readable'}), agent ${asset.agent.status}, ${asset.users.localAdmins.length} local admin(s)`);

  const sw = await until('the software inventory snapshot', 240, async () => {
    const s = await get(`endpoints/${D}/software`, ['deviceId', 'reported', 'items'], 'endpoints/:deviceId/software');
    return s.reported && s.items.some((i) => i.name === 'siq-vuln-fixture') ? s : null;
  }, 10_000);
  const eolDoc = { format: 'securityiq.eol/v1', version: 'ci-1', products: [
    { key: 'siq-vuln-fixture', name: 'SecurityIQ CI fixture', match: ['siq-vuln-fixture'], cycles: [{ cycle: '1.0', eol: '2020-01-01' }] }] };
  const bad = await post('it-hygiene/lifecycle/sync', { document: { ...eolDoc, script: 'x' } }, ['status'], 'it-hygiene/lifecycle/sync');
  if (bad.status !== 'failed') fail(`an EOL document with an unknown field was not refused: ${JSON.stringify(bad)}`);
  const synced = await post('it-hygiene/lifecycle/sync', { document: eolDoc }, ['status', 'products', 'sha256']);
  if (synced.status !== 'succeeded') fail(`EOL sync: ${JSON.stringify(synced)}`);
  const lc = await get('it-hygiene/lifecycle', ['status', 'lastSync', 'history', 'products']);
  if (lc.status !== 'fresh' || !lc.history.some((x) => x.status === 'failed')) fail(`lifecycle status: ${JSON.stringify(lc).slice(0, 300)}`);
  await post('it-hygiene/policies', { name: 'siq-vuln-fixture', verdict: 'unauthorized', reason: 'local pilot CI' }, ['id', 'verdict'], 'it-hygiene/policies');
  await post('it-hygiene/policies', { name: '*', verdict: 'unauthorized' }, null, 'it-hygiene/policies', { ok: [400] });
  const base = await post('it-hygiene/policies/baseline', { categories: ['p2p', 'crypto-mining'] }, ['added', 'categories']);
  const pols = await get('it-hygiene/policies', ['items', 'violations', 'baseline']);
  const own = pols.items.find((p) => p.origin === 'baseline:p2p');
  await post(`it-hygiene/policies/${own.id}/deactivate`, {}, ['active'], 'it-hygiene/policies/:id/deactivate');
  const assess = await post('it-hygiene/assess', {}, ['id', 'eolInstalls', 'unauthorizedInstalls', 'devices']);
  if (assess.eolInstalls < 1 || assess.unauthorizedInstalls < 1) fail(`assessment did not flag the fixture: ${JSON.stringify(assess).slice(0, 300)}`);
  const fx = (await get('it-hygiene/software?q=siq-vuln', ['items', 'devicesReporting'], 'it-hygiene/software')).items.find((i) => i.name === 'siq-vuln-fixture');
  if (fx?.lifecycle?.status !== 'eol' || fx.policy?.verdict !== 'unauthorized') fail(`software view: ${JSON.stringify(fx)}`);
  const users = await get('it-hygiene/users', ['items', 'devicesReporting', 'localAdminAccounts']);
  if (!users.items.some((u) => u.deviceId === dev && u.kind === 'local_admin')) fail('no local administrators reported for the device');
  const ov = await get('it-hygiene/overview', ['devices', 'withAgent', 'hardwareKnown', 'eolInstalls', 'unauthorizedInstalls', 'lastAssessment']);
  if (!(ov.hardwareKnown >= 1) || !ov.lastAssessment) fail(`overview: ${JSON.stringify(ov)}`);
  prove(`IT hygiene: ${sw.count} installed item(s) from the agent; EOL document ci-1 imported (a document with an unknown field recorded as failed); `
    + `siq-vuln-fixture shown end-of-life and unauthorized; baseline added ${base.added} rule(s), one deactivated; assessment stored; `
    + `${users.items.length} user row(s) incl. local administrators`);

  // ── Endpoint posture and the on-demand patch scan (ASSESS_PATCHES) ──────
  await get('endpoint-posture/dashboard', ['devices', 'averageScore', 'bands', 'patches', 'devicesList']);
  await get(`endpoint-posture/endpoints/${D}`, ['deviceId', 'agent', 'score', 'rules', 'failing'], 'endpoint-posture/endpoints/:deviceId');
  await get(`endpoint-posture/endpoints/${D}/history`, ['deviceId', 'items'], 'endpoint-posture/endpoints/:deviceId/history');
  const fc = await get('endpoint-posture/fleet-coverage', ['estate', 'enrolled', 'checkedIn', 'coveragePct']);
  if (!(fc.checkedIn.last15m >= 1)) fail(`fleet coverage: ${JSON.stringify(fc)}`);
  const scan = await post(`endpoint-posture/endpoints/${D}/scan`, {}, ['commandId', 'type'], 'endpoint-posture/endpoints/:deviceId/scan');
  if (scan.type !== 'ASSESS_PATCHES') fail(`scan issued ${scan.type}`);
  const cmd = await until('ASSESS_PATCHES to complete', 600, async () => {
    const c = (await h.commands(admin, dev)).find((x) => x.id === scan.commandId);
    if (c && ['failed', 'rejected', 'unsupported', 'expired'].includes(c.status)) fail(`ASSESS_PATCHES ended ${c.status}: ${JSON.stringify(c.result)}`);
    return c?.status === 'succeeded' ? c : null;
  }, 5000);
  const dp = await until('the on-demand assessment to be the device\'s latest', 120, async () => {
    const p = await get(`endpoint-posture/endpoints/${D}/patches`, ['deviceId', 'assessment', 'commands'], 'endpoint-posture/endpoints/:deviceId/patches');
    return p.assessment?.reason === 'on_demand' ? p : null;
  });
  const rec = await get(`endpoint-posture/endpoints/${D}/patch-recommendations`, ['deviceId', 'items', 'recommend', 'missingRequired'],
    'endpoint-posture/endpoints/:deviceId/patch-recommendations');
  prove(`ASSESS_PATCHES ${scan.commandId}: accepted, completed "${cmd.result?.detail}" (provider ${cmd.result?.output?.provider}); `
    + `patch_status reason on_demand is the device's assessment (${dp.assessment.missing} missing); ${rec.items.length} ranked recommendation(s)`);

  // ── Patch catalogue, maintenance windows, plans and rollouts ────────────
  const manual = `kb${String(Date.now()).slice(-7)}`;
  await post('endpoint-posture/patches', { id: manual, title: 'CI manual patch', classification: 'security', severity: 'high', platform: 'windows' }, ['patch_id'], 'endpoint-posture/patches');
  await post(`endpoint-posture/patches/${manual}/required-baseline`, { required: true }, ['required_baseline'], 'endpoint-posture/patches/:id/required-baseline', { method: 'PUT' });
  const cat = await get('endpoint-posture/patches', ['items', 'devicesAssessed']);
  if (!cat.items.some((p) => p.id === manual && p.requiredBaseline)) fail('the manual patch is not in the catalogue as required baseline');

  const mw = await post('response/maintenance-windows', { name: 'CI always open', device_group: 'local-pilot', days: ['*'], start: '00:00', end: '24:00', timezone: 'UTC' },
    ['id', 'state'], 'response/maintenance-windows');
  await post(`response/maintenance-windows/${mw.id}/approve`, {}, null, 'response/maintenance-windows/:id/approve', { ok: [403] });
  const appr = await post(`response/maintenance-windows/${mw.id}/approve`, {}, ['state', 'policyVersion', 'openNow'], undefined, { token: approver });
  if (appr.state !== 'approved' || !appr.openNow) fail(`window approval: ${JSON.stringify(appr)}`);
  await until(`the agent to apply policy ${appr.policyVersion} with the window`, 240, async () => {
    const d = await device(admin, dev);
    return String(d.policy?.applied ?? '') === String(appr.policyVersion) ? d : null;
  }, 5000);
  const mws = await get('response/maintenance-windows', ['items']);
  if (!mws.items.some((w) => w.id === mw.id && w.state === 'approved')) fail('window not listed as approved');
  prove(`maintenance window ${mw.id}: proposed by pilot-admin, refused for the proposer (403 without response:approve), approved by pilot-approver; `
    + `signed policy v${appr.policyVersion} for group local-pilot carries it and the agent applied it`);

  const target = dp.assessment.updates.find((u) => !u.ambiguous)?.id ?? null;
  const plan = await post(`endpoint-posture/patches/${target ?? manual}/deploy-plan`, { device_ids: [dev] }, ['devices', 'dryRun', 'eligible'], 'endpoint-posture/patches/:id/deploy-plan');
  if (!plan.dryRun || plan.devices[0]?.deviceId !== dev) fail(`plan: ${JSON.stringify(plan).slice(0, 300)}`);
  if (target) {
    if (!plan.devices[0].eligible) fail(`plan blocks a missing patch with an open window: ${JSON.stringify(plan.devices[0])}`);
    const bulk = await post(`endpoint-posture/patches/${target}/deploy-bulk`, { device_ids: [dev], waves: 2 }, ['proposed', 'rollout'], 'endpoint-posture/patches/:id/deploy-bulk');
    const ro = bulk.rollout;
    if (!ro || ro.waves[0].actions.length !== 1) fail(`rollout: ${JSON.stringify(bulk).slice(0, 300)}`);
    await post(`endpoint-posture/rollouts/${ro.key}/release`, {}, null, 'endpoint-posture/rollouts/:id/release', { ok: [400] });
    const halted = await post(`endpoint-posture/rollouts/${ro.key}/halt`, { reason: 'local pilot CI: never install on the runner' }, ['state', 'withdrawn'], 'endpoint-posture/rollouts/:id/halt');
    const key = halted.withdrawn[0];
    const again = await call('POST', `${V1}/response/actions/${key}/approve`, { token: approver, ok: [400] });
    if (halted.state !== 'halted' || !key || !/rejected/.test(JSON.stringify(again.data))) fail(`halt: ${JSON.stringify({ halted, again: again.data })}`);
    const dep = await post('endpoint-posture/deploy', { device_ids: [dev], patch_ids: [target] }, ['proposed', 'skipped']);
    prove(`patch rollout ${ro.key} for ${target}: plan eligible in the open window, wave 1 proposed (INSTALL_PATCHES, not approved), release refused while wave 1 is open, `
      + `halt withdrew ${key} and a second approval of it is refused; deploy proposed ${dep.proposed.length} action(s) for a second person (none executed)`);
  } else {
    log('no missing update reported by the runner: rollout halt and release are proven in itops.db.spec.ts; checking the routes answer');
    await post('endpoint-posture/deploy', { device_ids: [dev], patch_ids: [manual] }, ['proposed', 'skipped']);
    await post(`endpoint-posture/patches/${manual}/deploy-bulk`, { device_ids: [dev] }, ['proposed'], 'endpoint-posture/patches/:id/deploy-bulk');
    await post('endpoint-posture/rollouts/not-a-rollout/release', {}, null, 'endpoint-posture/rollouts/:id/release', { ok: [400] });
    await post('endpoint-posture/rollouts/not-a-rollout/halt', { reason: 'x' }, null, 'endpoint-posture/rollouts/:id/halt', { ok: [400] });
  }
  await get('endpoint-posture/rollouts', ['items']);
  const rv = await post(`response/maintenance-windows/${mw.id}/revoke`, { reason: 'local pilot CI done' }, ['state', 'policyVersion'], 'response/maintenance-windows/:id/revoke');
  if (rv.state !== 'revoked' || rv.policyVersion === appr.policyVersion) fail(`revoke: ${JSON.stringify(rv)}`);

  // ── Software deployment ─────────────────────────────────────────────────
  const entry = await post('software-deployment/catalog', { software_id: `siq-ci-tool-${Date.now() % 100000}`, name: 'SecurityIQ CI tool', publisher: 'SecurityIQ CI' },
    ['id', 'software_id'], 'software-deployment/catalog');
  const splan = await post('software-deployment/plan', { software_id: entry.software_id, device_ids: [dev] }, ['devices', 'dryRun']);
  if (!splan.devices[0]?.blockers?.some((b) => /no signed package/.test(b))) fail(`software plan: ${JSON.stringify(splan.devices)}`);
  const sdep = await post('software-deployment/deploy', { software_id: entry.software_id, device_ids: [dev] }, ['proposed', 'skipped']);
  if (sdep.proposed.length) fail('a deployment without a signed package was proposed');
  await get('software-deployment/catalog', ['items', 'uncataloguedPackages']);
  await get('software-deployment/deployments', ['items']);
  await get('software-deployment/deployments/funnel', ['total', 'stages', 'funnel']);
  const prov = await get('software-deployment/providers', ['items']);
  await post(`software-deployment/catalog/${entry.id}/deactivate`, {}, ['active'], 'software-deployment/catalog/:id/deactivate');
  prove(`software deployment: catalogue entry ${entry.software_id} without a signed package is planned with the blocker named and never proposed; `
    + `providers: ${prov.items.map((p) => `${p.platform} ${p.ready ? 'ready' : 'not ready'}`).join(', ')}`);

  // ── Endpoint management ─────────────────────────────────────────────────
  await get('endpoint-management/deployment/capabilities', ['items', 'commandKey']);
  const pkg = await get('endpoint-management/deployment/package', ['releases', 'tokens', 'install', 'ready']);
  if (JSON.stringify(pkg).includes('token_hash')) fail('the enrolment package exposes a token hash');
  const tools = await get('endpoint-management/deployment/tools', ['items']);
  for (const t of tools.items) await get(`endpoint-management/deployment/tools/${t.key}/package`, ['tool', 'install'], 'endpoint-management/deployment/tools/:tool/package');
  const owners = await get(`endpoint-management/endpoints-owners?device_id=${D}`, ['items', 'assigned', 'unassigned'], 'endpoint-management/endpoints-owners');
  if (owners.items[0]?.deviceId !== dev) fail(`owners: ${JSON.stringify(owners)}`);
  const life = await post('endpoint-management/refresh-lifecycle', {}, ['evaluated', 'counts']);
  if (!(life.counts.ACTIVE >= 1)) fail(`lifecycle: ${JSON.stringify(life)}`);
  await post('endpoint-management/sync', {}, ['created', 'updated', 'lifecycle', 'source']);

  // ── Sensor rollout (tracked installs; nothing is pushed) ────────────────
  const cand = await get('sensor-rollout/candidates', ['items']);
  if (cand.items.some((c) => c.candidateKey === dev)) fail('a device with an agent is offered as a rollout candidate');
  await get('sensor-rollout/prerequisites', ['ready', 'checks']);
  await get('sensor-rollout/scope', ['items', 'method']);
  await get('sensor-rollout/status', ['requested', 'installed', 'failed', 'items']);
  const pilot = await post('sensor-rollout/pilot', { candidates: [dev], method: 'ticket' }, ['requested', 'refused']);
  if (pilot.requested.length) fail('an install request was accepted for a device that already has the agent');
  await post(`sensor-rollout/pilot/${encodeURIComponent('no-such-candidate')}/retry`, {}, null, 'sensor-rollout/pilot/:deviceId/retry', { ok: [400] });

  // ── Per-device and cross-module views ───────────────────────────────────
  const cfg = await get('endpoints/config-baselines', ['baselines', 'assignments', 'devices']);
  if (!cfg.baselines.length) fail('config baselines empty after the configuration test');
  const fw = await get('endpoints/firewall-status', ['items']);
  if (!fw.items.some((x) => x.device_id === dev)) fail('firewall status does not list the device after the firewall test');
  const usb = await get(`endpoint-security/endpoints/${D}/usb-history`, ['items', 'distinctDevices'], 'endpoint-security/endpoints/:deviceId/usb-history');
  if (!usb.items.length) fail('no USB history after the device control test');
  const e360 = await get(`endpoints/${D}/360`, ['agent', 'hardware', 'posture', 'patches', 'software', 'vulnerabilities', 'users', 'usb', 'recentCommands'], 'endpoints/:deviceId/360');
  if (!e360.hardware.reported || e360.patches?.missing === undefined) fail(`360: ${JSON.stringify(e360).slice(0, 300)}`);
  const rc = await get('reporting/coverage', ['estate', 'enrolled', 'modules', 'gaps']);
  if (!rc.modules.some((m) => m.module === 'patch' && m.healthy >= 1)) fail(`reporting coverage: ${JSON.stringify(rc.modules)}`);
  const ic = await get('integrations/coverage', ['items', 'summary', 'enrolled']);
  if (!ic.items.some((i) => /Endpoint Central/.test(i.incumbent))) fail('integrations coverage lacks the Endpoint Central rows');
  prove(`device views: config baselines ${cfg.baselines.length}, firewall status, USB history ${usb.items.length} event(s), 360 with hardware and patches; `
    + `coverage: ${rc.enrolled}/${rc.estate} enrolled, ${rc.modules.length} module(s) reporting`);

  // ── Agent jobs (read-only RUN_APPROVED_QUERY) ───────────────────────────
  const jc = await get('agent-jobs/catalogue', ['items', 'queue', 'readOnlyTypes']);
  if (!jc.items.every((j) => j.command === 'RUN_APPROVED_QUERY')) fail('a job that is not a read-only query is in the catalogue');
  // Jobs are queued and listed through the detect lane's per-device route (one job store).
  const JOBS = `${V1}/endpoints/${D}/agent-jobs`;
  await call('POST', JOBS, { token: admin, json: { type: 'RUN_APPROVED_QUERY', params: { queryId: 'select * from users' } }, ok: [400] });
  const { data: job } = await call('POST', JOBS, { token: admin, json: jc.items.find((j) => j.id === 'processes').request });
  const done = await until(`job ${job.jobId}`, 180, async () => {
    const j = await get(`agent-jobs/${job.jobId}`, ['jobKey', 'state', 'rows'], 'agent-jobs/:jobKey');
    if (['failed', 'expired', 'cancelled'].includes(j.state)) fail(`job ended ${j.state}: ${j.detail}`);
    return j.state === 'succeeded' ? j : null;
  });
  const { data: job2 } = await call('POST', JOBS, { token: admin, json: jc.items.find((j) => j.id === 'listening_ports').request });
  const cancel = await call('POST', `${V1}/agent-jobs/${job2.jobId}/cancel`, { token: admin, ok: [201, 400] });
  hit('POST', 'agent-jobs/:jobKey/cancel');
  const { data: hist } = await call('GET', JOBS, { token: admin });
  if (!hist.items.some((j) => j.jobId === job.jobId)) fail('job history lacks the job');
  prove(`agent jobs: catalogue of ${jc.items.length} read-only queries; a query string is refused; job ${job.jobId} (processes, queued through the per-device jobs route) returned ${done.rows.length} row(s); `
    + `cancel of ${job2.jobId}: ${cancel.status === 201 ? 'cancelled before delivery' : 'refused, the agent had already received it'}`);

  // ── Exists rows: verified on agent data ─────────────────────────────────
  const EM = 'endpoint-management';
  const emList = await get(`${EM}/endpoints`, ['items'], `${EM}/endpoints`);
  if (!emList.items.some((x) => x.deviceId === dev && x.agentStatus === 'healthy')) fail('managed endpoint table does not show the agent');
  await get(`${EM}/endpoints/${D}`, ['agent', 'management'], `${EM}/endpoints/:deviceId`);
  await get(`${EM}/overview`, ['summary']);
  await get(`${EM}/anomalies`, ['missingAgents']);
  await get(`${EM}/facets`, ['platforms', 'agentStatuses']);
  const pol = await get(`${EM}/policy`, ['groups', 'policy']);
  await get(`${EM}/policy/coverage`, ['enrolledAgents', 'capabilities']);
  const reps = await get(`${EM}/reports`, ['items']);
  for (const r of reps.items) await get(`${EM}/reports/${r.key}`, null, `${EM}/reports/:key`);
  const owner = await post(`${EM}/endpoints/${D}/owner`, { ownerPrincipalId: null }, ['deviceId', 'ownerPrincipalId'], `${EM}/endpoints/:deviceId/owner`);
  const comp = await get('endpoints/fleet-compliance', null);
  if (!Array.isArray(comp) || !comp.length) fail('fleet compliance has no rule from the agent');
  await get('reporting/audit-integrity', ['records', 'contiguous'], undefined, approver);
  await get('reporting/risk-posture', ['identityConfidence'], undefined, approver);
  await get('reporting/scorecard', ['kpis'], undefined, approver);
  const audit = await get('admin/audit', ['items'], undefined, approver);
  if (!audit.items.some((a) => String(a.action).startsWith('itops.'))) fail('audit trail lacks the itops actions');
  const verify = await get('admin/audit/verify', ['valid'], undefined, approver);
  if (!verify.valid) fail('audit chain does not verify');
  prove(`exists rows verified on agent data: endpoint table/detail/overview/anomalies/facets (agent status from heartbeats), policy (${pol.groups.length} group(s)), `
    + `${reps.items.length} reports, owner assignment (${owner.deviceId}), fleet compliance (${comp.length} agent rule(s)), reporting, audit chain valid`);

  // Every itops row of endpoints.tsv was called.
  const rows = readFile(ROWS_TSV).split('\n').slice(1).map((l) => l.split('\t')).filter((c) => c[4] === 'itops' && c[5] !== 'drop');
  const missing = rows.map((c) => `${c[0]} ${(c[6] || c[1]).replace('/api/v1/', '')}`).filter((r) => !seen.has(r));
  if (missing.length) fail(`itops rows not called: ${missing.join('; ')}`);
  prove(`scope itops: all ${rows.length} itops rows of endpoints.tsv answered with their documented shape`);
}
