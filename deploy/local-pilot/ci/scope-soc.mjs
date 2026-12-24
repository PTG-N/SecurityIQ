// SOC lane scope check (decision 15, docs/agent/scope/soc.md), called from
// e2e.mjs against the local pilot with the real Linux agent, after the
// automatic quarantine of the harmless marker file and its restore.
//
// Calls every `exists` and `build` endpoint of lane=soc in
// docs/agent/scope/endpoints.tsv as an authorised user and fails on 404,
// 5xx or a response that does not have the documented shape. With the real
// agent it also proves, end to end:
//   1. the agent's prevent detection of the marker becomes a detection and
//      an alert (the SOC pipeline), which can be assigned, grouped, triaged
//      and worked as an incident;
//   2. a signed threat-intel bundle (Ed25519, publisher key registered by an
//      admin) imports the marker's SHA-256, a campaign and an actor; an
//      unsigned copy is refused;
//   3. a retro-hunt finds the marker in stored agent events, and a new scan
//      of the restored marker is matched live against the indicator;
//   4. the detection story graph and the Postgres attack graph read it.
//
// Standalone (no agent): SIQ_API=http://127.0.0.1:8000 node scope-soc.mjs
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const TSV = join(dirname(fileURLToPath(import.meta.url)), '../../../docs/agent/scope/endpoints.tsv');

/** Every exists/build row of lane soc, at its neutral path when renamed. */
export function socRows() {
  return readFileSync(TSV, 'utf8').split('\n').slice(1).filter(Boolean).map((l) => l.split('\t'))
    .filter((c) => c[4] === 'soc' && !c[5].startsWith('drop')).map((c) => `${c[0]} ${c[6] || c[1]}`);
}

const MARKER_CONTENT = 'SIQ-TEST-MALWARE-MARKER-7F3A2C';
const MARKER_SHA256 = createHash('sha256').update(MARKER_CONTENT).digest('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');

/** Fail unless every key is present (dotted paths allowed). */
function shape(name, obj, keys, fail) {
  for (const k of keys) {
    let v = obj;
    for (const part of k.split('.')) v = v == null ? undefined : v[part];
    if (v === undefined) fail(`${name}: response has no "${k}" (got keys ${Object.keys(obj ?? {}).join(', ')})`);
  }
  return obj;
}

export async function socScope(h) {
  const { call, until, prove, log, fail, API, admin, approver, dev, login, ADMIN, waitCommand, MARKER_DIR, WEB } = h;
  const V1 = `${API}/api/v1`;
  const get = async (path, token = admin, ok = [200]) => (await call('GET', `${V1}${path}`, { token, ok })).data;
  const post = async (path, json, token = admin, ok = [200, 201]) => (await call('POST', `${V1}${path}`, { token, json, ok })).data;
  const put = async (path, json, token = admin, ok = [200]) => (await call('PUT', `${V1}${path}`, { token, json, ok })).data;
  const detection = await login('detection@securityiq.dev');
  const covered = new Set();
  const hit = (m, p) => covered.add(`${m} ${p}`);

  // ── 1. The agent's detection becomes an alert ─────────────────────────────
  let markerAlert = null;
  if (dev) {
    markerAlert = await until('the marker detection to be raised as an alert', 300, async () => {
      await post('/alerts/reconcile', {});
      const { alerts } = await get(`/alerts?deviceId=${encodeURIComponent(dev)}&limit=200`);
      return alerts.find((a) => a.sourceRuleId === 'SIQ_Test_Marker' && a.source === 'AGENT') ?? null;
    }, 10000);
    prove(`SOC pipeline: the agent's prevent detection SIQ_Test_Marker on ${dev} became alert ${markerAlert.id} (${markerAlert.severity}) with ${markerAlert.eventIds.length} agent event(s)`);
  }
  hit('POST', '/api/v1/alerts/reconcile');

  // ── 2. Alerts ─────────────────────────────────────────────────────────────
  const list = shape('GET alerts', await get('/alerts?limit=50'), ['total', 'alerts'], fail); hit('GET', '/api/v1/alerts');
  const anyAlert = markerAlert ?? list.alerts[0] ?? null;
  shape('GET alerts/summary', await get('/alerts/summary'), ['total', 'open', 'bySeverity', 'dataState'], fail); hit('GET', '/api/v1/alerts/summary');
  if (anyAlert) {
    shape('GET alerts/:id', await get(`/alerts/${anyAlert.id}`), ['id', 'status', 'severity'], fail);
    const evs = await get(`/alerts/${anyAlert.id}/events`);
    if (!Array.isArray(evs)) fail('GET alerts/:id/events is not a list');
    if (dev && !evs.some((e) => e.source === 'AGENT' && e.deviceId === dev)) fail('the marker alert has no agent source event');
  }
  hit('GET', '/api/v1/alerts/:id'); hit('GET', '/api/v1/alerts/:id/events');
  const assignees = shape('GET alerts/assignees', await get('/alerts/assignees'), ['items'], fail); hit('GET', '/api/v1/alerts/assignees');
  if (!assignees.items.some((u) => u.email === 'pilot-admin@securityiq.dev')) fail('pilot-admin is not listed as an assignee');
  if (assignees.items.some((u) => u.email === 'pilot-approver@securityiq.dev')) fail('pilot-approver (no case:write) is listed as an assignee');
  if (anyAlert) {
    const a = await post(`/alerts/${anyAlert.id}/assign`, { assignee: 'pilot-admin@securityiq.dev' });
    if (a.assignedTo !== 'pilot-admin@securityiq.dev') fail(`assign: ${JSON.stringify(a).slice(0, 200)}`);
    await post(`/alerts/${anyAlert.id}/assign`, { assignee: 'pilot-approver@securityiq.dev' }, admin, [400]);
    await post(`/alerts/${anyAlert.id}/assign`, { assignee: null }, approver, [403]);
    const b = shape('POST alerts/assign', await post('/alerts/assign', { ids: [anyAlert.id], assignee: 'pilot-admin@securityiq.dev' }), ['assigned', 'not_found'], fail);
    if (b.assigned !== 1) fail(`bulk assign: ${JSON.stringify(b)}`);
  }
  hit('POST', '/api/v1/alerts/:id/assign'); hit('POST', '/api/v1/alerts/assign');
  const groups = shape('GET alerts/groups', await get('/alerts/groups'), ['items', 'data_state'], fail); hit('GET', '/api/v1/alerts/groups');
  shape('GET alerts/hosts', await get('/alerts/hosts'), ['items'], fail); hit('GET', '/api/v1/alerts/hosts');
  if (dev && !groups.items.some((g) => g.rule_id === 'SIQ_Test_Marker')) fail('alerts/groups has no SIQ_Test_Marker group');
  const tri = shape('GET alerts/triage', await get('/alerts/triage'), ['health.status', 'health.breached', 'items', 'sla_ack_minutes'], fail); hit('GET', '/api/v1/alerts/triage');
  if (dev && !tri.items.some((i) => i.sla?.due_at)) fail('triage items carry no SLA');
  const ack = shape('POST alerts/groups/acknowledge', await post('/alerts/groups/acknowledge', { rule_id: 'SIQ_Test_Marker', note: 'local pilot CI' }), ['acknowledged', 'ids'], fail);
  hit('POST', '/api/v1/alerts/groups/acknowledge');
  shape('GET alerts/insights', await get('/alerts/insights?days=7'), ['daily', 'time_to_acknowledge_minutes.overall', 'backlog'], fail); hit('GET', '/api/v1/alerts/insights');
  if (anyAlert && anyAlert.status === 'acknowledged') {
    await post(`/alerts/${anyAlert.id}/status`, { status: 'investigating', note: 'local pilot CI' });
  } else if (anyAlert && ack.acknowledged === 0 && anyAlert.status === 'new') {
    await post(`/alerts/${anyAlert.id}/status`, { status: 'acknowledged' });
  }
  hit('POST', '/api/v1/alerts/:id/status');

  // Generation switch: approver cannot; admin (detection:tune) can, with a reason.
  shape('GET alerts/generation', await get('/alerts/generation'), ['enabled', 'all', 'rules', 'suppressed', 'pipeline'], fail); hit('GET', '/api/v1/alerts/generation');
  await post('/alerts/generation/disable', { scope: 'rule', rule_id: 'SIQ.CI.Noise', reason: 'local pilot CI: noisy test rule' }, approver, [403]);
  await post('/alerts/generation/disable', { scope: 'rule', rule_id: 'SIQ.CI.Noise', reason: 'short' }, admin, [400]);
  const off = await post('/alerts/generation/disable', { scope: 'rule', rule_id: 'SIQ.CI.Noise', reason: 'local pilot CI: noisy test rule' });
  if (!off.rules.some((r) => r.rule_id === 'SIQ.CI.Noise' && r.enabled === false)) fail('rule generation was not disabled');
  const on = await post('/alerts/generation/enable', { scope: 'rule', rule_id: 'SIQ.CI.Noise', reason: 'local pilot CI: noisy test over' });
  if (!on.rules.some((r) => r.rule_id === 'SIQ.CI.Noise' && r.enabled === true)) fail('rule generation was not re-enabled');
  hit('POST', '/api/v1/alerts/generation/disable'); hit('POST', '/api/v1/alerts/generation/enable');
  shape('GET alerts/generation/suppressed', await get('/alerts/generation/suppressed'), ['total', 'items'], fail); hit('GET', '/api/v1/alerts/generation/suppressed');
  shape('GET alerts/vulnerability-policy', await get('/alerts/vulnerability-policy'), ['policy.enabled', 'findings.open'], fail); hit('GET', '/api/v1/alerts/vulnerability-policy');
  await put('/alerts/vulnerability-policy', { enabled: true }, approver, [403]);
  const vp = await put('/alerts/vulnerability-policy', { enabled: true, min_severity: 'critical', kev_always: true });
  if (!vp.policy.enabled || vp.policy.version < 1) fail(`vulnerability policy: ${JSON.stringify(vp.policy)}`);
  hit('PUT', '/api/v1/alerts/vulnerability-policy');

  // ── 3. Incidents ──────────────────────────────────────────────────────────
  shape('GET incidents/metrics', await get('/incidents/metrics'), ['mtta_minutes', 'mttc_minutes', 'mttr_minutes', 'by_severity'], fail);
  hit('GET', '/api/v1/incidents/metrics');
  let incKey = null;
  const ids = (await get('/alerts?limit=5')).alerts.map((a) => a.id);
  if (ids.length) {
    const inc = shape('POST incidents', await post('/incidents', { title: 'Local pilot CI incident', alert_ids: ids.slice(0, 1), tags: ['ci'] }),
      ['incident_key', 'alerts', 'trail', 'allowed_transitions'], fail);
    incKey = inc.incident_key;
    await post('/incidents', { title: 'x', alert_ids: ids.slice(0, 1) }, admin, [400]);
    await post('/incidents', { title: 'Approver cannot', alert_ids: ids.slice(0, 1) }, approver, [403]);
    if (ids.length > 1) {
      await post(`/incidents/${incKey}/alerts`, { alert_ids: ids.slice(1, 2) });
      await post(`/incidents/${incKey}/alerts/remove`, { alert_ids: ids.slice(1, 2), reason: 'local pilot CI' });
    } else {
      await post(`/incidents/${incKey}/alerts`, { alert_ids: ids.slice(0, 1) });
      await post(`/incidents/${incKey}/alerts/remove`, { alert_ids: ids.slice(0, 1) }, admin, [400]); // must keep one alert
    }
    await post(`/incidents/${incKey}/assign`, { assignee: 'pilot-admin@securityiq.dev' });
    await post(`/incidents/${incKey}/notes`, { body: 'Local pilot CI note.' });
    await post(`/incidents/${incKey}/tags`, { tags: ['ci', 'pilot'] });
    await post(`/incidents/${incKey}/status`, { status: 'investigating' });
    await post(`/incidents/${incKey}/status`, { status: 'new' }, admin, [400]);
    await post(`/incidents/${incKey}/status`, { status: 'contained' });
    await post(`/incidents/${incKey}/status`, { status: 'resolved', resolution: 'Harmless test marker.' });
    const d = shape('GET incidents/:key', await get(`/incidents/${incKey}`), ['incident_key', 'status', 'notes', 'trail', 'timings_minutes.to_resolve'], fail);
    if (d.status !== 'resolved' || d.notes.length !== 1 || d.trail.length < 7) fail(`incident detail: status ${d.status}, ${d.notes.length} note(s), ${d.trail.length} trail entries`);
    const l = shape('GET incidents', await get('/incidents?status=resolved'), ['total', 'items'], fail);
    if (!l.items.some((i) => i.incident_key === incKey)) fail('the incident is not listed');
    const mt = await get('/incidents/metrics');
    if (mt.incidents < 1 || mt.mttr_minutes === null) fail(`incident metrics: ${JSON.stringify(mt).slice(0, 300)}`);
    prove(`incident ${incKey}: created from an alert, alerts added/removed, assigned, noted, tagged, investigating → contained → resolved, ${d.trail.length} trail entries; MTTR ${mt.mttr_minutes} min`);
  } else {
    await get('/incidents');
  }
  await get('/incidents/INC-20000101-000000', admin, [404]);
  for (const r of ['', '/:key', '/:key/alerts', '/:key/alerts/remove', '/:key/assign', '/:key/notes', '/:key/status', '/:key/tags']) hit(r === '' ? 'GET' : 'POST', `/api/v1/incidents${r}`);
  hit('POST', '/api/v1/incidents'); hit('GET', '/api/v1/incidents/:key');

  // ── 4. Threat intelligence: a signed bundle ───────────────────────────────
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
  const csv = Buffer.from(`type,value,confidence,tlp,description,campaign\nsha256,${MARKER_SHA256},90,green,local pilot marker file,Pilot Marker Campaign\n`);
  const stix = Buffer.from(JSON.stringify({ type: 'bundle', id: 'bundle--pilot', objects: [
    { type: 'intrusion-set', id: 'intrusion-set--pilot', name: 'Pilot Test Actor', aliases: ['PTA'] },
    { type: 'campaign', id: 'campaign--pilot', name: 'Pilot Marker Campaign' },
    { type: 'relationship', id: 'relationship--a', relationship_type: 'attributed-to', source_ref: 'campaign--pilot', target_ref: 'intrusion-set--pilot' },
    { type: 'indicator', id: 'indicator--pilot', pattern_type: 'stix', pattern: "[domain-name:value = 'c2.siq-pilot.invalid']", confidence: 75 },
    { type: 'relationship', id: 'relationship--b', relationship_type: 'indicates', source_ref: 'indicator--pilot', target_ref: 'campaign--pilot' },
  ] }));
  const manifest = Buffer.from(JSON.stringify({ format: 'securityiq.ti-bundle/v1', publisher: 'local pilot CI', files: [
    { path: 'stix/pilot.json', feed: 'pilot-stix', format: 'stix2', sha256: sha(stix) },
    { path: 'marker.csv', feed: 'pilot-hashes', format: 'csv', sha256: sha(csv) },
  ] }));
  const upload = { manifest: manifest.toString('base64'), signature: sign(null, manifest, privateKey).toString('base64'),
    files: [{ path: 'stix/pilot.json', data: stix.toString('base64') }, { path: 'marker.csv', data: csv.toString('base64') }] };
  await post('/integrations/threat-intel/bundle-keys', { public_key: raw, label: 'local pilot CI' }, approver, [403]);
  const key = await post('/integrations/threat-intel/bundle-keys', { public_key: raw, label: 'local pilot CI publisher' });
  shape('GET bundle-keys', await get('/integrations/threat-intel/bundle-keys'), ['items'], fail);
  const forged = { ...upload, signature: sign(null, manifest, generateKeyPairSync('ed25519').privateKey).toString('base64') };
  await post('/integrations/threat-intel/sync', { upload: forged }, admin, [400]);
  await post('/integrations/threat-intel/sync', { upload }, approver, [403]);
  const synced = shape('POST threat-intel/sync', await post('/integrations/threat-intel/sync', { upload }), ['mode', 'key_id', 'results'], fail);
  if (synced.results.some((r) => r.status !== 'succeeded')) fail(`bundle import: ${JSON.stringify(synced.results)}`);
  hit('POST', '/api/v1/integrations/threat-intel/sync');
  prove(`signed threat-intel bundle (Ed25519 key ${key.key_id}) imported: ${synced.results.map((r) => `${r.feed_id} +${r.added}`).join(', ')}; a forged signature was refused (400)`);
  const feeds = shape('GET threat-intel/feeds', await get('/integrations/threat-intel/feeds'), ['items', 'online_enabled'], fail); hit('GET', '/api/v1/integrations/threat-intel/feeds');
  if (!feeds.items.some((f) => f.feed_id === 'pilot-hashes' && f.state === 'fresh' && f.indicators_active === 1)) fail(`feeds: ${JSON.stringify(feeds.items)}`);
  shape('GET threat-intel/status', await get('/integrations/threat-intel/status'), ['overall', 'feeds', 'indicators.active', 'matching'], fail); hit('GET', '/api/v1/integrations/threat-intel/status');
  const camps = shape('GET campaigns', await get('/integrations/threat-intel/campaigns'), ['items'], fail); hit('GET', '/api/v1/integrations/threat-intel/campaigns');
  const camp = camps.items.find((c) => c.name === 'Pilot Marker Campaign' && c.source === 'pilot-stix');
  if (!camp || camp.actor !== 'Pilot Test Actor') fail(`campaign from the bundle: ${JSON.stringify(camps.items).slice(0, 300)}`);
  shape('GET campaigns/:id', await get(`/integrations/threat-intel/campaigns/${camp.id}`), ['name', 'indicators_by_type', 'devices_matched'], fail); hit('GET', '/api/v1/integrations/threat-intel/campaigns/:id');
  const newCamp = await post('/integrations/threat-intel/campaigns', { name: `CI manual campaign ${Date.now()}`, tlp: 'green' });
  if (!newCamp.id) fail('manual campaign not created'); hit('POST', '/api/v1/integrations/threat-intel/campaigns');
  const actors = shape('GET threat-actors', await get('/integrations/threat-intel/threat-actors'), ['items'], fail); hit('GET', '/api/v1/integrations/threat-intel/threat-actors');
  const actor = actors.items.find((a) => a.name === 'Pilot Test Actor');
  if (!actor) fail('threat actor from the bundle missing');
  shape('GET threat-actors/:id', await get(`/integrations/threat-intel/threat-actors/${actor.id}`), ['name', 'campaigns', 'indicators'], fail); hit('GET', '/api/v1/integrations/threat-intel/threat-actors/:id');
  await post('/integrations/threat-intel/threat-actors', { name: `CI actor ${Date.now()}` }, approver, [403]);
  const newActor = await post('/integrations/threat-intel/threat-actors', { name: `CI actor ${Date.now()}`, motivation: 'test' });
  if (!newActor.id) fail('manual actor not created'); hit('POST', '/api/v1/integrations/threat-intel/threat-actors');
  shape('GET tlp-clearance', await get('/integrations/threat-intel/tlp-clearance'), ['max_tlp', 'levels'], fail); hit('GET', '/api/v1/integrations/threat-intel/tlp-clearance');
  await put('/integrations/threat-intel/tlp-clearance', { max_tlp: 'clear', reason: 'local pilot CI check' }, approver, [403]);
  await put('/integrations/threat-intel/tlp-clearance', { max_tlp: 'clear', reason: 'local pilot CI check' });
  const hidden = await get('/endpoint-security/threat-intel/indicators?source=pilot-hashes');
  if (!hidden.items.every((i) => i.withheld && i.value === null)) fail('TLP clearance did not withhold green indicators');
  await put('/integrations/threat-intel/tlp-clearance', { max_tlp: 'amber', reason: 'local pilot CI check done' });
  hit('PUT', '/api/v1/integrations/threat-intel/tlp-clearance');
  const manual = await post('/endpoint-security/threat-intel/indicators', { value: 'manual.siq-pilot.invalid', confidence: 60, tlp: 'green', description: 'CI manual' });
  if (manual.source !== 'manual' || manual.type !== 'domain') fail(`manual indicator: ${JSON.stringify(manual).slice(0, 200)}`);

  // ── 5. IOC matching: retro-hunt and live ──────────────────────────────────
  const hunt = shape('POST ngav/ioc-retro-hunt', await post('/endpoint-security/ngav/ioc-retro-hunt', { hashes: [MARKER_SHA256], lookback_days: 7 }),
    ['hunt_id', 'events_matched', 'devices', 'new_matches', 'found'], fail);
  hit('POST', '/api/v1/endpoint-security/ngav/ioc-retro-hunt');
  if (dev) {
    if (!hunt.found.some((f) => f.hash === MARKER_SHA256 && f.devices.includes(dev) && f.is_indicator)) fail(`retro-hunt: ${JSON.stringify(hunt).slice(0, 400)}`);
    if (hunt.new_matches < 1) fail('retro-hunt raised no match');
    prove(`IOC retro-hunt ${hunt.hunt_id}: the marker SHA-256 found in ${hunt.events_matched} stored agent event(s) on ${dev}; ${hunt.new_matches} match(es), ${hunt.alerts_raised} alert(s)`);
  }
  const ind = (await get(`/endpoint-security/threat-intel/indicators?source=pilot-hashes&type=sha256`)).items[0];
  if (!ind || ind.value !== MARKER_SHA256) fail('the marker indicator is not searchable');
  hit('GET', '/api/v1/endpoint-security/threat-intel/indicators');
  if (dev && waitCommand && MARKER_DIR) {
    const before = (await get(`/endpoint-security/threat-intel/indicators/${ind.id}`)).matches.total;
    // Earlier steps may have quarantined the marker again: write a fresh copy (same harmless content, own name).
    mkdirSync(MARKER_DIR, { recursive: true });
    writeFileSync(join(MARKER_DIR, 'siq-marker-soc.txt'), MARKER_CONTENT);
    const { data: scan } = await call('POST', `${ADMIN}/devices/${dev}/commands`, { token: admin, json: { type: 'SCAN_PATH', params: { path: MARKER_DIR } } });
    await waitCommand(admin, dev, scan.id, 180);
    const live = await until('a live IOC match of the rescanned marker', 300, async () => {
      await post('/alerts/reconcile', {});
      const d = await get(`/endpoint-security/threat-intel/indicators/${ind.id}`);
      const m = d.matches.recent.find((x) => x.mode === 'live' && x.device_id === dev);
      return d.matches.total > before && m ? m : null;
    }, 10000);
    prove(`live IOC matching: SCAN_PATH ${scan.id} re-detected the marker; event ${live.event_key} (${live.event_type}) matched indicator ${ind.id} on ${live.matched_field} within the pipeline's settle time`);
  }
  shape('GET threat-intel/indicators/:id', await get(`/endpoint-security/threat-intel/indicators/${ind.id}`), ['provenance.bundle_key_id', 'matches.total', 'import'], fail);
  hit('GET', '/api/v1/endpoint-security/threat-intel/indicators/:id');
  const sum = shape('GET endpoint-security/threat-intel', await get('/endpoint-security/threat-intel'), ['indicators.active', 'matches', 'retro_hunts', 'matching'], fail);
  hit('GET', '/api/v1/endpoint-security/threat-intel');
  if (!sum.last_retro_hunt) fail('summary has no retro-hunt');
  const rep = shape('GET reputation', await get(`/integrations/threat-intel/reputation?value=x.c2.siq-pilot.invalid`), ['verdict', 'indicators', 'sightings'], fail);
  if (rep.verdict !== 'malicious') fail(`reputation of a subdomain of a 75-confidence indicator: ${rep.verdict}`);
  const unk = await get(`/integrations/threat-intel/reputation?value=198.51.100.77`);
  if (unk.verdict !== 'unknown') fail('an unlisted IP is not "unknown"');
  hit('GET', '/api/v1/integrations/threat-intel/reputation');
  const hl = shape('GET hash-lookup', await get(`/integrations/threat-intel/hash-lookup?hash=${MARKER_SHA256}`), ['verdict', 'known_by', 'agent_detections', 'sightings'], fail);
  if (hl.verdict !== 'malicious' || !hl.known_by.includes('pilot-hashes')) fail(`hash lookup: ${JSON.stringify(hl).slice(0, 300)}`);
  if (dev && !hl.agent_detections.some((d) => d.device_id === dev)) fail('hash lookup shows no agent detection of the marker');
  await get('/integrations/threat-intel/hash-lookup?hash=nothex', admin, [400]);
  hit('GET', '/api/v1/integrations/threat-intel/hash-lookup');

  // ── 6. Detections, rules, hunt, correlation, risk ─────────────────────────
  const dets = await get(`/detections${dev ? `?deviceId=${encodeURIComponent(dev)}` : ''}`);
  const detItems = Array.isArray(dets) ? dets : (dets.items ?? dets.detections ?? []);
  hit('GET', '/api/v1/detections');
  const marker = detItems.find((d) => (d.ruleId ?? d.rule_id) === 'SIQ_Test_Marker');
  if (dev && !marker) fail(`GET detections has no agent SIQ_Test_Marker detection (got ${detItems.length})`);
  const detKey = marker?.detectionKey ?? marker?.detection_key ?? detItems[0]?.detectionKey;
  if (detKey) await post(`/detections/${encodeURIComponent(detKey)}/status`, { status: 'investigating' });
  hit('POST', '/api/v1/detections/:detectionKey/status');
  await get('/detections/attack-matrix'); hit('GET', '/api/v1/detections/attack-matrix');
  shape('GET detections/rules', await get('/detections/rules'), ['items'], fail); hit('GET', '/api/v1/detections/rules');
  const rules = shape('GET rules', await get('/rules', detection), ['items'], fail); hit('GET', '/api/v1/rules');
  const ruleKey = rules.items[0]?.ruleKey;
  if (dev && !rules.items.some((r) => r.agentResults?.devices > 0)) fail('GET rules shows no agent rule results');
  if (ruleKey) {
    shape('GET rules/:key/shadow-metrics', await get(`/rules/${encodeURIComponent(ruleKey)}/shadow-metrics`, detection), ['evaluated', 'failRate'], fail);
    // Lane idp (IDENTITY.md 5.2): detection engineers hold rule:approve. Moving an
    // active rule back to shadow is not a legal transition: 404 naming the allowed ones, never 403 or 5xx.
    const tr = await call('POST', `${V1}/rules/${encodeURIComponent(ruleKey)}/transition/shadow`, { token: detection, ok: [200, 201, 404] });
    if (tr.status === 404 && !/Allowed/.test(JSON.stringify(tr.data))) fail(`rule transition 404 without the allowed transitions: ${JSON.stringify(tr.data)}`);
  }
  hit('GET', '/api/v1/rules/:ruleKey/shadow-metrics'); hit('POST', '/api/v1/rules/:ruleKey/transition/:to');
  const bundle = await call('GET', `${V1}/rules/bundle`, { ok: [200, 404] });
  if (bundle.status === 200 && !bundle.data.content_hash) fail('rule bundle has no content hash');
  hit('GET', '/api/v1/rules/bundle');
  const hunted = shape('GET hunt', await get(`/hunt?limit=10${dev ? `&deviceId=${encodeURIComponent(dev)}` : ''}`), ['events', 'alerts', 'vulnerabilities', 'assets', 'dataState'], fail);
  if (dev && !hunted.events.rows.some((e) => e.source === 'AGENT')) fail('hunt returns no agent events for the device');
  hit('GET', '/api/v1/hunt');
  shape('GET hunt/facets', await get('/hunt/facets'), ['sources', 'eventTypes'], fail); hit('GET', '/api/v1/hunt/facets');
  if (dev) {
    shape('GET hunt/asset', await get(`/hunt/asset/${encodeURIComponent(dev)}`), ['alerts', 'events', 'vulnerabilities'], fail);
    const corr = shape('GET correlation/device', await get(`/correlation/device/${encodeURIComponent(dev)}`), ['timeline', 'contributors'], fail);
    if (!corr.contributors.some((c) => c.source === 'AGENT')) fail('correlation has no AGENT contributor');
  }
  hit('GET', '/api/v1/hunt/asset/:deviceId'); hit('GET', '/api/v1/correlation/device/:deviceId');
  shape('GET correlation/multi-source', await get('/correlation/multi-source'), ['devices'], fail); hit('GET', '/api/v1/correlation/multi-source');
  if (dev) {
    const rc = await post(`/risk/assess/${encodeURIComponent(dev)}`, {});
    const caseKey = rc.caseKey ?? rc.case?.caseKey;
    if (!caseKey) fail(`risk assess: ${JSON.stringify(rc).slice(0, 200)}`);
    shape('GET risk/cases/:key', await get(`/risk/cases/${encodeURIComponent(caseKey)}`), ['case', 'sla'], fail);
    await post(`/risk/cases/${encodeURIComponent(caseKey)}/acknowledge`, {});
  }
  hit('POST', '/api/v1/risk/assess/:deviceId'); hit('GET', '/api/v1/risk/cases/:caseKey'); hit('POST', '/api/v1/risk/cases/:caseKey/acknowledge');
  shape('GET risk/cases', await get('/risk/cases'), ['items'], fail); hit('GET', '/api/v1/risk/cases');

  // ── 7. Attack paths and the security overview ─────────────────────────────
  if (detKey) {
    const story = shape('GET story', await get(`/graph/detections/${encodeURIComponent(detKey)}/story`), ['nodes', 'edges', 'timeline', 'counts'], fail);
    const types = new Set(story.nodes.map((n) => n.type));
    for (const t of ['detection', 'device']) if (!types.has(t)) fail(`story graph has no ${t} node`);
    if (dev && !types.has('alert')) fail('story graph has no alert node');
    if (dev) prove(`detection story for ${detKey}: ${story.nodes.length} nodes (${[...types].join(', ')}), ${story.edges.length} edges, ${story.timeline.length} agent events`);
  }
  hit('GET', '/api/v1/graph/detections/:detectionKey/story');
  if (dev) {
    const br = shape('GET blast-radius', await get(`/graph/endpoints/${encodeURIComponent(dev)}/blast-radius?hops=3`), ['reachable', 'summary', 'comparison', 'observed'], fail);
    if (br.observed !== true) fail('blast radius is not marked observed');
    shape('GET graph/paths', await get(`/graph/paths?from=device:${encodeURIComponent(dev)}`), ['mode', 'paths', 'nodes', 'edges_considered'], fail);
    shape('GET graph/paths attack', await get(`/graph/paths?to=device:${encodeURIComponent(dev)}`), ['mode', 'paths'], fail);
    const ov = shape('GET security/endpoints/:id', await get(`/security/endpoints/${encodeURIComponent(dev)}`), ['device', 'risk.score', 'alerts', 'threat_intel', 'blast_radius'], fail);
    if (ov.threat_intel.matches_30d < 1) fail('endpoint risk shows no IOC match');
  }
  await get('/graph/paths', admin, [400]);
  hit('GET', '/api/v1/graph/endpoints/:deviceId/blast-radius'); hit('GET', '/api/v1/graph/paths'); hit('GET', '/api/v1/security/endpoints/:deviceId');
  const over = shape('GET security/overview', await get('/security/overview'), ['domains.endpoints', 'domains.alerts', 'domains.incidents', 'domains.threat_intel'], fail);
  if (dev && over.domains.endpoints.enrolled < 1) fail('overview shows no enrolled endpoint');
  hit('GET', '/api/v1/security/overview');
  const fm = shape('GET security/feature-map', await get('/security/feature-map'), ['items'], fail);
  if (dev && fm.items.find((i) => i.falcon === 'Falcon Prevent (NGAV)')?.status !== 'running') fail('feature map: prevent not running');
  hit('GET', '/api/v1/security/feature-map');
  const wf = shape('GET security/workflows', await get('/security/workflows'), ['pipeline', 'items'], fail);
  if (dev && !wf.items.some((i) => i.rule_id === 'SIQ_Test_Marker' && i.reached.includes('alert'))) fail('workflow trace of the marker has no alert stage');
  hit('GET', '/api/v1/security/workflows');

  // ── 8. Console pages ──────────────────────────────────────────────────────
  if (WEB) {
    for (const [path, text] of [['/soc', '>SOC<'], ['/soc/alerts', '>Alerts<'], ['/soc/incidents', '>Incidents<'], ['/soc/threat-intel', '>Threat intelligence<'], ['/soc/attack-paths', '>Attack paths<']]) {
      const res = await fetch(`${WEB}${path}`);
      const html = await res.text();
      if (res.status !== 200 || !html.includes(text)) fail(`console ${path}: HTTP ${res.status}, "${text}" ${html.includes(text) ? 'found' : 'missing'}`);
      if (/wazuh|greenbone|openvas|velociraptor|osquery|clamav|netbird|openziti/i.test(html)) fail(`console ${path} names an open-source tool`);
    }
    prove('console SOC pages (/soc, alerts, incidents, threat intelligence, attack paths) answer 200 and name no open-source tool');
  }

  const missing = socRows().filter((r) => !covered.has(r));
  if (missing.length) fail(`soc scope rows not exercised: ${missing.join(', ')}`);
  log(`soc scope: all ${socRows().length} lane rows exercised`);
  return covered;
}

// Standalone run against a stack without an agent.
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const API = process.env.SIQ_API || 'http://127.0.0.1:8000';
  const log = (m) => console.log(`[soc] ${m}`);
  const fail = (m) => { throw new Error(m); };
  const prove = (m) => log(`PROVEN: ${m}`);
  async function call(method, url, { token, json, ok = [200, 201] } = {}) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (json !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, { method, headers, body: json === undefined ? undefined : JSON.stringify(json) });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!ok.includes(res.status)) fail(`${method} ${url}: HTTP ${res.status} ${text.slice(0, 400)}`);
    return { status: res.status, data };
  }
  async function until(what, secs, fn, every = 3000) {
    const end = Date.now() + secs * 1000;
    let last;
    while (Date.now() < end) { try { last = await fn(); } catch (e) { last = e; } if (last && !(last instanceof Error)) return last; await new Promise((r) => setTimeout(r, every)); }
    fail(`timed out waiting for ${what}${last instanceof Error ? `: ${last.message}` : ''}`);
  }
  const login = async (email) => (await call('POST', `${API}/api/v1/auth/dev-login`, { json: { email } })).data.token;
  socScope({ call, until, prove, log, fail, API, ADMIN: `${API}/api/v1/agent-control/admin`, admin: await login('pilot-admin@securityiq.dev'),
    approver: await login(process.env.SIQ_APPROVER || 'pilot-approver@securityiq.dev'), dev: process.env.SIQ_DEVICE || null, login })
    .then((c) => { log(`OK (${c.size} endpoints)`); if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `soc scope: ${c.size} endpoints OK\n`); })
    .catch((err) => { console.error(`SOC SCOPE FAILED: ${err.message}`); process.exit(1); });
}
