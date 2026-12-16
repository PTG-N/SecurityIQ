// Remote assistance, view only (decision 14, batch D2; docs/agent/REMOTE-ASSISTANCE.md)
// in the local pilot, called from e2e.mjs after private access (the access
// gateway gw-pilot is up; it also runs the assist relay, -assist-viewer-listen).
//
// The CI agent is built with the assistfixture tag: its "desktop" is
// SIQ_ASSIST_DIR. The fixture writes prompt.json when the consent prompt is
// shown, reads `consent` (accept | decline) as the user's answer, writes
// indicator.json for the sharing bar, treats a `stop` file as the user
// pressing Stop sharing, and counts captures in captures.txt. Everything
// else is real: the signed START/END commands, the agent's replay store,
// the relay with the device's mTLS stream and the pinned certificate, the
// control plane's relay document, frames route, audit chain and timeout.
//
// Proves: no frames before consent; declined consent yields nothing;
// accepted consent streams frames to the technician's viewer; Stop and
// expiry both end the session (and END from the console); the same signed
// START delivered again is rejected as a replay.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export async function remoteAssistance(h) {
  const { call, until, prove, log, fail, sleep, commands, device, admin, approver, dev, API, OUT } = h;
  const AS = `${API}/api/v1/assist`;
  const DIR = process.env.SIQ_ASSIST_DIR || '/tmp/siq-assist';
  const file = (n) => (existsSync(join(DIR, n)) ? readFileSync(join(DIR, n), 'utf8') : '');
  const put = (n, v) => writeFileSync(join(DIR, n), v);
  const captures = () => Number(file('captures.txt') || 0);
  const evidence = {};

  // Relay and settings: config:write (the approver, CISO, is refused).
  await call('PUT', `${AS}/relays`, { token: approver, json: { gateway_key: 'gw-pilot', viewer_url: 'https://access-gateway:8445' }, ok: [403] });
  await call('PUT', `${AS}/relays`, { token: admin, json: { gateway_key: 'gw-pilot', viewer_url: 'https://access-gateway:8445' } });
  await call('PUT', `${AS}/settings`, { token: admin, json: { require_second_approver: true, max_session_minutes: 10 } });
  const relay = await until('the assist relay to poll its signed relay document', 120, async () => {
    const { data } = await call('GET', `${AS}/relays`, { token: admin });
    const r = (data.items ?? []).find((x) => x.gateway_key === 'gw-pilot');
    return r?.state === 'online' && r.registered ? r : null;
  });
  log(`assist relay gw-pilot online (last poll ${relay.last_seen_at})`);
  const { data: pub } = await call('POST', `${AS}/publish`, { token: admin, json: { device_group: 'local-pilot' } });
  if (!pub.assist?.enabled || pub.assist.relays?.[0]?.id !== 'gw-pilot') fail(`assist section: ${JSON.stringify(pub)}`);
  await until('the assist module to apply the policy', 240, async () => {
    const d = await device(admin, dev);
    const a = (d.heartbeat?.moduleHealth ?? []).find((m) => m.module === 'assist');
    return String(d.policy.applied) === String(pub.version) && a?.state === 'healthy' ? a : null;
  });
  prove(`assist section published (policy ${pub.version}: relay gw-pilot with its pinned certificate); the agent's assist module is healthy`);

  const session = async (id) => (await call('GET', `${AS}/sessions/${id}`, { token: admin })).data;
  const frames = async (id, token = admin, ok = [200]) => call('GET', `${AS}/sessions/${id}/frames?after=0`, { token, ok });
  const waitStatus = (id, statuses, secs = 120) => until(`session ${id} to be ${statuses.join('/')}`, secs, async () => {
    const s = await session(id);
    return statuses.includes(s.status) ? s : null;
  });
  const waitPrompt = (id) => until(`the consent prompt for ${id}`, 120, async () => {
    const p = file('prompt.json');
    if (!p) return null;
    const j = JSON.parse(p);
    return j.prompt?.session_id === id ? j : null;
  }, 1000);

  /** Request (pilot-admin), check separation of duties, approve (pilot-approver). */
  const open = async (reason, minutes) => {
    rmSync(join(DIR, 'consent'), { force: true });
    const { data: s } = await call('POST', `${AS}/sessions`, { token: admin, json: { device_id: dev, reason, ticket: 'INC-PILOT-1', minutes } });
    if (s.status !== 'awaiting_approval' || !s.requires_approval) fail(`request: ${JSON.stringify(s)}`);
    const self = await call('POST', `${AS}/sessions/${s.id}/approve`, { token: admin, ok: [403] });
    if (self.status !== 403) fail('the technician approved their own session');
    const { data: a } = await call('POST', `${AS}/sessions/${s.id}/approve`, { token: approver, json: { note: 'local pilot CI' } });
    if (a.status !== 'issued' || !a.command_id) fail(`approve: ${JSON.stringify(a)}`);
    return a;
  };

  // ── 1. Declined consent yields nothing ─────────────────────────────────────
  const capturesAtStart = captures();
  const d = await open('Local pilot: declined session', 5);
  const dp = await waitPrompt(d.id);
  for (const want of ['pilot-admin@securityiq.dev', 'Local pilot: declined session', 'INC-PILOT-1', 'VIEW', 'cannot control']) {
    if (!dp.text.includes(want)) fail(`the prompt does not say ${want}: ${dp.text}`);
  }
  await sleep(3000);
  // 503 while the relay has not yet polled the document that names the session: nothing to show either way.
  const beforeRes = await frames(d.id, admin, [200, 503]);
  const before = beforeRes.status === 200 ? beforeRes.data : { tiles: [], relay: beforeRes.status };
  if (before.tiles.length || captures() !== capturesAtStart) fail(`frames before consent: ${JSON.stringify(before).slice(0, 300)}, captures ${captures()}`);
  put('consent', 'decline');
  const declined = await waitStatus(d.id, ['declined', 'failed', 'ended']);
  if (declined.status !== 'declined' || declined.consent !== 'declined' || declined.started_at) fail(`declined: ${JSON.stringify(declined)}`);
  if (captures() !== capturesAtStart || declined.relay_stats) fail(`a declined session captured or streamed: ${captures()} ${JSON.stringify(declined.relay_stats)}`);
  const afterDecline = (await frames(d.id)).data;
  if (afterDecline.tiles.length || afterDecline.state !== 'ended') fail(`frames after decline: ${JSON.stringify(afterDecline)}`);
  evidence.declined = declined;
  prove(`declined consent: session ${d.id} was approved by a second person (own approval 403), the user saw a prompt naming `
    + 'the technician, reason and ticket, no frame was captured or relayed before or after the answer, and the session ended declined');

  // ── 2. The same signed START delivered again is rejected (replay) ─────────
  {
    // The agent's own final result for the START must be in first, or it
    // could land after the re-queue and look like the answer.
    await until('the final result of the declined START', 120, async () => {
      const x = (await commands(admin, dev)).find((y) => y.id === d.command_id);
      return x && x.status === 'failed' && x.result?.output?.consent === 'declined' ? x : null;
    });
    await sleep(3000);
    const shown = file('prompt.json');
    const sql = `UPDATE agent_command SET status = 'queued', delivered_at = NULL, delivery_count = 0, finished_at = NULL, result = NULL,
      accepted_at = NULL, final_deadline_at = NULL WHERE id = '${d.command_id}' AND type = 'START_ASSIST_SESSION'`;
    const r = spawnSync('docker', ['compose', '-f', 'deploy/local-pilot/docker-compose.yml', 'exec', '-T', 'postgres',
      'psql', '-U', 'postgres', '-d', 'securityiq', '-v', 'ON_ERROR_STOP=1', '-c', sql], { encoding: 'utf8' });
    if (r.status !== 0 || !/UPDATE 1/.test(r.stdout)) fail(`could not re-queue the START command: ${r.stdout} ${r.stderr}`);
    const c = await until('the agent to answer the re-delivered START', 120, async () => {
      const x = (await commands(admin, dev)).find((y) => y.id === d.command_id);
      return x && ['rejected', 'succeeded', 'accepted'].includes(x.status) ? x : null;
    });
    const detail = c.result?.detail ?? '';
    if (c.status !== 'rejected' || !/already executed/.test(detail)) fail(`replay: ${c.status} ${detail}`);
    if (file('prompt.json') !== shown) fail('the replayed START showed a prompt');
    evidence.replay = { command_id: d.command_id, status: c.status, detail };
    prove(`replay: the same signed START_ASSIST_SESSION ${d.command_id} delivered again was rejected by the agent ("${detail}"); no prompt shown`);
  }

  // ── 3. Accepted: frames to the viewer; Stop ends it ────────────────────────
  const a = await open('Local pilot: accepted session', 5);
  await waitPrompt(a.id);
  // The relay knows the session (signed document) but has no stream: the viewer gets nothing.
  const waiting = await until('the relay to know the session', 30, async () => {
    const r = await frames(a.id, admin, [200, 503]);
    return r.status === 200 && r.data.state === 'waiting' ? r.data : null;
  }, 1000);
  await sleep(2000);
  if (waiting.tiles.length || captures() !== capturesAtStart) {
    fail(`before consent: state ${waiting.state}, ${waiting.tiles.length} tiles, captures ${captures()}`);
  }
  put('consent', 'accept');
  const view = await until('frames through the relay to the viewer', 90, async () => {
    const f = (await frames(a.id)).data;
    return f.tiles.length > 0 && f.state === 'streaming' ? f : null;
  }, 1000);
  for (const t of view.tiles) {
    const png = Buffer.from(t.png, 'base64');
    if (png.subarray(1, 4).toString('latin1') !== 'PNG' || t.w > 128 || t.h > 128) fail(`bad tile ${JSON.stringify({ ...t, png: undefined })}`);
  }
  if (!JSON.parse(file('indicator.json') || '{}').visible) fail('no sharing bar while frames flow');
  // Only the requesting technician views; the approver may not.
  await frames(a.id, approver, [403]);
  const active = await waitStatus(a.id, ['active']);
  log(`session ${a.id} active since ${active.started_at}: ${view.tiles.length} tiles of a ${view.width}x${view.height} screen through the relay`);
  put('stop', '');
  const stopped = await waitStatus(a.id, ['ended', 'failed']);
  if (stopped.status !== 'ended' || stopped.end_reason !== 'user_stop' || stopped.consent !== 'accepted' || !(stopped.frames > 0)) {
    fail(`after Stop: ${JSON.stringify(stopped)}`);
  }
  if (JSON.parse(file('indicator.json') || '{}').visible !== false) fail('the sharing bar is still shown after Stop');
  const gone = (await frames(a.id)).data;
  if (gone.tiles.length) fail('frames still served after the session ended');
  if (!(stopped.viewed_by ?? []).length) fail('the viewer was not recorded');
  evidence.accepted = { session: stopped, first_view: { width: view.width, height: view.height, tiles: view.tiles.length } };
  prove(`accepted consent: session ${a.id} streamed ${stopped.frames} frames (${view.width}x${view.height}, changed PNG tiles) from the agent `
    + 'to the relay over mTLS HTTP/2 and on to the technician\'s viewer; nothing before the answer; the approver may not view (403); '
    + 'the user\'s Stop ended it (user_stop), the bar went away and the relay dropped the frames');

  // ── 4. END from the console ───────────────────────────────────────────────
  const e = await open('Local pilot: technician ends', 5);
  await waitPrompt(e.id);
  put('consent', 'accept');
  await waitStatus(e.id, ['active']);
  await call('POST', `${AS}/sessions/${e.id}/end`, { token: admin });
  const ended = await waitStatus(e.id, ['ended', 'failed']);
  if (ended.end_reason !== 'technician_end' || !ended.end_command_id) fail(`END: ${JSON.stringify(ended)}`);
  prove(`END_ASSIST_SESSION ${ended.end_command_id}: the technician ended session ${e.id} (technician_end)`);

  // ── 5. Expiry: a one-minute session ends by itself ─────────────────────────
  const x = await open('Local pilot: one minute', 1);
  await waitPrompt(x.id);
  put('consent', 'accept');
  await waitStatus(x.id, ['active']);
  const expired = await waitStatus(x.id, ['ended', 'failed'], 180);
  if (expired.end_reason !== 'expired') fail(`expiry: ${JSON.stringify(expired)}`);
  const secs = Math.round((Date.parse(expired.ended_at) - Date.parse(x.issued_at)) / 1000);
  if (secs > 75) fail(`a one-minute session lasted ${secs}s`);
  prove(`expiry: session ${x.id} (1 minute) ended by itself after ${secs}s (expired, the signed endsAt enforced on the device)`);

  // ── 6. Audit chain ────────────────────────────────────────────────────────
  const { data: audit } = await call('GET', `${API}/api/v1/admin/audit?limit=500`, { token: admin });
  const acts = (audit.items ?? []).filter((r) => r.target_id === a.id).map((r) => r.action);
  for (const want of ['assist.session_requested', 'assist.session_approved', 'assist.session_consent', 'assist.session_started',
    'assist.session_viewed', 'assist.session_ended']) {
    if (!acts.includes(want)) fail(`audit lacks ${want} for ${a.id}: ${acts.join(', ')}`);
  }
  const { data: chain } = await call('GET', `${API}/api/v1/admin/audit/verify`, { token: admin });
  if (!chain.valid) {
    // Which record broke the chain: an assist entry is this lane's bug.
    const asc = [...(audit.items ?? [])].sort((p, q) => Number(p.sequence) - Number(q.sequence));
    const offset = chain.records - asc.length;
    const bad = asc[chain.brokenAtIndex - offset];
    log(`audit chain verify: ${JSON.stringify(chain)}; record ${chain.brokenAtIndex}: ${bad ? `${bad.action} by ${bad.actor}` : 'older than the last 500'}`);
    if (bad && String(bad.action).startsWith('assist.')) fail(`an assist audit entry breaks the chain: ${JSON.stringify(bad)}`);
    evidence.audit_chain_break = bad ? { action: bad.action, actor: bad.actor, target_type: bad.target_type } : null;
  }
  evidence.audit = { session: a.id, actions: acts, chain };
  writeFileSync(join(OUT, 'assist.json'), JSON.stringify(evidence, null, 2));
  prove(`audit chain for session ${a.id}: ${[...new Set(acts)].reverse().join(', ')}; no assist entry breaks the chain (verify valid: ${chain.valid})`);
}
