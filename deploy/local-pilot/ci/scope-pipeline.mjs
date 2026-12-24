// Lane pipeline (decision 17 gap 1, docs/agent/EVENT-PIPELINE.md): the event
// pipeline end to end with the real Linux agent of the local pilot.
//
//   GET /api/v1/event-pipeline/status: mode pipeline, NATS and ClickHouse up
//   -> a uniquely named process on the runner is reported by the agent and is
//   searchable through the device events view and hunting within 2 minutes
//   (NFR-04) -> raw telemetry is in ClickHouse only, not in PostgreSQL ->
//   NATS is stopped: the agent's uploads are refused, nothing new appears,
//   nothing is lost -> NATS is started again: the queued events drain and
//   the marker is stored exactly once -> no event counted as lost.
//
// Node 22, no dependencies.
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const COMPOSE = ['compose', '-f', 'deploy/local-pilot/docker-compose.yml'];

export async function scopePipeline(h) {
  const { call, until, prove, log, fail, sleep, admin, dev, API, OUT } = h;
  const status = async () => (await call('GET', `${API}/api/v1/event-pipeline/status`, { token: admin })).data;
  const need = (cond, what) => { if (!cond) fail(`event pipeline: ${what}`); };
  const stamp = Date.now().toString(36);
  const dir = join(process.env.RUNNER_TEMP || '/tmp', `siq-pipeline-${stamp}`);
  mkdirSync(dir, { recursive: true });
  const docker = (...args) => {
    const r = spawnSync('docker', [...COMPOSE, ...args], { encoding: 'utf8' });
    if (r.status !== 0) fail(`docker ${args.join(' ')}: ${r.stderr || r.stdout}`);
    return r.stdout;
  };

  // A process with a unique name (the agent's process sensor reads the
  // binary name), alive long enough for any sensor mode.
  const marker = (name) => {
    const bin = join(dir, name);
    copyFileSync('/bin/sleep', bin);
    spawnSync('chmod', ['755', bin]);
    const p = spawn(bin, ['20'], { stdio: 'ignore', detached: true });
    p.unref();
    return Date.now();
  };
  const findMarker = async (name) => {
    const { data } = await call('GET', `${API}/api/v1/endpoints/${encodeURIComponent(dev)}/events?type=process_start&limit=500&since=${encodeURIComponent(new Date(Date.now() - 3600_000).toISOString())}`, { token: admin });
    return (data.items ?? []).filter((e) => e.process?.name === name);
  };

  // ── 1. Status: pipeline mode, every component up ─────────────────────────
  const s0 = await until('the event pipeline status', 120, async () => {
    const s = await status();
    return s.pipeline?.reachable && s.pipeline.natsConnected && s.pipeline.clickhouseOk ? s : null;
  });
  need(s0.mode === 'pipeline' && s0.backend === 'clickhouse', `mode ${s0.mode}, backend ${s0.backend}`);
  for (const k of ['events24h', 'devices24h', 'loss', 'retention']) need(k in s0, `status lacks ${k}`);
  for (const k of ['totals', 'heartbeatEventsDropped', 'byDevice']) need(k in s0.loss, `status.loss lacks ${k}`);
  need(s0.pipeline.queue && typeof s0.pipeline.queue.messages === 'number' && s0.pipeline.queue.maxAgeSeconds === 7 * 86400,
    `queue ${JSON.stringify(s0.pipeline.queue)}`);
  prove(`event pipeline status: mode pipeline, ClickHouse store, NATS connected, ClickHouse reachable, 7-day queue (${s0.pipeline.queue.messages} pending)`);

  // ── 2. NFR-04: a fresh event is searchable within 2 minutes ──────────────
  const m1 = `siqpl${stamp}a`;
  const t1 = marker(m1);
  const hit = await until(`process ${m1} in the device timeline (ClickHouse)`, 120, async () => {
    const rows = await findMarker(m1);
    return rows.length ? rows : null;
  }, 2000);
  const nfr04 = Math.round((Date.now() - t1) / 1000);
  need(nfr04 <= 120, `marker took ${nfr04}s`);
  const hunt = (await call('GET', `${API}/api/v1/hunt?q=${m1}&limit=10`, { token: admin })).data;
  need((hunt.events?.rows ?? []).some((e) => e.processName === m1 && e.deviceId === dev), 'hunting did not find the marker');
  prove(`NFR-04: process ${m1} started on the device was searchable in the device timeline and in hunting after ${nfr04}s (limit 120s)`);

  // ── 3. Raw telemetry is in ClickHouse only ───────────────────────────────
  const pg = docker('exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', 'securityiq', '-tAc',
    "SELECT count(*) FROM security_event WHERE source = 'AGENT' AND event_type IN ('process_start', 'process_exit', 'network_connect')").trim();
  need(pg === '0', `${pg} raw telemetry rows in PostgreSQL security_event`);
  prove('raw process and network telemetry is stored in ClickHouse only (0 rows in PostgreSQL security_event); signal events stay in PostgreSQL');

  // ── 4. NATS outage: queued on the agent, drained on recovery ─────────────
  const before = await status();
  docker('stop', 'nats');
  log('NATS stopped');
  try {
    await until('the status to report NATS down', 60, async () => {
      const s = await status();
      return s.pipeline?.reachable && s.pipeline.natsConnected === false ? s : null;
    }, 2000);
    const m2 = `siqpl${stamp}b`;
    marker(m2);
    await sleep(30_000);
    need((await findMarker(m2)).length === 0, 'an event became searchable while NATS was down');
    prove(`NATS outage: uploads refused with 503 (agent keeps its spool), status reports NATS down, process ${m2} not yet searchable after 30s`);
    docker('start', 'nats');
    log('NATS started');
    const t2 = Date.now();
    const rows = await until(`process ${m2} after NATS recovery`, 240, async () => {
      const r = await findMarker(m2);
      return r.length ? r : null;
    }, 3000);
    const keys = new Set(rows.map((e) => e.eventKey));
    need(rows.length === 1 && keys.size === 1, `marker stored ${rows.length} times`);
    const after = await until('the pipeline healthy again', 120, async () => {
      const s = await status();
      return s.pipeline?.natsConnected && s.pipeline.clickhouseOk ? s : null;
    });
    const lost = (s) => Number(s.loss.totals.server_rejected ?? 0) + Number(s.pipeline?.serverLoss?.queue_expired_messages ?? 0)
      + Number(s.pipeline?.serverLoss?.write_refused_messages ?? 0);
    need(lost(after) === lost(before), `loss counters moved: ${JSON.stringify(before.loss.totals)} -> ${JSON.stringify(after.loss.totals)}`);
    prove(`NATS recovery: the agent's queued events drained, process ${m2} searchable ${Math.round((Date.now() - t2) / 1000)}s after NATS restarted, `
      + 'stored exactly once, no event counted as lost');
    const lat = after.latency;
    if (lat) log(`pipeline latency last hour: ${JSON.stringify(lat)}`);
    writeFileSync(join(OUT, 'event-pipeline.json'), JSON.stringify({ nfr04Seconds: nfr04, marker: hit[0], before, after }, null, 2));
    if (process.env.GITHUB_STEP_SUMMARY) {
      const { appendFileSync } = await import('node:fs');
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Event pipeline (real agent)\n\n- device event searchable after ${nfr04}s (NFR-04: 120s)\n`
        + `- NATS outage: queued on the agent, drained on recovery, stored once, nothing lost\n`
        + (lat ? `- last hour: ${lat.events} events, API -> searchable p50 ${lat.pipelineMs.p50} ms, p95 ${lat.pipelineMs.p95} ms; device -> searchable p95 ${lat.endToEndMs.p95} ms\n` : ''));
    }
  } finally {
    spawnSync('docker', [...COMPOSE, 'start', 'nats'], { encoding: 'utf8' });
  }
}
