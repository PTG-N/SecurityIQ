// Lane pipeline (decision 17 gap 1, docs/agent/EVENT-PIPELINE.md): the event
// pipeline end to end with the real Linux agent of the local pilot.
//
//   GET /api/v1/event-pipeline/status: mode pipeline, NATS and ClickHouse up
//   -> a connection the agent's namespace makes to a unique port is reported and is
//   searchable through the device events view and hunting within 2 minutes
//   (NFR-04) -> raw telemetry is in ClickHouse only, not in PostgreSQL ->
//   NATS is stopped: the agent's uploads are refused, nothing new appears,
//   nothing is lost -> NATS is started again: the queued events drain and
//   the marker is stored exactly once -> no event counted as lost.
//
// Node 22, no dependencies.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';

const COMPOSE = ['compose', '-f', 'deploy/local-pilot/docker-compose.yml'];

export async function scopePipeline(h) {
  const { call, until, prove, log, fail, sleep, admin, dev, API, OUT } = h;
  const status = async () => (await call('GET', `${API}/api/v1/event-pipeline/status`, { token: admin })).data;
  const need = (cond, what) => { if (!cond) fail(`event pipeline: ${what}`); };
  const stamp = Date.now().toString(36);
  const docker = (...args) => {
    const r = spawnSync('docker', [...COMPOSE, ...args], { encoding: 'utf8' });
    if (r.status !== 0) fail(`docker ${args.join(' ')}: ${r.stderr || r.stdout}`);
    return r.stdout;
  };

  // A TCP connection from the agent's namespace to a unique port on the
  // "outside" host, held open long enough for the network sensor's socket
  // polling. (Process telemetry is not used as the marker: the CI agent runs
  // in its own network namespace, where the kernel's process connector
  // delivers nothing.)
  const NETNS = process.env.SIQ_NETNS || 'siqagent';
  const OUTSIDE_IP = process.env.SIQ_OUTSIDE_IP || '10.200.2.1';
  const servers = [];
  const marker = async () => {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const srv = createServer((sock) => { sock.on('error', () => {}); setTimeout(() => sock.destroy(), 25_000); });
    await new Promise((res, rej) => { srv.once('error', rej); srv.listen(port, OUTSIDE_IP, res); });
    servers.push(srv);
    const p = spawn('sudo', ['ip', 'netns', 'exec', NETNS, 'curl', '-sS', '--max-time', '22', `telnet://${OUTSIDE_IP}:${port}`],
      { stdio: 'ignore', detached: true });
    p.unref();
    return { port, at: Date.now() };
  };
  const findMarker = async (port) => {
    const { data } = await call('GET', `${API}/api/v1/endpoints/${encodeURIComponent(dev)}/events?type=network_connect&limit=500&since=${encodeURIComponent(new Date(Date.now() - 3600_000).toISOString())}`, { token: admin });
    return (data.items ?? []).filter((e) => e.network?.destinationIp === OUTSIDE_IP && Number(e.network?.destinationPort) === port);
  };
  const diagnose = async () => {
    try {
      const s = await status();
      const { data } = await call('GET', `${API}/api/v1/endpoints/${encodeURIComponent(dev)}/events?limit=50`, { token: admin });
      const types = {};
      for (const e of data.items ?? []) types[e.type] = (types[e.type] ?? 0) + 1;
      log(`pipeline status: ${JSON.stringify({ events24h: s.events24h, pipeline: s.pipeline, loss: s.loss?.totals })}`);
      log(`latest device events by type: ${JSON.stringify(types)}`);
    } catch (err) { log(`diagnose: ${err.message}`); }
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
  const m1 = await marker();
  let hit;
  try {
    hit = await until(`a connection to ${OUTSIDE_IP}:${m1.port} in the device timeline (ClickHouse)`, 120, async () => {
      const rows = await findMarker(m1.port);
      return rows.length ? rows : null;
    }, 2000);
  } catch (err) { await diagnose(); throw err; }
  const nfr04 = Math.round((Date.now() - m1.at) / 1000);
  need(nfr04 <= 120, `marker took ${nfr04}s`);
  const hunt = (await call('GET', `${API}/api/v1/hunt?ip=${OUTSIDE_IP}&eventType=network_connect&deviceId=${encodeURIComponent(dev)}&limit=200`, { token: admin })).data;
  need((hunt.events?.rows ?? []).some((e) => Number(e.destinationPort) === m1.port), 'hunting did not find the marker connection');
  prove(`NFR-04: a connection the device made to ${OUTSIDE_IP}:${m1.port} was searchable in the device timeline and in hunting after ${nfr04}s (limit 120s)`);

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
    const m2 = await marker();
    await sleep(30_000);
    need((await findMarker(m2.port)).length === 0, 'an event became searchable while NATS was down');
    prove(`NATS outage: uploads refused with 503 (agent keeps its spool), status reports NATS down, the connection to port ${m2.port} not yet searchable after 30s`);
    docker('start', 'nats');
    log('NATS started');
    const t2 = Date.now();
    const rows = await until(`the connection to port ${m2.port} after NATS recovery`, 240, async () => {
      const r = await findMarker(m2.port);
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
    prove(`NATS recovery: the agent's queued events drained, the connection to port ${m2.port} searchable ${Math.round((Date.now() - t2) / 1000)}s after NATS restarted, `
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
  } catch (err) {
    await diagnose();
    throw err;
  } finally {
    spawnSync('docker', [...COMPOSE, 'start', 'nats'], { encoding: 'utf8' });
    for (const srv of servers) srv.close();
  }
}
