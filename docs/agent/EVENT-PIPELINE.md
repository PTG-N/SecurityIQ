# Event pipeline: ingestion service, NATS JetStream, ClickHouse

Lane `pipeline`, decision 17 gap 1. SME design v1.3, sections 6, 10, 12, 13
and appendix B.1, B.3, B.4, B.5.

This document was written and committed before the code. Where the code
differs, the code section at the end ("As built") says so.

## 1. What changes and what does not

Today every agent batch goes `agent -> agentproxy (mTLS) -> security-api
agent-control /events -> PostgreSQL security_event`. Every console view,
detection and the SOC pipeline read `security_event`.

After this change:

```
agent ──mTLS──> agentproxy ──> security-api  agent-control /events
                                 │  same guard (device certificate, enrolled key, request
                                 │  signature, rate limit), same validation, same mapping
                                 │
                                 ├─(1) POST /v1/publish ──> ingest (Go) ──> NATS JetStream
                                 │      bearer token, private network      stream TELEMETRY,
                                 │      waits for the JetStream ack         subject telemetry.<deviceId>
                                 │                                          work queue, 7 days
                                 │                                                │
                                 │                                    ingest writer (pull consumer)
                                 │                                                │
                                 │                                         ClickHouse siq.events
                                 │                                         (all agent telemetry,
                                 │                                          180 days searchable)
                                 │
                                 └─(2) PostgreSQL, one transaction: the low-volume "signal"
                                        events (detection, response_action, patch_status,
                                        access, web, firewall, device control, config, DLP,
                                        assist, agent health/tamper) in security_event,
                                        plus inventory history, snapshots, experience,
                                        containers and auto-quarantine as today
```

- **The agent does not change.** Same URL, same body, same answers. A 503
  with `Retry-After` (already handled by the agent: it keeps the batch in its
  durable spool and retries) is the only new answer, and only when the
  pipeline cannot take the batch.
- **PostgreSQL keeps** alerts, incidents, detections, devices, commands, the
  audit log, policies and every other table, plus the signal events that
  product modules read (decision 17: console, APIs and business logic stay
  NestJS on PostgreSQL).
- **ClickHouse takes** the high-volume raw telemetry: `process_start`,
  `process_exit`, `image_load`, `file_*`, `fim_change`, `network_connect`,
  `network_listen`, `dns_query`, `registry_*`, `logon`, `logoff`. In pipeline
  mode these are no longer written to PostgreSQL at all. ClickHouse also gets
  a copy of every signal event, so a device timeline, a hunt or an export is
  answered from one store.
- Every reader of raw events (device timeline, investigation views, process
  tree, network view, persistence view, export ZIP, hunting, correlation
  timeline, alert related events, incident view, attack graph, threat-intel
  retro-hunt and sightings, SOC live IOC matching, coverage and overview
  counts) goes through **one repository interface**, `AgentEventStore`
  (`services/security-api/src/modules/event-store/`), with two
  implementations: ClickHouse and PostgreSQL.
- **PostgreSQL fallback mode** (`AGENT_EVENT_STORE=postgres`) is exactly
  today's behaviour: everything in `security_event`, the repository reads
  PostgreSQL. For development and small set-ups. The local pilot defaults to
  `AGENT_EVENT_STORE=pipeline`.

## 2. Ingestion: option (a), agent-control keeps the agent session

Two options were on the table:

- (a) agent-control keeps terminating the agent session and publishes to NATS.
- (b) the agent proxy routes `/events` to the Go service, which verifies the
  device certificate and session itself.

**Chosen: (a).** Reasons:

1. **Zero agent change and zero proxy change.** The agent keeps talking to
   the same route; the proxy keeps forwarding everything to the API.
2. **One implementation of device authentication.** The guard
   (`agent-request.guard.ts`) checks the forwarded certificate fingerprint
   against the trusted proxy address, the certificate row (issued, not
   revoked, not expired, this device's), the enrolled public key, the request
   signature over the raw body, the per-certificate rate limit and the
   tenant route. Re-implementing that in Go means two copies that must stay
   identical forever, against the same PostgreSQL tables, with RLS. Any drift
   is an authentication bypass. With (a) there is nothing to keep in step.
3. **One implementation of validation.** `validateEvent` and
   `toSecurityEventRow` stay the single source; the Go service receives rows
   that already passed them and only re-checks the envelope (tenant, device,
   sizes) as defence in depth.
4. It is what the SME describes: "Go ingestion API receiving events through
   NATS JetStream". The Go service is the only NATS client and the only
   ClickHouse writer.

Cost of (a): the NestJS API stays on the hot path for authentication. It is
stateless and scales horizontally; the per-request PostgreSQL work is two
indexed primary-key lookups (device, certificate), the same as today. The
heavy part (inserting every raw event into PostgreSQL) is what moves out.
See sizing (section 7) for the API replica count at 25,000 devices.

### Publish hop

agent-control calls the ingest service over HTTP on the private network
(`POST /v1/publish`, `Authorization: Bearer <token>`, token from a file; the
service refuses to start without one and compares in constant time). The body
is the envelope: tenant, device, received time, schema and agent version,
the device's `dropped` count, and the mapped rows. The service splits it into
messages of at most 900 KiB, publishes each to `telemetry.<deviceId>` and
waits for every JetStream ack before answering 202. NATS itself is reachable
only by the ingest service (token auth, private network); the API has no
NATS client and no new npm dependency.

Why not a NATS client inside NestJS: third-party code is allowed in the Go
service only (lane brief), one NATS client is easier to vet than two, and the
extra hop is a sub-millisecond local HTTP call.

## 3. NATS JetStream (SME B.3)

| Item | Setting |
| --- | --- |
| Stream | `TELEMETRY`, subjects `telemetry.>`, file storage |
| Subject | `telemetry.<deviceId>`: one subject per device, so a device's batches keep their order. A device id that is not a plain NATS token (`[A-Za-z0-9_-]`) is hex-encoded as `x<hex>`. |
| Retention | Work queue: each message is consumed once, by the ClickHouse writer, then removed |
| Holding period | `MaxAge` 7 days: messages wait up to 7 days if ClickHouse or the writer is down |
| Size cap | `MaxBytes` (pilot 1 GiB; production sized in section 7), `Discard: new` |
| Duplicates | `Nats-Msg-Id` = SHA-256 of tenant, device and the event keys of the message; duplicate window 10 minutes |
| Consumer | durable pull consumer `clickhouse-writer`, explicit ack, ack wait 60 s, unlimited redelivery |
| Replicas | 1 in the pilot; 3 in production (NATS cluster across failure zones) |

### Back-pressure: a slow database never makes an agent drop events

- ClickHouse slow or down: the writer slows or stops, messages accumulate in
  the stream (up to 7 days or `MaxBytes`), agents see nothing.
- Stream full (`Discard: new`): JetStream refuses the publish; the ingest
  service answers 503; agent-control answers the agent **503 with
  `Retry-After`**; the agent keeps the batch in its durable spool (7 days
  offline, EDR-01.3) and retries with back-off. Old events are never thrown
  away to make room for new ones on the server.
- NATS or the ingest service down: same 503 path.
- PostgreSQL slow: only the signal events and authentication wait, as today.

## 4. ClickHouse (SME B.4)

```sql
CREATE TABLE siq.events (
  tenant_id UUID, device_id String, occurred_at DateTime64(3, 'UTC'),
  event_key String, id UUID,              -- id: deterministic from tenant + event_key
  event_type LowCardinality(String), severity LowCardinality(String), module LowCardinality(String),
  hostname String, user_name String,
  source_ip String, destination_ip String, source_port Nullable(UInt16), destination_port Nullable(UInt16),
  domain String, process_name String, process_path String, command_line String,
  file_path String, file_hash String, rule_id String, rule_description String,
  mitre_technique LowCardinality(String), mitre_tactic LowCardinality(String),
  registry_key String, registry_value String, response_status LowCardinality(String),
  raw_event String, metadata String,      -- JSON text, as in security_event
  schema_version LowCardinality(String), agent_version LowCardinality(String),
  clock_adjusted UInt8, received_at DateTime64(3, 'UTC'), ingested_at DateTime64(3, 'UTC'),
  ingest_seq UInt64, ingest_idx UInt32,
  -- skip indexes for IOC and evidence look-ups
) ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(occurred_at)
ORDER BY (tenant_id, device_id, occurred_at, event_key)
TTL toDateTime(occurred_at) + INTERVAL 180 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;
```

- **Partitioned by month, ordered by tenant, device and time** (B.4 says
  device and time; tenant is put first so every tenant's data is contiguous
  and every query's mandatory tenant predicate uses the primary key).
- **180 days searchable** by TTL. **Archive (12 months, SME section 10) is a
  later step**: `ALTER TABLE ... MODIFY TTL ... TO VOLUME 'archive'` on a
  storage policy whose archive volume is Azure Blob (ClickHouse's
  `azure_blob_storage` disk), or a monthly `INSERT INTO FUNCTION
  azureBlobStorage(...)` of the partition about to expire, in Parquet. Not
  built; it needs the storage account and a retention decision against the
  DPDP Act.
- **Clock safety**: an event whose `occurred_at` is more than 24 hours after
  the server received it (or older than the 180-day window) is stored with
  `occurred_at` = received time and `clock_adjusted = 1`; the original time is
  kept in `metadata`. A device with a broken clock cannot create far-future
  partitions or have its events expire on arrival.
- `siq.event_loss` (SummingMergeTree): per tenant, device, day and reason,
  the number of events lost (section 6).

## 5. Tenant isolation

ClickHouse has no PostgreSQL-style forced RLS bound to a session variable that
the application cannot forget. Isolation is enforced in three layers:

1. **Query layer (primary).** The only way to read events is
   `AgentEventStore`. Its methods take a typed `EventQuery` (tenant, device,
   types, time range, typed indicator filters, limit, order). There is no
   method that accepts SQL, a column name from the caller, or an expression.
   Every statement is built by one function that **always** starts the
   `WHERE` with `tenant_id = {tenant:UUID}` and refuses (throws) when the
   tenant is missing or not a UUID. Values are sent as ClickHouse query
   parameters, never spliced. Column names come from a fixed list.
2. **Database layer (defence in depth).** The API connects as
   `siq_reader`: `SELECT` only on `siq.events` and `siq.event_loss`, and a
   **row policy** `tenant_id = toUUIDOrZero(getSetting('SQL_siq_tenant'))`.
   The store sends `SQL_siq_tenant` with each query from the same tenant id.
   A query sent without it fails (getSetting of an unknown setting is an
   error): fail closed. A builder bug that dropped the predicate would still
   return only the caller's tenant.
3. **Writer separation.** The ingest service connects as `siq_writer`
   (insert and DDL on `siq` only); the `default` user is disabled. The writer
   takes the tenant from the envelope agent-control built from the
   authenticated device, and refuses rows whose `tenant_id` or `device_id`
   differ from the envelope's.

Tests: the builder is tested for every filter combination (the tenant
predicate is always first, values are always parameters, a missing tenant
throws); a cross-tenant suite runs against a real ClickHouse in CI (two
tenants' rows, every repository method, no row of the other tenant comes back,
and a query without the setting is refused by the server).

## 6. Ordering, idempotency, loss

- **Order.** The agent sends one batch at a time from its spool and moves on
  only after a 2xx. agent-control publishes a batch's messages in order and
  answers only after every ack. One subject per device keeps them in stream
  order. The writer fetches in stream order, inserts a whole fetch as one
  block and acks after the insert; on failure it retries the same block
  (keeping the messages in progress) instead of skipping ahead. Each row
  carries `ingest_seq` (stream sequence) and `ingest_idx` (position in the
  message), so reads order by `occurred_at, ingest_seq, ingest_idx`
  deterministically.
- **Stored once.** Three layers: `Nats-Msg-Id` de-duplicates a re-sent batch
  inside 10 minutes; the insert carries `insert_deduplication_token` (the
  message ids) so a redelivered block is dropped by ClickHouse; the table is a
  `ReplacingMergeTree` on `(tenant, device, occurred_at, event_key)`, and
  reads use `FINAL`, so a re-send after any window is still one row.
- **Loss counted and reported (EDR-01.3).**
  - `device_dropped`: the batch's `dropped` (events the agent's governor or
    full spool discarded) and the heartbeat's `events_dropped`;
  - `server_rejected`: events agent-control's validation refused;
  - `queue_expired`: messages that expired in the stream before the writer
    stored them (the writer compares the stream's first sequence with its own
    ack floor);
  - `write_refused`: messages the writer could not decode (cannot happen with
    agent-control as the only publisher; counted, never silently dropped).

  The first two are recorded by agent-control in PostgreSQL
  (`agent_event_loss`, per tenant, device, day, reason; both modes); the last
  two by the writer in ClickHouse `siq.event_loss`. `GET
  /api/v1/event-pipeline/status` (capability `endpoint:read`) reports mode,
  stream depth and age of the oldest pending message, writer lag, and the
  loss counters per reason and per device.

## 7. Sizing

Assumptions (to be replaced by pilot measurements): a Windows laptop with the
pilot telemetry set (process, network, DNS, logon, FIM; file create/rename,
image load and registry off) sends **8,000 events a day** on average, peaks
at 10x the average rate in the morning, about **1 KB** per event as JSON on
the wire and about **150 bytes** per event compressed in ClickHouse (LZ4 on
low-cardinality columns; measured by the load test, section 9).

| | 1,500 devices (People Tech pilot) | 10,000 (NFR-08) | 25,000 (Quest Global estate) |
| --- | --- | --- | --- |
| Events/day | 12 M | 80 M | 200 M |
| Average / peak events/s | 140 / 1,400 | 930 / 9,300 | 2,300 / 23,000 |
| Batches/s at peak (100 events) | 14 | 93 | 230 |
| ClickHouse, 180 days | ~330 GB | ~2.2 TB | ~5.4 TB |
| ClickHouse nodes | 1 (4 vCPU, 16 GB) | 2 shards x 2 replicas (8 vCPU, 32 GB) | 3 shards x 2 replicas (16 vCPU, 64 GB) |
| NATS | 1 node (pilot); 3 for HA | 3 nodes, R3, 2 vCPU, 4 GB | 3 nodes, R3, 4 vCPU, 8 GB |
| NATS stream size for 7 days of ClickHouse outage | 84 GB | 560 GB | 1.4 TB (or a shorter hold) |
| Ingest service replicas | 1 | 2 | 3–4 |
| security-api replicas for /events | 1–2 | 3 | 6 |

The 7-day hold is the SME's figure; a full week of stream at 25,000 devices
is large, and the stream's `MaxBytes` should be set from the disk actually
provisioned. When it is reached, back-pressure moves the buffering to the
agents' spools (section 3), which also hold 7 days.

Measured numbers from the CI load test are in "As built".

## 8. Failure modes

| Failure | What happens | Data loss |
| --- | --- | --- |
| ClickHouse down | Writer retries the same block with back-off; stream grows; `/status` shows the lag | none within 7 days / `MaxBytes` |
| Writer down | Same as above | none within 7 days |
| NATS down | `/v1/publish` 503; agent-control 503 + Retry-After; agents spool | none within the agent's spool |
| Ingest service down | agent-control 503 (connection refused or timeout); agents spool | none |
| Stream full | publish refused (`Discard: new`), same 503 path | none on the server; agent spool limits apply |
| Message older than 7 days | expires; counted as `queue_expired` | yes, counted and reported |
| PostgreSQL down | /events fails at authentication, as today; agents spool | none |
| Re-sent batch | de-duplicated (msg id, insert token, ReplacingMergeTree) | n/a |
| agent-control crashes after publish, before PostgreSQL | agent re-sends; ClickHouse de-duplicates; PostgreSQL insert is idempotent | none |
| Agent clock wrong | event stored at receive time, `clock_adjusted = 1` | none |

## 9. Operations

- Configuration (security-api): `AGENT_EVENT_STORE=pipeline|postgres`,
  `INGEST_URL`, `INGEST_TOKEN_FILE`, `CLICKHOUSE_URL`, `CLICKHOUSE_USER`,
  `CLICKHOUSE_PASSWORD_FILE`, `CLICKHOUSE_DATABASE`. In `pipeline` mode a
  missing setting stops the API at start-up (fail closed).
- Configuration (ingest): `INGEST_LISTEN`, `INGEST_TOKEN_FILE`, `NATS_URL`,
  `NATS_TOKEN_FILE`, `CLICKHOUSE_URL`, `CLICKHOUSE_USER`,
  `CLICKHOUSE_PASSWORD_FILE`, `STREAM_MAX_BYTES`, `STREAM_MAX_AGE`,
  `STREAM_REPLICAS`. The service creates or updates the stream, the consumer
  and the ClickHouse tables at start-up (additive changes only).
- Monitoring: `GET /healthz` and `GET /status` on the ingest service
  (NATS connected, ClickHouse reachable, pending messages, oldest pending age,
  events stored, loss counters); `GET /api/v1/event-pipeline/status` in the
  API for the console. Alert when the oldest pending message is older than
  2 minutes (NFR-04) and on any `queue_expired`.
- Load test: `services/ingest/loadgen` (section "As built").
- Back-ups: ClickHouse `BACKUP TABLE siq.events TO AzureBlobStorage(...)`
  daily (SME section 13), test restore quarterly; NATS holds transient data
  only.

## As built

### Code

| Part | Where |
| --- | --- |
| Ingest service (publish API, writer, `pilot-init`, `healthcheck`) | `services/ingest/cmd/ingest`, `internal/{service,envelope,chstore,natsjs}` |
| Load generator | `services/ingest/cmd/loadgen` |
| Repository interface and both stores | `services/security-api/src/modules/event-store/` (`AgentEventStore`, `event-query.ts`) |
| Publish from agent-control, loss counters | `agent-control/agent-events.service.ts`, `event-store/ingest-publisher.ts`, `event-pipeline.service.ts` |
| Status | `GET /api/v1/event-pipeline/status` (`endpoint:read`) |
| Migration | `1736101700000-EventPipeline` (`agent_event_loss`, `event_store_cursor`; forced RLS) |
| Local pilot | `deploy/local-pilot/docker-compose.yml` (`pipeline-init`, `nats`, `clickhouse`, `ingest`), `clickhouse/siq-config.xml`, `ci/scope-pipeline.mjs` |
| CI | `.github/workflows/pipeline.yml`; `local-pilot.yml` runs `scope-pipeline.mjs` |

Readers switched to `AgentEventStore`: investigation (events, network,
processes, users, timeline, persistence, IOCs, export ZIP), hunting (search,
asset pivot, facets), correlation timeline, alert related events, incident
view (window events, process tree from telemetry), attack graph (edges,
evidence, nearby events), SOC threat-intel sightings and retro-hunt, SOC live
IOC matching (new raw-telemetry pass over the event store), security overview
counts and evidence timings, endpoint-policy telemetry coverage, protection
silence check. Readers of signal events only (detections, response actions,
patch, access, web, firewall, device control, config, DLP, assist, agent
health and tamper, the web filter's DNS log) keep reading PostgreSQL, where
those events still are.

### Differences from the design above

- **No third-party Go modules.** The official NATS client could not be
  fetched in the build environment (Go module proxy blocked), so
  `internal/natsjs` implements the small part of the NATS and JetStream
  protocols needed (CONNECT with token, PUB/HPUB, SUB, request-reply,
  stream and consumer create/info, pull fetch, ack/nak/in-progress/term,
  reconnect with re-subscribe, PING). It is tested against a real
  nats-server in CI. ClickHouse is used over its HTTP interface with the
  standard library. Licences: the service itself has no dependencies
  (`go list -m all` shows only the module); the containers are NATS server
  (Apache-2.0) and ClickHouse server (Apache-2.0). Replacing `natsjs` with
  `github.com/nats-io/nats.go` (Apache-2.0) is an architect decision;
  `natsjs` sits behind the `Publisher` and `Fetcher` interfaces.
- Go toolchain: `go.mod` keeps 1.24 as the minimum; CI and the image build
  with the latest Go 1.26 patch, because govulncheck flagged standard-library
  issues in 1.24.13 that later patches fix.
- The ClickHouse reader's row policy (section 5, layer 2) is in the pilot's
  generated `users.xml`; production statements are in DEPLOY-SERVER.md 1d.

### Measured

CI load test (`pipeline.yml`, run 51540296959, GitHub `ubuntu-latest`:
4 vCPU, 16 GB, NATS + ClickHouse in Docker, ingest service and load
generator on the same runner). 1,500 simulated devices, a 20-event batch
every 10 s each (3,000 events/s, about twice the 1,500-device peak estimate
of section 7), 3 minutes:

| Measure | Value |
| --- | --- |
| Events accepted / stored | 539,980 / 539,980 (none lost, no 503) |
| Throughput accepted / stored | 3,000 / 3,011 events/s |
| Publish (API -> JetStream ack) p50 / p95 / p99 | 1.0 / 2.4 / 3.8 ms |
| Publish -> searchable in ClickHouse p50 / p95 / p99 / max | 1.16 / 2.15 / 2.24 / 2.28 s |
| Drain after the generator stopped | 1.1 s |
| ClickHouse, compressed bytes per event | 78 |
| Wire bytes per event (envelope JSON) | 929 |

Development sandbox (2 vCPU shared by NATS, ClickHouse, the ingest service
and the load generator; not representative hardware), 60 s each:

| Simulated devices, rate | Accepted / stored events/s | Publish p95 | Publish -> searchable p95 | Result |
| --- | --- | --- | --- | --- |
| 1,500, 3,000 ev/s | 2,999 / 2,959 | 8.6 ms | 2.4 s | all stored |
| 10,000, 10,000 ev/s | 9,981 / 8,531 | 269 ms | 14.6 s | all stored, writer behind by seconds |
| 25,000, 25,000 ev/s offered | 13,298 / 7,693 | 791 ms | 105 s | saturated: clients slowed (back-pressure), queue grew, drained in 71 s after the stop, nothing lost |

The single writer did about 7,700–8,500 events/s on 2 shared vCPU; the
1,500-device pilot needs about 140 events/s on average and 1,400 at peak.
With 78 bytes per event the 180-day storage estimate of section 7 halves
(12 M events/day -> about 170 GB for 1,500 devices; 200 M/day -> about
2.8 TB for 25,000).

End to end with the real Linux agent: `local-pilot.yml`
(`scope-pipeline.mjs`) measures the time from a connection on the device to
its row in the device timeline (NFR-04 limit 120 s) and reports the
pipeline's last-hour latency from `/api/v1/event-pipeline/status` in the job
summary.

### Running the load test at 10,000 and 25,000 devices

On proper hardware (suggested: NATS 3 nodes, ClickHouse as in section 7,
the ingest service on its own 4 vCPU host, the generator on another):

```bash
cd services/ingest && go build -o loadgen ./cmd/loadgen
# 10,000 devices, peak-like rate (a 10-event batch per device every 10 s = 10,000 ev/s)
./loadgen -url http://ingest:8080 -token-file ingest-token -devices 10000 -duration 15m \
  -interval 10s -events 10 -concurrency 512 -ch-url https://clickhouse:8443 \
  -ch-password-file clickhouse-writer-password -max-pipeline-p95 120s -out load-10k.json
# 25,000 devices (25,000 ev/s offered; run 2+ generator hosts with -devices 12500 each)
./loadgen ... -devices 25000 -events 10 -concurrency 1024 -out load-25k.json
```

Pass criteria: `batch_errors` 0, `events_stored` = `events_accepted`,
pipeline p95 under 120 s. Scale the writer before the API: one writer
stores about 8,000 events/s on 2 vCPU, so 25,000 devices at peak need
several writer replicas (`WRITER_SINGLE=false`) or a stream split by
subject partition. The generator exercises the hop after agent-control's
authentication; the API's `/events` path (device certificate and signature
checks, two PostgreSQL look-ups per batch) is not in this measurement.
