# Detect lane: design (decision 15)

The detect lane owns the CrowdStrike Falcon prevention, EDR and
investigation rows of `endpoints.tsv` (lane `detect`). Every endpoint below
reads SecurityIQ data only: agent events in `security_event` (source
`AGENT`), `agent_command` rows and their results, `agent_heartbeat`,
`device_agent`, posture (`rule_result`, `posture_snapshot`, `process_event`,
`session_event`, `detection`), `agent_auto_quarantine`, signed policy
(`agent_policy`) and the detect tables added here. No open-source tool,
adapter or proxy is behind any of them.

Server code lives in `services/security-api/src/modules/detect/`; console
pages in `apps/security-web/src/app/endpoint-security/{av,protection,telemetry-profiles,live-query}`
and `apps/security-web/src/app/endpoints/[deviceId]/investigate`.

## New agent capability: `SCAN_DEVICE`

`SCAN_PATH` scans one path. Quick and full scans need the device to choose
its own roots (user profile drop locations with globs, every local fixed
drive), which the server cannot name safely. So:

- New command `SCAN_DEVICE`, parameter `scope` (`quick` | `full`), handled
  by `prevent`. No approval (read-only, like `SCAN_PATH`).
- `quick`: the policy's `quick_schedule.paths` (or the platform drop
  locations), globs expanded on the device, `quick_schedule.max_depth`.
- `full`: the policy's `schedule.paths` when set, otherwise every local
  fixed volume root (Windows drive letters that pass `pathsafe.Local`; `/`
  on Linux and macOS). System exclusions (`/proc`, `/sys`, `/dev`, state
  dir) and policy exclusions apply as for every scan.
- Each root emits the usual `scan_result` summary (`trigger: on_demand`,
  `scan_kind: quick|full`, `command_id`), and the command result totals all
  roots. Limits and budget are the prevent limits; nothing new can be
  expressed in the command. Proto `SCAN_DEVICE = 29` (27 and 28 are taken by
  the remote-assistance lane).

"Custom" scans are `SCAN_PATH` commands for paths chosen **from the approved
scan-location list** (below), never a free path from the API.

## New server tables (additive, forced RLS)

| Table | Holds |
| --- | --- |
| `detect_av_scan` | One on-demand scan request: device, kind (`quick`/`full`/`custom`), approved location ids, the agent command ids, requester, reason, cancel state |
| `detect_scan_location` | The approved scan-location list (id, label, platform, absolute path), managed with `config:write`; seeded empty |
| `detect_upload_scan` | Server-side scans of uploaded files: per-file SHA-256, size, verdict, findings, rule-set versions, requester |
| `detect_telemetry_profile` | Versioned telemetry profiles: typed document, SHA-256, server signature, author |
| `detect_telemetry_activation` | Which profile version was activated for which device group, the policy version it produced, who and why (rollback = activating an older version) |
| `detect_live_query_run` | One live-query run: device, catalogue query id, typed filters, the agent command id, requester, reason |

`agent_command.status` gains `cancelled` (additive CHECK widening) so a queued
command can be withdrawn before delivery; delivery only takes `queued` rows.
`response_action.status` gains `cancelled` (no CHECK exists on it).

## Endpoints

### Antivirus (`/api/v1/endpoint-security/av/*`)

| Endpoint | Source |
| --- | --- |
| `GET av/overview` | prevent module health from `agent_heartbeat.module_health`, rule-set versions held (`artifacts_held` YARA/hash sets), scan and detection counts from `scan_result`/`detection` events (7 d), coverage = devices with `prevent` healthy / active agents |
| `GET av/endpoints` | Per device: prevent state and detail, rule-set versions and their age (`artifacts_held.*.at`), last scan (latest `scan_result` summary), last detection, open scans |
| `GET av/detections` | `security_event` detections from module `prevent` joined with `agent_auto_quarantine` and approved `QUARANTINE_FILE` actions: remediation state `quarantined` / `quarantine_failed` / `restored` / `not_remediated` |
| `GET av/scans`, `GET av/scans/:scanId` | `detect_av_scan` + their `agent_command` rows + `scan_result` summaries and per-file results with that `command_id` |
| `POST av/scans` | `{deviceId, kind: quick|full|custom, locationIds?, reason}`: `SCAN_DEVICE` (quick/full) or one `SCAN_PATH` per approved location for the device's platform. `malware:scan` |
| `POST av/scans/:scanId/cancel` | Withdraws every still-`queued` command of the scan (atomic `UPDATE … WHERE status='queued'`). A delivered or running scan cannot be stopped (no agent cancel primitive) and the answer says so. `malware:scan` |
| `POST av/status-checks` | `{deviceId}`: `REFRESH_POLICY`, which makes the agent re-read policy and send a heartbeat with fresh module health and held rule sets. `agent_command:issue` |
| `GET malware/scan-config` | The approved scan locations, the prevent limits of the tenant's default policy, the upload limits |

### Malware scanning (`/api/v1/endpoint-security/malware*`)

| Endpoint | Source |
| --- | --- |
| `GET malware` | Scan verdicts: agent per-file `scan_result`/`detection` events (prevent) and server upload-scan verdicts |
| `GET malware/status` | Server scanner: whether the SecurityIQ file scanner binary is present and which signed hash and YARA sets the server holds; agent scanners: prevent health counts |
| `GET/POST malware/scans`, `GET malware/scans/:runKey` | POST takes either `{files:[{name, contentBase64}]}` (≤ 8 files, ≤ 4 MiB each, 8 MiB body) scanned **on the server** by `siq-filescan`, the agent's own prevent engine (`internal/modules/prevent`) built as a fixed-argument CLI, against the signed hash and YARA sets the server pushes to agents; or `{deviceId, locationId}` which is an AV custom scan of an approved directory. `malware:scan` |

`siq-filescan` reads the current signed `ARTIFACT_KIND_HASH_SET` and
`ARTIFACT_KIND_YARA_SET` envelopes and the files from a private temp
directory; it is run with `execFile` (no shell), fixed flags, a timeout and
an output cap. Without the binary or without a published set the run is
stored with status `unavailable` and the reason, never `clean`.

### Protection overview

| Endpoint | Source |
| --- | --- |
| `GET ngav` | prevent (hash/YARA/heuristics) detections, server engine detections (`detection` table: behavioural rules R-EDR-*), IOC matches (detections whose finding is a hash-set match), auto-quarantine outcomes; honest gap: no ML model |
| `GET protection-status` | Per device: agent status, `prevent`/`telemetry`/`respond` health, rule-set age, last scan, isolation |
| `GET ransomware` | prevent canary and mass-modification detections (`SIQ.Canary.*`, `SIQ.Heuristics.MassModification`), R-EDR-009, auto-quarantine state, canaries enabled in policy, and the posture checks for backups / shadow copies / controlled folder access where a rule exists (`rule_result`) |
| `GET exploit-protection` | Script and LOLBin detections (R-EDR-001/002/003/005/006, YARA script rules) plus attack-surface-reduction posture checks (`rule_result` rules whose id or name names ASR, exploit protection, SmartScreen, macro, script, AppLocker, WDAC) |
| `GET sensor-integrity` | Silent agents: no heartbeat past the threshold, heartbeat without events, `telemetry` not healthy, `agent_tamper` events, events dropped, clock skew |

### Device investigation (`/api/v1/endpoints/:deviceId/*`)

All read the one device, newest first, bounded (`limit` ≤ 500, `since`).

| Endpoint | Source |
| --- | --- |
| `detections` | agent `detection` events + engine `detection` rows + alerts for the device |
| `events` | `security_event` (filter `type`, `since`, `limit`) |
| `iocs` | hashes, remote IPs and domains seen on the device (events), each matched against the tenant's `ioc` table and against agent hash-set detections |
| `malware` | prevent `scan_result`/`detection` file verdicts, auto-quarantine |
| `mitre` | techniques from both detection sources, with the seeded ATT&CK names |
| `network` | `network_connect`/`network_listen`/`dns_query`/`firewall_block`/`web_block` events, aggregated by remote and domain |
| `persistence` | `registry_set` on run keys, `file_create` in startup/cron/launch paths, R-EDR-008, `inventory_change` of `startup_items`/`scheduled_tasks`/`services` |
| `processes` | `process_start`/`process_exit` telemetry folded into a live/exited list, plus the posture process table (`process_event`) |
| `timeline` | events, detections, alerts, commands and response actions merged by time |
| `users` | `logon`/`logoff` events (success/failure), `session_event` |
| `export` | ZIP (stored, no compression library) of the device's events, detections, commands, artefact metadata and a manifest with SHA-256 of each file; ≤ 20 000 events and 25 MiB, audited (`detect.device_export`), `endpoint:forensics` |
| `response-capabilities` | per action: the agent advertises the command (`supported_commands`), the handling module is healthy, the platform implements it, approval needed |
| `coverage` | expected modules vs heartbeat modules and health |
| `posture` | latest rule results summary, failing rules, latest patch assessment |
| `risk` | latest risk case for the device and its drivers, or "not assessed" |
| `agent-jobs` GET/POST | the device's `agent_command` history; POST queues a **read-only** job only: `RUN_APPROVED_QUERY`, `SCAN_PATH` (approved location), `SCAN_DEVICE`, `REFRESH_POLICY` |
| `endpoint-security/endpoints/:deviceId/process-tree` (exists) | posture `process_event`; falls back to process telemetry when the posture table is empty |
| `endpoint-security/detections/:detectionKey/context` (exists) | engine detection; now also resolves an agent detection by its `event_key` |

### Telemetry profiles (`/api/v1/telemetry-profiles/*`, `/api/v1/endpoints/:deviceId/telemetry-profile*`)

A profile is typed data: `event_types` (the telemetry types the agent
accepts), `exclude_process_names`, `hash_processes`, `fim` (paths, interval,
max files), `rate_limit` — exactly the `telemetry` policy section keys,
validated on the server as the agent validates them. Publishing stores a new
immutable version with its SHA-256 and a server signature (tenant command
key over a domain-tagged digest). Activating a version (or rolling back to
an older one) publishes a new signed agent policy for the device group with
the `telemetry` section replaced, then issues `REFRESH_POLICY` to the group's
active devices (verified commands). Device state compares the telemetry
section of the policy version the device reports applied with the active
profile: `in_sync`, `pending` (newer policy not yet applied), `drift` (device
applied a policy whose telemetry section differs), `error` (policy error
reported for `telemetry`), `unknown`. `check` issues `REFRESH_POLICY`.

### Live query

`GET endpoint-security/queries`: the closed catalogue, one entry per collect
query id (`processes`, `listening_ports`, `network_connections`,
`logged_in_users`, `users`, `local_admins`, `installed_software`, `services`,
`scheduled_tasks`, `startup_items`, `kernel_modules`, `usb_devices`,
`dns_cache`, `browser_extensions`) with typed, optional result filters
(e.g. `name_contains`, `port`, `user`), each bounded and applied to rows on
the server. `POST live-query` `{deviceId, queryId, filters, reason}` issues
`RUN_APPROVED_QUERY`; `GET live-query/:runKey` returns status and filtered
rows from the command result (output over 64 KiB is reported as
truncated, never invented). `endpoint:live_query`.

### `agent/telemetry`

The incumbent route is a Windows event-log push. Our agent's telemetry
module already collects those facts and sends them on the authenticated
`POST /api/v1/agent-control/events`. `POST /api/v1/agent/telemetry` is the
same route under the scoped name: the same `AgentRequestGuard` (enrolled
device key, request signature, client certificate, rate limit), the same
size cap, and the same `AgentEventsService.upload` pipeline (validation,
idempotent insert into `security_event`). It does not accept unsigned
bodies; an unauthenticated call answers 401. Its body is read by the guard
after authentication (body-limits route `parse: none`).

### Response actions (`/api/v1/response/actions/:actionKey/*`)

| Endpoint | Behaviour |
| --- | --- |
| `reject` | `response:approve`, not the requester, only `proposed`/`awaiting_approval`/`approved`, reason required, audited |
| `cancel` | `response:execute`; an `executing` action whose agent command is still `queued` is withdrawn (command `cancelled`, action `cancelled`); a proposed/approved one is cancelled; a delivered command cannot be recalled and the answer says so |
| `dispatch/resolve` | `response:approve`, not the requester; only when the outcome is unknown (executing past the command's expiry or deadline, or failed with the command delivered but never answered, or the device revoked). Body `{outcome: took_effect|did_not_take_effect, reason, evidence?}`; status `completed`/`failed`, `verification_status` set, audited |
| existing list/propose/approve/execute/preflight/catalogue | verified: the agent path (`agent_command`) is the only executor since decision 13 |

### `exists` rows verified

`endpoint-security/{overview,agents,capability,native-controls,response-capability}`,
`endpoints`, `endpoints/:deviceId`, `agent/enrol`, `agent/status/:deviceId`,
`agent/report`, the response routes and the two investigation routes: see
the report in the PR for each one's source; fixes are listed there.
