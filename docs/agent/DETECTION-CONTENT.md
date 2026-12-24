# Detection content: Sigma-style behaviour rules (SME EDR-02, NFR-11)

Decision 17, gap 4. Lane `detcontent`. Written before the code.

SME requirements this answers:

- **EDR-02**: detection through Sigma-style behaviour rules, evaluated on the
  laptop and on the server; every alert mapped to MITRE ATT&CK and scored for
  severity, confidence and asset criticality. Acceptance (A.2): (1) every rule
  has an ID, an ATT&CK technique, a severity and a test case, and a rule
  without a test case is not released; (2) seeded activity for each rule raises
  one alert within 2 minutes; (3) each alert shows technique, severity,
  confidence and a risk score that includes asset criticality; (4) at Phase 1
  exit at least 50 tuned rules and false positives under 5 % in the pilot.
- **NFR-11**: at least 50 tuned rules at Phase 1 exit; false positives under
  5 % in the pilot, reviewed weekly.
- **Section 15**: attack simulation on every release, mapped to ATT&CK.
- **Phase 1 list**: encoded PowerShell, suspicious parent-child chains,
  Run-key persistence, LSASS access and PsExec activity.

## 1. What existed, and the choice

| Engine | Where | Evaluates | Format |
| --- | --- | --- | --- |
| Posture rules (`internal/rules`, `rules/baseline.json`) | agent | facts tables (BitLocker on, firewall on…) | JSON data, signed bundle |
| Prevent (`internal/modules/prevent`) | agent | **file content**: hashes and a YARA subset | signed hash and YARA sets |
| `DetectionEngine` (`modules/detection/techniques.ts`, R-EDR-001…011) | server | posture **process snapshots** every sweep | TypeScript functions |
| SOC pipeline (`modules/soc/pipeline.service.ts`) | server | agent `detection` events and IOC matches → detections → alerts | — |

There was **no event-level behaviour rule format**. The R-EDR rules are code
(a new rule is a server release), see sampled snapshots rather than every
process start, have no test cases and are not evaluated on the device.

**Choice: one rule format, one rule semantics, evaluated in two places by the
same specification and the same conformance tests.** We do not add a third
engine beside the two above:

- The posture engine keeps facts and prevent keeps file content: they answer
  other questions and stay as they are.
- The hard-coded R-EDR functions are **superseded**: every R-EDR rule has a
  library rule over `process_start` that covers the same behaviour on every
  start instead of every sweep (the `supersedes` field names it). The old
  functions are frozen; once a tenant's library rule is `active` the R-EDR
  rule is redundant, and new behaviour logic is only ever written as data.
- The library evaluator exists twice because the agent is Go standard library
  only and the server is TypeScript: `internal/detrules` (Go) on the device,
  `modules/detection-content/engine.ts` on the server. Both read the same JSON,
  run the same validator rules, and CI runs **every rule's test case through
  both** (`content/detections/tests`), so they cannot drift without CI failing.
- Alerts keep going through the SOC pipeline's one raiser
  (`raiseForDetection`: alert generation switch, dedup, severity escalation)
  and the existing `detection` and `alert` tables. Lifecycle state reuses the
  existing `detection_rule` table (status, `tests_passing`, `shadow_fpr`,
  `approved_by`).

Running the same rule on device and server gives offline protection on the
laptop (NFR-09: protection never depends on the server) and a server backstop
over the event store (ClickHouse in pipeline mode) for devices whose agent is
older, whose module failed, or whose events arrived late. Both paths compute
the same detection key, so one behaviour is one detection and one alert.

## 2. Rule format (`securityiq.detection-rule/v1`)

JSON, one file per rule under `content/detections/rules/<platform>/`. Data
only: nothing in a rule can name a program to run, a script, SQL or a query
string (CLAUDE.md rule 1). Unknown keys are refused.

```json
{
  "id": "SIQ-WIN-EXEC-001",
  "title": "Encoded PowerShell command line",
  "description": "PowerShell started with -EncodedCommand ...",
  "version": 1,
  "platforms": ["windows"],
  "attack": { "tactic": "execution", "technique": "T1059.001", "technique_name": "PowerShell" },
  "severity": "high",
  "confidence": 0.8,
  "logsource": { "event_types": ["process_start"] },
  "detection": {
    "sel_ps": { "process.process_name": ["powershell.exe", "pwsh.exe"] },
    "sel_enc": { "process.command_line|re": "\\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\\s+[A-Za-z0-9+/=]{16,}" },
    "condition": "sel_ps and sel_enc"
  },
  "falsepositives": ["Some management agents launch encoded commands; add a typed exception for their parent."],
  "supersedes": ["R-EDR-001"],
  "test": "SIQ-WIN-EXEC-001"
}
```

| Field | Rule |
| --- | --- |
| `id` | `^SIQ-(WIN\|LNX\|ANY)-[A-Z][A-Z0-9]{1,5}-[0-9]{3}$`, unique |
| `title` ≤ 120, `description` ≤ 1000 | plain text |
| `version` | integer ≥ 1, bumped on every logic change |
| `platforms` | `windows`, `linux`, `darwin` |
| `attack.tactic` | one of the 14 ATT&CK enterprise tactics (snake_case) |
| `attack.technique` | `T1234` or `T1234.001` |
| `severity` | `critical`, `high`, `medium`, `low` |
| `confidence` | 0.05 … 1.00: how well the pattern separates malice from admin work |
| `logsource.event_types` | 1–4 of `process_start`, `image_load`, `file_create`, `file_modify`, `file_delete`, `file_rename`, `registry_set`, `registry_delete`, `network_connect`, `dns_query`, `logon` |
| `detection` | 1–16 named selections plus `condition` |
| `correlation` | optional, section 2.3 |
| `falsepositives` | 1–5 notes, required |
| `test` | the test-case file id; **required** (EDR-02.1) |

### 2.1 Selections (Sigma semantics)

A selection is an object (all keys must match) or a list of objects (any one
must match). A key is a **field** from the closed catalogue below, optionally
followed by modifiers: `field|mod|mod`. A value is a string, number, boolean
or a list (any value matches; `|all` makes every value required). At most 64
values per key, 256 characters per value.

| Modifier | Meaning |
| --- | --- |
| (none) | equals |
| `contains`, `startswith`, `endswith` | substring tests |
| `re` | bounded regular expression (2.2) |
| `gt`, `gte`, `lt`, `lte` | numeric compare (numeric fields only) |
| `exists` | value `true` or `false` |
| `all` | every listed value must match |
| `cased` | case-sensitive (the default is case-insensitive, as in Sigma) |

**Field catalogue** (closed; the validator refuses anything else):

- `event_type`, `user_name`
- `process.process_name`, `process.process_path`, `process.command_line`,
  `process.parent_name`, `process.parent_path`, `process.signer`,
  `process.process_sha256`, `process.pid`, `process.ppid`
- `file.file_path`, `file.old_file_path`, `file.file_hash`, `file.file_size`
- `registry.registry_key`, `registry.registry_value`, `registry.registry_data`
- `network.protocol`, `network.direction`, `network.source_ip`,
  `network.source_port`, `network.destination_ip`, `network.destination_port`,
  `network.domain`
- `raw.outcome`, `raw.logon_type`, `raw.failure_reason`, `raw.account_class`,
  `raw.remote_host`, `raw.workstation`, `raw.auth_package`, `raw.elevated`,
  `raw.repeat_count`
- derived, computed the same way by both engines:
  - `process.encoded_command`: the decoded text (UTF-16LE base64, at most
    8 KiB decoded) of PowerShell's `-e`/`-enc`/`-EncodedCommand` argument;
    absent when there is none or it does not decode.
  - `network.domain_length`, `network.domain_max_label` (longest label),
    `network.domain_entropy` (Shannon entropy in bits per character of the
    longest label, two decimals), `network.domain_digit_ratio` (digits in the
    longest label / its length, two decimals).

A missing field never matches (except `exists: false`). Text is compared after
lower-casing both sides unless `cased`. Inputs are capped at 8,192 characters.

### 2.2 Regular expressions

`|re` takes a pattern of at most 256 characters in the subset both RE2 (Go)
and ECMAScript accept with the same meaning: no look-around, no back
references, no named groups, no `(?` flags (the engines add case folding), no
possessive or lazy-only tricks, bounded repetition `{n,m}` with `m ≤ 100`, and
**no quantified group that contains a quantifier** (so the server's
backtracking engine cannot blow up on 8 KiB inputs). Both validators check the
same list; the Go engine is linear time anyway.

### 2.3 Condition and correlation

`condition` is a boolean expression over selection names: `and`, `or`, `not`,
parentheses, `1 of sel_*`, `all of sel_*`, `1 of them`, `all of them`. At most
512 characters and 8 levels of nesting.

`correlation` (optional) turns the rule into a short window rule on **one
device** (the server groups by device too):

| `type` | Fires when | Fields |
| --- | --- | --- |
| `event_count` | at least `gte` events match `condition` within `timespan_s` | `group_by` (≤ 3 catalogue fields), optional `weight_field` (a numeric field; each event counts `1 + value`, for de-duplicated failed logons that carry `raw.repeat_count`) |
| `value_count` | at least `gte` **distinct** values of `field` among matching events within `timespan_s` | `field`, `group_by` |
| `temporal_ordered` | the selections in `sequence` (2–4 names) match in that order within `timespan_s` | `sequence`, `group_by` |

Bounds: `timespan_s` 1–600, `gte` 2–1000; per rule at most 1,024 open groups
and 256 remembered events per group (oldest dropped). A correlation fires once
per window and group, then re-arms when the window has passed.

### 2.4 Test cases (`content/detections/tests/<id>.json`)

```json
{ "rule": "SIQ-WIN-EXEC-001",
  "fire":   [ { "name": "...", "events": [ { "event_type": "process_start", "process": { ... } } ] } ],
  "benign": [ { "name": "...", "events": [ ... ] } ] }
```

Each `fire` sequence must fire the rule **exactly once**; each `benign`
sequence must not fire it. At least one of each. Events are in the agent
event shape (CONTRACTS.md); `offset_s` on an event places it in time for
correlation rules. CI (agent `go test` and API `jest`) fails when:

- a rule has no test file, or a test file has no rule;
- a `fire` case does not fire, or fires more than once, in either engine;
- a `benign` case fires in either engine;
- the two engines disagree on any case (the corpus also runs **every** test
  event through **every** rule: a rule that fires on another rule's benign
  case is a misfire unless that case lists it in `also_fires`).

The library manifest `content/detections/library.json` holds the library
version and the SHA-256 of every rule and test file; CI fails if it is stale.

## 3. Distribution: signed rule sets

The server builds a per-tenant **rule set** from the library and the tenant's
lifecycle and exceptions, and publishes it as a pushed, signed artefact,
`ARTIFACT_KIND_DETECTION_RULES` (proto 11), through the same artefact release
path as YARA, hash and indicator sets: the command key signs the
`securityiq-artifact-v1` bytes, the agent verifies on install and again on
every read (`module.VerifiedArtefacts`), fail closed.

Body, `securityiq.detection-rules/v1` (JSON, ≤ 4 MiB):

```json
{ "format": "securityiq.detection-rules/v1", "version": "1.1766570000000", "issued_at": "...",
  "library_version": "1.0.0",
  "rules": [ { ...rule..., "lifecycle": "shadow" | "active" } ],
  "exceptions": [ { "id": "...", "rule": "SIQ-...", "field": "process.parent_path", "op": "equals",
                    "value": "...", "expires_at": "..." } ] }
```

Draft and deprecated rules are never sent. At most 2,000 rules and 5,000
exceptions. The agent refuses the whole set (and keeps the previous one) if
the format, any rule, any exception or any cap is wrong.

## 4. Agent module `detect`

- Observes `process_start`, `image_load`, `file_*`, `registry_*`,
  `network_connect`, `dns_query` and `logon` (EventObserver). `Observe` only
  enqueues into a bounded queue (4,096); one worker evaluates. A full queue
  drops and counts.
- Reads the rule set through `VerifiedArtefacts`, re-reads it when told
  (`ArtefactWatcher`). Without a verified set it evaluates nothing and reports
  `degraded: no detection rule set installed` (fail closed, no built-in rules).
- Emits `detection` events (no new event type, no schema change):
  `rule.rule_id`, `rule.rule_description` (title), `rule.mitre_technique`,
  `rule.mitre_tactic`, the rule severity, the anchor event's `process`,
  `file`, `registry`, `network` and `user_name`, and `raw_event`:
  `engine: "sdr"`, `rule_version`, `ruleset_version`, `lifecycle`,
  `confidence`, `anchor_event_key`, `anchor_event_type`,
  `anchor_occurred_at`, and for correlations `correlation: {type, count,
  timespan_s, group}`.
- Exceptions are applied on the device: a suppressed hit is counted, not sent.
- Caps: the same anchor (rule + command line or key) once per 60 s; 20
  detections per rule and 200 in total per minute; the rest counted in health.
- Budget: optional event types are evaluated only while `Budget().Allow()`;
  `process_start` and `logon` always (they are essential types).
- No device change, no command, no policy section.

Memory: compiled rules (60 rules ≈ 200 KB) plus correlation state (bounded
above, a few MB at worst).

## 5. Server

`services/security-api/src/modules/detection-content/`:

- **Library** loaded from `content/detections` (copied into the API image).
  Validated at start; a broken library refuses to load (fail closed) and the
  status route says why.
- **Rule state per tenant** in `detection_rule` (`domain = 'edr_behaviour'`):
  status `draft` → `shadow` → `active` (and `deprecated`), `tests_passing` /
  `tests_total` from the CI-verified manifest, `shadow_fpr`, `approved_by`.
  Library rules arrive in a tenant as `draft`.
- **Lifecycle** (`rule:author` = detection engineering):
  draft → shadow, active → shadow, any → deprecated: one step, with a reason.
  shadow → active: a **request** by one detection engineer, approved by a
  **different** person holding `rule:approve` (DETECTION_ENGINEER, lane idp).
  The approval is refused if the rule's tests are not passing or its shadow
  false-positive rate is over 5 %; with fewer than 30 dispositioned shadow
  hits the approver must tick "small sample" (recorded in the audit).
  RulesService refuses its own transitions for `edr_behaviour` rules.
- **Engine loop** (every 10 s per tenant, own cursor): reads new events from
  the event store (`AgentEventStore`: PostgreSQL or ClickHouse) settled 30 s
  (PostgreSQL) or 15 s (ClickHouse), runs the tenant's shadow and active rules
  (with correlation state in memory, bounded like the agent's; a restart loses
  at most one open window), and takes agent `detection` events with
  `engine = sdr`. The SOC pipeline leaves `engine = sdr` events to it.
- **One hit, one detection.** Detection key
  `sdr:<device>:<rule>:<hour of the anchor's occurred_at>`; the device and the
  server compute the same key, so whichever arrives first creates it and the
  other adds evidence. Every hit is recorded in `detection_content_hit`
  (source agent or server, lifecycle, outcome `raised` / `shadow` /
  `suppressed`, anchor, latency).
- **Active** hits raise the alert through `raiseForDetection` (alert
  generation switch, dedup). **Shadow** hits never raise an alert; they feed
  shadow metrics. **Exceptions** suppress and are counted.
- **Risk score** (EDR-02.3), written to the detection evidence and to the
  alert's `metadata.detection_content`:
  `round(100 × severity weight × confidence × criticality factor)`, capped at
  100; weights critical 1.0, high 0.8, medium 0.55, low 0.3; criticality high
  1.25, medium 1.0, low 0.75. Criticality is the existing
  `endpoint.business_criticality` (high / medium / low, default medium), now
  **editable in the console** (`endpoint:write`, audited); a device without an
  endpoint row gets one from its agent record.
- **Exceptions** (`detection:tune`): per rule, one typed match (`field` from
  the catalogue, `op` equals / contains / startswith / endswith, `value`), a
  reason and an expiry of at most 90 days; revocable; every change audited;
  shipped to devices in the next rule set.
- **Dispositions** (`case:write`): an analyst marks an alert from a library
  rule `true_positive`, `benign_positive` or `false_positive`. False-positive
  rate per rule and ISO week = false positives / dispositioned alerts
  (shadow hits can be dispositioned too). The weekly review shows every rule
  over 5 %.
- **Rule set publishing**: on any lifecycle or exception change (debounced
  30 s) and on demand; version `1.<milliseconds>` per tenant (release
  versions must increase).
- **Simulation runs**: the harness posts which scenarios it ran on which
  device and when; the **server** decides which expected rules fired (from
  `detection_content_hit`) and stores the detection rate per technique. A
  client cannot claim a detection.

Tables (additive, forced RLS): `detection_content_hit`,
`detection_content_exception`, `detection_content_lifecycle_request`,
`detection_content_disposition`, `detection_content_ruleset`,
`detection_content_simulation`, `detection_content_cursor`; the artefact
release kind CHECK is widened for kind 11.

### 5.1 API (`/api/v1/detection-content`)

| Method | Path | Capability |
| --- | --- | --- |
| GET | `status` | behavior:read |
| GET | `rules` (filters `technique`, `tactic`, `lifecycle`, `platform`, `test`, `q`) | behavior:read |
| GET | `rules/:id` | behavior:read |
| GET | `rules/:id/shadow-metrics` | behavior:read |
| POST | `rules/:id/lifecycle` `{to, reason}` | rule:author |
| POST | `lifecycle/bulk` `{rule_ids, to, reason}` | rule:author |
| GET | `lifecycle/requests` | behavior:read |
| POST | `lifecycle/requests/:id/approve` `{note, small_sample}` | rule:approve |
| POST | `lifecycle/requests/:id/reject` `{note}` | rule:approve |
| GET / POST | `exceptions` | behavior:read / detection:tune |
| POST | `exceptions/:id/revoke` `{reason}` | detection:tune |
| GET | `coverage` | behavior:read |
| GET | `fp-review` (`weeks` 1–12) | behavior:read |
| GET | `alerts` | behavior:read |
| POST | `alerts/:alertId/disposition` `{disposition, note}` | case:write |
| GET | `hits` (filters `rule_id`, `lifecycle`, `device_id`) | behavior:read |
| POST | `hits/:hitId/disposition` `{disposition, note}` | case:write |
| GET | `devices` (criticality) | endpoint:read |
| PUT | `devices/:deviceId/criticality` `{criticality, reason}` | endpoint:write |
| GET | `ruleset` | behavior:read |
| POST | `ruleset/publish` `{reason}` | rule:author |
| GET / POST | `simulations` | behavior:read / detection:tune |

## 6. Console

**Detection Rules** (`/detection-rules`, nav for `behavior:read`):

- **Library**: every rule with tactic, technique, severity, confidence,
  platforms, lifecycle, test status, shadow and active hits (7 d), FP rate,
  open exceptions; filters; detail with the rule text, test case names,
  false-positive notes and the lifecycle actions the caller may take.
- **ATT&CK coverage**: tactics as columns, techniques as cells, coloured by
  "active and tested", "shadow", "draft only"; counts per tactic.
- **Lifecycle requests**, **Exceptions** (add, revoke, expiry), **False
  positives** (weekly rate per rule, rules over 5 % first), **Alerts** (risk
  score, criticality, latency, disposition buttons), **Devices** (criticality
  editor), **Simulations** (runs, detection rate per technique), **Rule set**
  (published versions and which devices hold which).

## 7. Attack simulation harness

`tools/attack-sim/` (never shipped in the agent, never in an installer):

- `scenarios.json`: typed scenarios, each with an ATT&CK technique, the rules
  it must fire, the platform and a **fixed step id**. The step ids map to
  hard-coded, harmless emulations in the runner; nothing in the JSON is
  executed. Examples: a Run-key value pointing at `notepad.exe` (removed
  after), an encoded `Write-Output` command, certutil fetching a local
  `file://` URL into the temp folder, a scheduled task that runs `cmd /c exit`
  (deleted after), `whoami`/`net`/`nltest` read-only discovery.
- `windows/Invoke-SiqAttackSim.ps1`: refuses to run unless
  `SIQ_DISPOSABLE_MACHINE=1` and elevated; scenarios marked `required`
  (process-telemetry ones) fail the job when missed, the others (file,
  registry, DNS telemetry, or a tool the runner may lack) are reported; builds the agent and the test
  control plane (`devcp`), enrols, installs a rule set with every library rule
  `active`, runs each scenario, cleans up, then reads the detection events the
  control plane received and writes the detection rate per technique (JSON and
  the GitHub step summary). Runs in the agent workflow on the GitHub Windows
  runner. A scenario that does not raise its rule's detection within 120 s
  fails the job.
- `linux/attack-sim.mjs`: the Linux subset, used by the local-pilot e2e with
  the real Linux agent: scenarios run in the agent's network namespace, the
  server raises the alerts, and the server-side simulation route computes the
  rate; each must alert within 120 s.

No external attack framework, binaries or tool names are used. The Go test
`TestAttackSimScenarios` checks that every scenario's emulated process
starts (`emulates` in scenarios.json) fire its expected rules in the
evaluator and that the harness names no external tool; `check.mjs` checks
the runners implement exactly the named steps.

## 8. Library at first release

At least 60 Windows rules across execution, persistence, privilege
escalation, defence evasion, credential access, discovery, lateral movement,
command and control and impact, and about 10 Linux rules. Counts by tactic
are generated into `content/detections/README.md` by the manifest tool and
checked by CI.

## 9. Honest limits

- No kernel callbacks: **LSASS access** is detected from what user-mode
  telemetry sees (dump tools' command lines, `comsvcs.dll` MiniDump, dump
  files named after LSASS), not from handle opens. Process-access telemetry
  needs a driver (EPP-03, not built).
- The Windows Security log subscription reads logons (4624/4625/4634/4647)
  only; account creation, group changes, service installs and log clearing are
  detected from command lines and registry writes, not from events 4720,
  4732, 7045 or 1102.
- Registry telemetry is opt-in in the telemetry policy and carries the value
  name, not the data; rules that need registry events need it enabled.
- Correlation is per device and at most 10 minutes; longer or cross-device
  correlation stays in the SOC's correlation module.
- "Tuned" (NFR-11) needs pilot data: the library ships every rule `draft`;
  the FP target is measured in the pilot from dispositions, not claimed.
- The Windows simulation runs on a disposable GitHub runner, not on a pilot
  laptop.
