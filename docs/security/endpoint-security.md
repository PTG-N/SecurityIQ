# Endpoint Security

How SecurityIQ delivers EDR detection, investigation and response on open-source
technology — and precisely where that stops.

> **Positioning.** SecurityIQ integrates open-source endpoint-security
> technologies to provide substantial EDR, detection, investigation and response
> capabilities, while next-generation ML-based prevention and advanced exploit
> prevention remain partially covered.
>
> **SecurityIQ is not CrowdStrike Falcon and does not claim equivalence with it.**
> See [`edr-gap-analysis.md`](./edr-gap-analysis.md) for the scored breakdown.

---

## 1. Architecture

```
                            SecurityIQ Web (Next.js)
                                      │
                          /api/v1/endpoint-security/*
                                      │
                        ┌─────────────┴─────────────┐
                        │  Endpoint Security domain │
                        │  · overview               │
                        │  · incident view          │
                        │  · live query             │
                        │  · malware                │
                        │  · EDR response           │
                        └─────────────┬─────────────┘
                                      │
        ┌──────────────┬──────────────┼──────────────┬──────────────┐
        ▼              ▼              ▼              ▼              ▼
   WazuhConnector  Velociraptor   Osquery       Clamav        (GVM · AWX ·
                    Connector     Connector    Connector       Zscaler — existing)
        │              │              │              │
        └──────────────┴──────┬───────┴──────────────┘
                              ▼
                    NormalizerService
                              │
              ┌───────────────┴───────────────┐
              ▼                               ▼
     security_event · alert           evidence · endpoint
     detection · process_event        malware_scan · live_query_run
              │
   ┌──────────┼──────────┬──────────────┐
   ▼          ▼          ▼              ▼
Detection  Correlation  Risk       Response (8 gates)
                                        │
                                   Active Response
                                   (Wazuh AR · AWX)
```

**No vendor schema reaches the frontend.** The controller returns SecurityIQ
shapes; the services talk to adapters; the adapters own the vendor payloads.
Replacing Wazuh with another EDR is a change to one adapter file.

### What each tool is responsible for

| Tool | Role | Required? |
|---|---|---|
| **Wazuh** | The anchor. Agents, FIM, SCA, syscollector inventory, rootcheck, vulnerabilities, MITRE-tagged alerts, Active Response | **Yes** — everything else is additive |
| **Velociraptor** | Deep DFIR: artefact collection, forensic timeline, VQL hunting | Optional |
| **osquery** (via Fleet) | Live endpoint state: processes, sockets, users, services, persistence | Optional |
| **ClamAV** | Signature-based malware verdicts | Optional |

**If Velociraptor, Fleet and ClamAV are all absent, SecurityIQ runs normally on
Wazuh.** Each surface reports `unavailable` with the reason — never a silent
empty result.

---

## 2. Data flow

1. **Collect** — `ConnectorsService.scheduledSync()` runs hourly. Wazuh yields
   `CanonicalObservation`s with fact tables (`system_info`, `processes`,
   `file_integrity`, `sca_checks`, `wazuh_vulnerabilities`, …).
   Velociraptor and osquery deliberately return nothing here: they are
   on-demand tools, and putting a DFIR workload on a cron is a mistake.
2. **Normalize** — `NormalizerService` resolves observations onto one endpoint
   identity and lands them as `evidence`, `endpoint` and `posture_snapshot`.
3. **Detect** — the deterministic engine evaluates facts into `detection` rows;
   Wazuh's own verdicts land as `alert`/`security_event`.
4. **Correlate** — `CorrelationService` builds one chronological, multi-source
   device timeline.
5. **Score** — the existing five scoring engines consume detections and
   vulnerabilities. **The endpoint-security work adds no scoring engine.**
6. **Respond** — `ResponseService` evaluates eight decision gates;
   `DispatcherService` routes to AWX (`mdm_delegate`) or Wazuh Active Response
   (`edr_delegate`).

---

## 3. The canonical event model

**There is no `EndpointSecurityEvent`.** `security_event` was already the
canonical shape and already carried device, host, user, source/destination
address and port, process name/path, command line, file path, file hash, rule
and MITRE technique/tactic.

Migration `1735830000000-EndpointSecurity` **extended** it with the three fields
it genuinely lacked:

| Column | Purpose |
|---|---|
| `registry_key` | Windows persistence / defence-evasion telemetry |
| `registry_value` | as above |
| `response_status` | `none` / `detected` / `blocked` / `quarantined` / `isolated` / `allowed` / `failed` |

`NULL` and `'none'` differ: `NULL` means no response layer was consulted;
`'none'` means one was and chose not to act.

Two new tables were added, both for things with a lifecycle `evidence` cannot
represent honestly:

- **`live_query_run`** — a question put to an endpoint. Has `pending`,
  `running`, `partial`, `failed` and `unavailable` states. Writing a pending
  collection into `evidence` would assert a fact not yet established.
- **`malware_scan`** — a scanner verdict. `error` is a first-class verdict,
  enforced by a CHECK constraint: a scan that could not run has **not** proven a
  file clean.

Both have RLS enabled **and forced**, per migration 001's rules.
`malware_scan` has `UPDATE`/`DELETE` revoked — a verdict is evidence.

---

## 4. Wazuh integration

`WazuhConnector` was **extended, not replaced**. Pre-existing methods
(`collect`, `collectAlerts`, `collectFim`, `collectSca`,
`collectVulnerabilities`) are unchanged.

Added:

| Method | Purpose |
|---|---|
| `getAgents()` | Agent inventory |
| `getAgent(id)` | One agent |
| `getAgentStatus()` | Fleet status — returns **`null`**, not zeroes, when unreachable |
| `collectRootcheck(id)` | Rootkit / anomaly findings (previously never read) |
| `getRules()` | Wazuh rule metadata |
| `getMitreTechniques()` | **Wazuh's own MITRE mappings, reused not re-derived** |
| `executeActiveResponse()` | The one write path — see §8 |
| `activeResponseAvailable()` / `allowedActiveResponseCommands()` | Capability reporting |

`getAgentStatus()` returning `null` matters: a dashboard rendering `0` connected
agents because the manager is down reads as "the estate is empty", which is the
opposite of the truth. The UI shows `—` and says *"Wazuh unreachable — not a
count of zero"*.

---

## 5. Threat hunting

Two panes answering different questions:

- **Historic** — the existing `GET /api/v1/hunt`. Structured filters across
  events, alerts, vulnerabilities and assets. A domain that cannot express a
  filter returns nothing and says which filter, rather than returning unfiltered
  rows that read as matches.
- **Live** — `POST /api/v1/endpoint-security/live-query`. An approved question
  put to one endpoint now.

### The approved-query catalogue — a closed set

osquery SQL and VQL are **not** "read-only queries". They can read arbitrary
files, enumerate credential metadata, trigger file carving, and in VQL's case
execute programs. A surface that forwards a browser-supplied string to either is
a remote-execution platform, whatever the HTTP verb says.

Therefore:

- Callers pass a **query key**, never query text.
- Parameters are validated against a declared type and pattern, then bound.
- Unknown parameters are rejected as firmly as invalid ones.
- Adding a query means adding a reviewed catalogue entry.

20 queries ship: 14 osquery (processes, sockets, users, software, services,
persistence, file, system) and 6 Velociraptor artefacts (pstree, netstat,
prefetch, USN journal, autoruns, file collection).

**Backend absence is reported, never hidden.** A run against a deployment
without Fleet returns `status: unavailable` and *"The endpoint was NOT queried"*
— which is a different fact from zero rows, and from a host that was asleep
(`status: partial`).

---

## 6. Incident investigation

`GET /api/v1/endpoint-security/detections/{key}/context` answers, in one round
trip: WHAT, WHEN, WHERE, WHO, HOW, which process, which files, which
connections, which MITRE technique, what response.

### The rule that shapes every field

Where telemetry cannot supply a value, the response says
**`"Data not available from current telemetry"`** — not `null`, not `""`, not a
plausible guess. A blank cell reads as "nothing there"; an analyst who cannot
distinguish *no parent process* from *we did not capture the parent process*
will draw the wrong conclusion confidently.

### Process tree

Built from `process_event`, parented on `ppid`. Roots are processes whose parent
was never observed — `parentKnown: false` marks branches rooted where collection
began rather than where execution began. `hash` and `startTime` currently report
as unavailable on every node, because no collector on this path supplies them.

**Process telemetry is sampled, not kernel-streamed.** A process that started
and exited between sweeps is invisible. This is stated on the API response and
rendered on the page.

---

## 7. MITRE ATT&CK

**Reused, never reinvented.** Two sources, kept distinct:

- Wazuh tags its own alerts; those tags are carried through.
- `mitre_technique` is seeded ATT&CK reference data — non-tenant, `SELECT`-only,
  so "mappings must never be invented" is enforced structurally.

The incident view rolls a sub-technique to its parent and tactic
(`Execution → T1059 → T1059.001 PowerShell`). A technique id absent from the
reference table is reported as absent — no tactic is inferred.

---

## 8. Active response

The `edr_delegate` gap is closed. Previously `ISOLATE_ENDPOINT`,
`TERMINATE_PROCESS`, `QUARANTINE_FILE`, `BLOCK_PROCESS` and `BLOCK_HASH` passed
eight gates and then did nothing.

### Three independent conditions, none implying the others

1. `WAZUH_ACTIVE_RESPONSE_ENABLED=true`
2. The command is on `WAZUH_ACTIVE_RESPONSE_COMMANDS` — **empty by default**
3. The Wazuh API user holds `active-response:command`

Commands are **names of `<command>` blocks in the manager's `ossec.conf`**, not
shell strings. There is no path from SecurityIQ to an arbitrary command.

### What did NOT change

Authorisation. The eight gates, approval separation (never your own action),
capability checks and hash-chained audit are untouched and remain the only path
to execution. When Active Response is unavailable, the dispatcher returns the
**same** "approved and recorded but has NOT been enforced" outcome as before.

`GET /api/v1/endpoint-security/response-capability` reports enforceability
**before** an action is approved — so an analyst learns an action will not take
effect beforehand, not from the outcome afterwards.

---

## 9. Malware detection and prevention

**Labelled everywhere as "Open-source malware prevention (signature-based)".**

Two distinct paths, deliberately not conflated:

- **Estate** — ClamAV runs *on the endpoint*; Wazuh collects the results;
  SecurityIQ ingests them. This scans the fleet. SecurityIQ does not perform it.
- **Evidence** — `scanBuffer()` sends bytes SecurityIQ already holds (typically a
  file acquired by Velociraptor) to clamd. This scans evidence, not endpoints.

SecurityIQ **cannot** reach out and scan a remote endpoint's disk.

Verdicts: `clean` · `infected` · `suspicious` · `error`.
Actions: `DETECTED` · `QUARANTINED` · `BLOCKED` · `ALLOWED` · `FAILED`.
An `infected` verdict without a malware name is refused — a CHECK constraint
enforces it, because an unnamed infection is unactionable.

A confirmed infection raises a `security_event` **and** an `alert` on the
existing queues — a malware detection that only appears on a malware page is one
nobody sees.

---

## 10. Next-generation AV and exploit prevention — the honest limits

Encoded as data in `prevention-posture.ts`, and pinned by tests that fail if
anyone raises a score without a defensible per-capability claim.

| Capability | Score | Position |
|---|---:|---|
| Signature malware detection | 3/5 | ClamAV + YARA + Wazuh rules |
| ML pre-execution prevention | **1/5** | **No open-source equivalent exists** |
| Behavioural prevention | 2/5 | Detect-then-respond, not prevention |
| Exploit mitigation | 2/5 | **Native OS controls only** |
| Kernel-level enforcement | **1/5** | No driver, by design |
| Ransomware prevention | 2/5 | Detection after encryption begins |
| Quarantine / blocking | 2/5 | Post-detection, admin-reversible |

### Native OS protections — monitored, never disabled

SecurityIQ **reads and reports** these and recommends enabling them. It never
disables one, and it does not attempt to reimplement kernel-level security in
userspace — that would produce something strictly worse than the OS already
ships while giving the estate a reason to turn the real control off.

| Platform | Controls |
|---|---|
| Windows | Defender AV, Exploit Protection, ASR rules, Controlled Folder Access, BitLocker |
| macOS | SIP, Gatekeeper + notarisation, XProtect, FileVault |
| Linux | SELinux / AppArmor, kernel hardening (sysctl), LUKS |

---

## 11. RBAC

Uses the **existing** capability system. No second auth system, no new roles.

Five of the seven capabilities the brief proposed already existed under other
names. Only three genuinely-new surfaces got new capabilities:

| Capability | Grants | Held by |
|---|---|---|
| `endpoint:live_query` | Ask an endpoint an approved question now | SOC_ANALYST, ENDPOINT_SECURITY, DETECTION_ENGINEER |
| `endpoint:forensics` | Acquire forensic artefacts | **ENDPOINT_SECURITY only** |
| `malware:scan` | Submit evidence for a verdict; read scan results | SOC_ANALYST, ENDPOINT_SECURITY |

Existing mappings: `endpoint.security.read` → `endpoint:read` + `behavior:read` ·
`investigate`/`hunt` → `behavior:read` · `respond`/`isolate`/`quarantine` →
`response:execute` (plus the gates) · `admin` → `integration:write` +
`config:write`.

Minting duplicates would put two capabilities in front of one action, and the
weaker one is the one somebody eventually checks.

**Ordering note.** The query and the caller's right to run it are settled
*before* the endpoint is looked up — otherwise the route answers "does WAZUH-003
exist in this tenant" for a caller who could never query it.

---

## 12. Audit

Reuses the existing hash-chained, append-only `audit_log` (`UPDATE`/`DELETE`
revoked at the database level).

| Action | When |
|---|---|
| `endpoint.live_query_requested` | **Before** the backend is contacted |
| `endpoint.forensic_collection_requested` | **Before** the collection is scheduled |
| `malware.evidence_scanned` | On verdict |

Auditing *after* execution loses exactly the records that matter most: the query
that hung, the query that crashed a process, the query someone ran and later
denied running. Each record carries actor, action, target, query key, backend,
parameters, reason and required capability.

`live_query_run` additionally retains `requestedBy` and `reason` — asking an
endpoint what it is running is an investigative act against a real person's
machine.

---

## 13. Configuration

All optional. Absence degrades one capability, never the platform. See
`.env.example`.

```bash
# Wazuh — the anchor (required)
WAZUH_API_URL= WAZUH_API_USER= WAZUH_API_PASSWORD=
WAZUH_INDEXER_URL=            # alerts only; without it alerts are skipped, never invented

# Wazuh Active Response — the only write path. Off by default.
WAZUH_ACTIVE_RESPONSE_ENABLED=false
WAZUH_ACTIVE_RESPONSE_COMMANDS=       # empty = nothing runs
WAZUH_AR_ISOLATE= WAZUH_AR_KILL_PROCESS= WAZUH_AR_QUARANTINE_FILE=

# Optional
VELOCIRAPTOR_API_URL= VELOCIRAPTOR_API_KEY=
FLEET_URL= FLEET_API_TOKEN=
CLAMAV_HOST= CLAMAV_PORT=3310
```

No credential is hard-coded. Production values come from a secret manager.

---

## 14. Local development

The base stack is unchanged. Endpoint-security services are **profile-gated** in
a separate compose file, because the Wazuh indexer alone wants a gigabyte of
heap and forcing every developer to run 6–8 GB to edit a form field would be
indefensible.

```bash
docker compose up -d                                    # base only, unchanged
```

```bash
docker compose -f docker-compose.yml -f docker-compose.endpoint-security.yml --profile wazuh up -d
```

```bash
docker compose -f docker-compose.yml -f docker-compose.endpoint-security.yml --profile endpoint-security up -d
```

Profiles: `wazuh` · `wazuh-dashboard` · `velociraptor` · `fleet` · `clamav` ·
`endpoint-security` (all).

---

## 15. Limitations

1. **No ML prevention.** No open-source substitute for a cloud-scale classifier.
2. **No kernel-level enforcement.** No driver, by design.
3. **No pre-execution blocking.** Detection is post-hoc.
4. **Process telemetry is sampled**, unless Wazuh is fed by Sysmon or auditd.
5. **Isolation is firewall-level** and reversible by a local administrator.
6. **Weak anti-tamper.** A local admin can stop the Wazuh agent; SecurityIQ
   treats silence as a tamper signal — the honest mitigation, not an equivalent.
7. **Behavioural prevention is detection + response**, with latency in
   seconds-to-minutes.
8. **Wazuh alerts need the indexer.** Without it, inventory, FIM, SCA and
   vulnerabilities still land; alerts are skipped rather than fabricated.
9. **Live query needs Fleet**; forensics needs Velociraptor. Both report
   `unavailable` rather than degrading silently.
