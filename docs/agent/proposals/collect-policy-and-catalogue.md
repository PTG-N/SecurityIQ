# Proposal: `collect` module — policy section, query catalogue, ids

**Status (core round 6, 9 Dec 2026):** Core part APPLIED. §1: registered in `cmd/agent/modules.go`; module row added and the commands moved off `telemetry`. §5: the `collect` policy section is in CONTRACTS.md, checked against `collect/policy.go`. §4 core-lane request: new optional Runtime capability `module.VerifiedArtefacts` with `ReadVerifiedArtefact(kind) (data, version, err)`; the agent re-verifies `<kind>/current` against a signed `<kind>/<version>` with the command key on each call, and modules never get the key. Collect lane, round 3 (10 Dec 2026): DONE. The module reads the catalogue only through `ReadVerifiedArtefact(module.ArtefactQueryCatalogue)`; `matchesSignedVersion`, `catalogueDir` and the `CatalogueDir` override are gone, and the module no longer opens anything under `<state>/artifacts/`. §3 server request: done, WIRE.md gives `COLLECT_ARTEFACT` a 2-hour deadline.

**Lane:** collect · **Date:** 9 Dec 2026 · **For:** core lane (CONTRACTS.md,
`cmd/agent/modules.go`), control-plane lane (catalogue publishing, console)

The `collect` module (`internal/modules/collect/`) replaces osquery (approved
queries) and the Velociraptor client (artefact collection). It owns
`RUN_APPROVED_QUERY` and `COLLECT_ARTEFACT`. This file lists what the core
lane should copy into `docs/agent/CONTRACTS.md`. Nothing in the contracts was
changed by the lane.

## 1. Registration

Add to `laneModules()` in `cmd/agent/modules.go`:

```go
import "github.com/securityiq/agent/internal/modules/collect"
...
		collect.New(),   // collect lane
```

and to the CONTRACTS.md module table:

| Name | Lane | Purpose | Handles commands |
| --- | --- | --- | --- |
| `collect` | collect | Approved queries (osquery replacement, no SQL) and forensic artefact bundles (Velociraptor replacement) | `RUN_APPROVED_QUERY`, `COLLECT_ARTEFACT` |

Remove "(`RUN_APPROVED_QUERY`, `COLLECT_ARTEFACT` unclaimed)" from the
`telemetry` row. The server already reserves the module name `collect` in
`GATED_OPERATION_MODULE`.

## 2. Query ids (`RUN_APPROVED_QUERY {queryId}`)

Each id is a Go function compiled into the agent. There is no SQL and no
parameter beyond the id. Output: `{query_id, rows[], row_count, total_rows,
truncated, catalogue, duration_ms, error?}`; rows are capped by the
catalogue's `max_rows` and by 48 KiB of JSON (the server drops output over
64 KiB). Every string value is capped at 2,048 characters; fields that can
hold a command line or free text go through `events.RedactCommandLine`.

| Query id | Windows | Linux | macOS | Default rows | Default schedule |
| --- | --- | --- | --- | --- | --- |
| `processes` | Win32_Process | /proc | ps | 5000 | — |
| `listening_ports` | Get-NetTCPConnection/UDPEndpoint | /proc/net + fd owners | lsof | 2000 | — |
| `network_connections` | Get-NetTCPConnection | /proc/net + fd owners | lsof | 5000 | — |
| `logged_in_users` | explorer.exe owners | utmp | who | 500 | — |
| `users` | Get-LocalUser | /etc/passwd | dscl | 2000 | — |
| `local_admins` | Administrators (S-1-5-32-544) | uid 0, sudo/wheel/admin/root, sudoers.d names | dscl admin | 500 | — |
| `installed_software` | Uninstall registry keys | dpkg status, else rpm | /Applications Info.plist | 10000 | — |
| `services` | Win32_Service | systemctl list-units | launchctl list | 5000 | — |
| `scheduled_tasks` | Get-ScheduledTask | cron files, systemd timers | launchd calendar jobs, cron | 5000 | 6h |
| `startup_items` | Win32_StartupCommand | systemd wants, XDG autostart, rc.local, init.d | LaunchAgents/Daemons | 5000 | 6h |
| `kernel_modules` | Win32_SystemDriver | /proc/modules | kextstat | 5000 | 24h |
| `usb_devices` | Win32_PnPEntity USB% | /sys/bus/usb | system_profiler | 500 | — |
| `dns_cache` | Get-DnsClientCache | unsupported | unsupported | 2000 | — |
| `browser_extensions` | Chrome/Edge/Brave/Firefox profiles | same | same | 5000 | 24h |

Without a catalogue every id above is enabled and the four schedules apply.
An id that exists but has no collector on the platform answers
`unsupported`; an id that does not exist, or is disabled by the catalogue,
answers `rejected`.

### Scheduled runs and events

A scheduled query is diffed against its previous run
(`<state>/modules/collect/scheduled/<id>.json`); each added, removed or
changed row is emitted as **`inventory_change`** with `raw_event`:
`inventory_change: true, source: "collect", query_id, table (= query id),
change (added|removed|changed|truncated), key, before?, after?,
changed_fields?, run_id`, and `rule.rule_id = collect.<id>.<change>`. The
first run is a silent baseline; a failed run keeps the old baseline; at most
`max_events_per_run` events per run, then one `truncated` event. Severity:
`medium` for added/changed `local_admins`/`users`, `low` for added/changed
autostart-type tables, `info` otherwise. No new event type is needed; if the
server wants to tell collect rows from inventory rows it can use
`module = collect` or `raw_event.source`.

## 3. Artefact ids (`COLLECT_ARTEFACT {artefactId}`)

| Artefact id | Sections | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| `process_hashes` | process list + SHA-256 per executable (≤ 256 MB each) | yes | yes (/proc/&lt;pid&gt;/exe) | yes |
| `autoruns` | startup_items, scheduled_tasks, services, kernel_modules, browser_extensions | yes | yes | yes |
| `windows_event_logs` | Security 4624/4625/4688 (newest 1000), System (newest 500) via fixed `wevtutil qe … /f:xml` | yes | — | — |
| `linux_auth_log` | last ≤ 2000 lines within the last 4 MiB of /var/log/auth.log or /var/log/secure | — | yes | — |
| `prefetch_listing` | `*.pf` names, size, created/modified/accessed, no contents | yes | — | — |
| `scheduled_tasks` | scheduled_tasks | yes | yes | yes |
| `network_connections` | network_connections, listening_ports | yes | yes | yes |
| `dns_cache` | dns_cache | yes | — | — |
| `triage` | process_hashes, network_connections, listening_ports, logged_in_users, local_admins, startup_items, scheduled_tasks | yes | yes | yes |

The command answers `accepted`; the bundle is written to
`<state>/modules/collect/bundles/<UTC time>-<sha256(command id)[:16]>.json`
(0600), and the command is completed with `{artefact_id, bundle_id, format,
sha256, size_bytes, sections[{name,row_count,truncated,error?}], stored:
"device", device_path, upload, collected_at, excerpt_section, excerpt[]}` (≤
50 rows / 16 KiB of excerpt). Collection is bounded by the command's
`expires_at` minus 15 s (at most 10 minutes), one collection at a time.

After completing, the bundle is uploaded when the Runtime has the
`module.ArtefactUploads` capability (`upload: "pending"`; otherwise
`"unavailable"`) and deleted once the server returns an `artefact_ref`; see
`collect-artefact-upload.md`, "Status".

**Server change needed (control-plane lane):** add `COLLECT_ARTEFACT` to
`LONG_RUNNING_DEADLINE_SECONDS` (suggest 1 hour). Today an accepted
`COLLECT_ARTEFACT` is failed at its `expires_at`; the agent works within
that, but large `process_hashes` runs on slow disks may need longer.

## 4. Query catalogue (`ARTIFACT_KIND_QUERY_CATALOGUE`)

Signed and installed by the agent at
`<state>/artifacts/ARTIFACT_KIND_QUERY_CATALOGUE/current`. JSON, ≤ 5 MiB,
strict (unknown fields refuse the document):

```json
{
  "format": "securityiq.query-catalogue/v1",
  "version": "2026.12.09.1",
  "queries": {
    "processes":     {"enabled": true, "max_rows": 2000},
    "startup_items": {"interval": "6h"},
    "dns_cache":     {"enabled": false}
  },
  "artefacts": {
    "prefetch_listing": {"enabled": false},
    "windows_event_logs": {"max_rows": 500}
  }
}
```

| Field | Rule |
| --- | --- |
| `format` | exactly `securityiq.query-catalogue/v1` |
| `version` | `^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$` |
| `queries.<id>.enabled`, `artefacts.<id>.enabled` | bool; omitted keeps the default |
| `max_rows` | 1..20000; omitted keeps the default |
| `queries.<id>.interval` | Go duration, `0` (on demand only) or 15m..168h; not allowed on artefacts |

Ids not listed keep their defaults. An id that is not built in is ignored
and reported in module health (`degraded`, "catalogue ids ignored"). The
catalogue cannot define logic: it has no field for SQL, a path, a program
or an argument. A document that fails any rule is refused as a whole and
the defaults apply (`degraded`, "query catalogue refused"). The full default set is in
`agent/securityiq-agent/catalogues/query-catalogue.example.json` (a test
keeps it equal to the built-in defaults).

**Where the bytes come from (applied in core round 6 and collect round 3):**
the module reads the catalogue only through the optional Runtime capability
`module.VerifiedArtefacts`:
`ReadVerifiedArtefact(module.ArtefactQueryCatalogue)`. On every call the
agent re-verifies `<kind>/current` against a `<kind>/<version>` whose
command-key signature verifies. The module never sees the key and never
reads the artefact folder, so a file dropped there (SR-06) has no effect.

| Answer from the Runtime | Effective settings | Health |
| --- | --- | --- |
| bytes and version, and the document validates | defaults overlaid with the catalogue; source `catalogue <version>` | healthy, or degraded with "catalogue ids ignored" |
| bytes that fail validation | defaults | degraded, "query catalogue refused" |
| `module.ErrNoArtefact` (none installed) | defaults | healthy |
| any other error (verification failed, not enrolled, no source wired) | defaults | degraded, "query catalogue refused" |
| Runtime without the capability | defaults | degraded, "query catalogue refused" |

The module asks on every command and every schedule tick, and parses again
only when the version or the SHA-256 of the bytes changes. When the
artefact version the control plane published differs from the document's
`version`, both appear in the source.

## 5. Policy section `collect`

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `enabled` | `true` | bool | Off: module reports `disabled`, both commands are rejected, no schedules |
| `scheduled` | `true` | bool | Off: catalogue schedules do not run (on-demand still works) |
| `bundle_keep` | `5` | 1..50 | Bundles kept on disk, oldest pruned first |
| `bundle_max_mb` | `50` | 1..200 | Cap on one bundle (each section gets an equal share) |
| `bundle_total_mb` | `200` | 1..2048, ≥ `bundle_max_mb` | Cap on all bundles together |
| `max_events_per_run` | `500` | 1..5000 | Scheduled diff events per query run |

Unknown keys refuse the section; the previous policy stays in force.

## 6. Process execution

Every process is one of a fixed set of invocations registered at package
initialisation (`runner.go`): binary from a per-OS absolute-path allow-list,
argument vector a compile-time constant, minimal environment, timeout and
output cap. The registry is sealed on first use and the runner refuses any
invocation not byte-identical to a registered one. Tests assert this for
every id (`TestNoParameterPassthrough`, `TestExecIsConfinedToRunner`).
Windows uses fixed PowerShell pipelines ending in `ConvertTo-Json` (the
same pattern as `internal/collect`) and two fixed `wevtutil qe` queries;
Linux reads `/proc`, `/sys`, `/etc`, `/var` and runs only
`systemctl list-units …` and `rpm -qa --qf …`; macOS runs `ps`, `lsof`,
`who`, `launchctl list`, `dscl`, `kextstat -l` and
`system_profiler SPUSBDataType -json`.
