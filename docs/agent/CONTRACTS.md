# Agent contracts reference

Version: event schema 2.1.0 · proto `securityiq.agent.v1`

This file lists what the code enforces. If it disagrees with the code, the
code wins and this file is the bug.

## Modules

| Name | Lane | Purpose | Handles commands |
| --- | --- | --- | --- |
| `inventory` | prevent | Hardware, software, users, services; replaces osquery/Fleet snapshot queries | — |
| `telemetry` | windows / linux / macos | Streamed process, file, network, registry, logon events; FIM | none yet (`RUN_APPROVED_QUERY`, `COLLECT_ARTEFACT` unclaimed) |
| `respond` | windows / linux / macos | Kill, block, quarantine, isolate, and their reversals | `TERMINATE_PROCESS`, `BLOCK_PROCESS`, `UNBLOCK_PROCESS`, `QUARANTINE_FILE`, `RESTORE_FILE`, `BLOCK_HASH`, `UNBLOCK_HASH`, `ISOLATE_ENDPOINT`, `RELEASE_ISOLATION` |
| `prevent` | prevent | On-access and scheduled scanning, YARA, ransomware canaries | `SCAN_PATH` |
| `patch` | patch | OS and third-party patching with maintenance windows | `INSTALL_PATCHES` |
| `software` | patch | Approved software install and uninstall from the signed package catalogue | `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE` |
| `posture` | core | Existing rule-bundle evaluation from `internal/collect` + `internal/rules`; emits `policy_drift` on pass/fail flips | — |
| `agent` | core | The agent itself (session control) | `REFRESH_POLICY` |

Each command type has exactly one owning module; the registry refuses a second.

A module may also implement `module.EventObserver` to receive other modules'
validated events of chosen types (no lane imports another). `prevent`
observes `file_create`, `file_modify`, `file_rename`, `file_delete` and
`fim_change` for on-access scanning and ransomware heuristics. Observers
never see their own events; a panicking observer is marked failed.

## Event types

| Type | Required payload | Typical module |
| --- | --- | --- |
| `process_start`, `process_exit`, `image_load` | `process` | telemetry |
| `file_create`, `file_modify`, `file_delete`, `file_rename`, `fim_change` | `file.file_path` | telemetry |
| `network_connect`, `network_listen`, `dns_query` | `network` | telemetry |
| `registry_set`, `registry_delete` | `registry.registry_key` | telemetry (Windows) |
| `logon`, `logoff` | — | telemetry |
| `device_connect`, `device_blocked` | — | policy / device control |
| `detection` | `rule` recommended | telemetry, prevent |
| `scan_result` | `file` recommended | prevent |
| `response_action` | `command_id` | respond |
| `patch_status` | — | patch |
| `policy_drift` | — | posture |
| `inventory_change` | — (`raw_event.table`, `change`, `key` by convention) | inventory |
| `agent_health`, `agent_tamper` | — | core |

The runtime redacts secret-looking command-line arguments (`TOKEN=…`,
`--password …` and similar) in `process.command_line` and in `raw_event`
fields named like a command line, before validation. Posture snapshots are
redacted the same way.

Every event needs `event_key` (use `events.NewID`), `event_type`, `severity`,
`occurred_at`, `device_id` and `module`. Hashes are lowercase hex SHA-256.
MITRE techniques look like `T1059` or `T1059.001`.

## Command rules

- Signed with Ed25519 by the control-plane command key over
  `Command.SigningBytes()`, a length-prefixed encoding (not JSON) defined in
  `docs/agent/WIRE.md`.
- `BLOCK_HASH` and `BLOCK_PROCESS` take an optional `expiresAt` (Unix
  seconds); the block lifts itself then (decision 1).
- A long-running command may return `accepted` and report its final status
  later through `Runtime.CompleteCommand` (decision 3).
- Lifetime at most 15 minutes; issued no more than 2 minutes in the future.
- Bound to one `device_id`; executed at most once (durable replay check).
- Response actions and reversals need `approval_ref` (the decision-gate
  evaluation id). `RUN_APPROVED_QUERY`, `SCAN_PATH` and `REFRESH_POLICY` do not.
- Parameters must be declared in the spec; undeclared parameters are rejected.
- Queries, artefacts and patches are referenced by catalogue id, never by
  SQL, path globs or URLs sent in the command.

## Policy sections

Policy is one signed document; each module reads only its own section, keyed
by module name. Lanes add their section schema here when they implement it.

| Section | Owner | Schema |
| --- | --- | --- |
| `posture` | core | `{"interval_minutes": 60}` (minimum 5) |
| `telemetry` | windows lane | _to be defined_ |
| `respond` | windows lane | _to be defined_ |
| `prevent` | prevent lane | _to be defined_ |
| `patch` | patch lane | _to be defined_ |
