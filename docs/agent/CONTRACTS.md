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

## Optional Runtime capabilities

A module type-asserts its `module.Runtime` for these; each fails closed
(returns an error) when the agent has no backing service.

| Interface | Method | Used by | Backed by |
| --- | --- | --- | --- |
| `module.SoftwarePackages` | `FetchSoftwarePackage(ctx, softwareId)` | `software` | `agentrt.Host.Packages` → signed manifest + streamed package (WIRE.md "Software packages") |
| `module.ArtefactUploads` | `UploadArtefact(ctx, commandID, r io.ReaderAt, size, sha256) (ref, error)` | `collect` | `agentrt.Host.Uploads` → chunked upload (WIRE.md "Artefact upload") |
| `module.VerifiedArtefacts` | `ReadVerifiedArtefact(kind) (data []byte, version string, err error)` | `collect` (query catalogue), `prevent` (YARA and hash sets), `patch` (catalogue) — adoption is up to each lane | `agentrt.Host.Artefacts` → `agent.ReadVerifiedArtifact`: `<kind>/current` must equal a `<kind>/<version>` whose `.sig` verifies with the stored command key, on every call |

`ReadVerifiedArtefact` serves only `module.ReadableArtefactKinds`:
`ARTIFACT_KIND_RULE_BUNDLE`, `_YARA_SET`, `_PATCH_CATALOGUE`,
`_QUERY_CATALOGUE` and `_HASH_SET` (new, proto value 8). Agent binaries and
software packages are refused. `module.ErrNoArtefact` means nothing of that
kind is installed (use built-in defaults); any other error means an
artefact exists but did not verify, and the module must refuse it, never
read the file itself. Modules never get the command key.
`moduletest.Runtime.Artefacts` serves fake artefacts in unit tests.

`UploadArtefact` hashes `r` once and refuses a size or SHA-256 mismatch
before sending anything; it then sends 4 MiB chunks from the server's
`next`, retrying 5xx and network errors with backoff, never 4xx; a 409 is a
hard failure (`agent.ErrUploadConflict`). One upload per command id at a
time; it waits until the command's results have reached the server. Memory
use is one chunk whatever the size.

## Agent configuration keys

| Key (`config.json`) | Default | Meaning |
| --- | --- | --- |
| `max_software_package_bytes` | 2 GB | Largest `INSTALL_SOFTWARE` package (streamed to disk) |
| `max_artefact_upload_bytes` | 200 MiB | Largest artefact bundle `UploadArtefact` accepts; larger is refused before sending |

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

## Policy keys added by decisions 1–4

### `respond`

| Key | Default | Meaning |
| --- | --- | --- |
| `enforce_blocklist` | `false` | Decision 1. When true for the device's group, new processes matching a `BLOCK_PROCESS`/`BLOCK_HASH` entry are terminated (and running ones swept when an entry is added). When false, BLOCK_* only records and reports the entry. Protected system processes, PIDs 0–4 and the agent itself are never killed. |

(`allow_hosts`, `quarantine_max_bytes`, `hash_max_bytes` are unchanged; see
`windows-respond-policy.md`.)

Command parameter (already in the catalogue): `expiresAt` on `BLOCK_HASH` /
`BLOCK_PROCESS`. Expired entries stop matching at once, are removed from
`blocklist.json` within 15 seconds (and at start-up), and each lift emits a
`response_action` event (`response_status: allowed`,
`raw_event.trigger: "block_expired"`, `command_id` of the BLOCK command).

### `prevent.canaries`

| Key | Default | Meaning |
| --- | --- | --- |
| `canaries.enabled` | `true` | Decision 2. Off removes the agent's canaries and canary folders. |
| `canaries.extra_roots` | none | Up to 32 absolute volume roots; one agent-owned folder is created in each (`<root>\$SecurityIQ-Canary` on Windows, `<root>/.securityiq-canary` elsewhere). |
| `canaries.check_interval` | `30s` | Unchanged; ≥ 5s. |
| `canaries.dirs` | — | **Removed.** Canaries are no longer placed in user folders; a non-empty list refuses the policy. |
| `canaries.deploy` | — | **Deprecated, ignored.** Accepted so older documents still apply. |

Default folders: `X:\$SecurityIQ-Canary\` on every Windows fixed drive
(hidden + system attributes), `/var/lib/securityiq/canary` on Linux and
macOS. Each folder has an owner marker `.securityiq-canary-owner`; a
non-empty folder without it is never used.

### `inventory`

No new key. A synthetic table `agent_canary_folders` (key `path`) is always
diffed and its rows are reported on first sight, so canary folders are
visible as agent data (`user_data: "false"`).

### `patch`, `software`

No new key. `INSTALL_PATCHES`, `INSTALL_SOFTWARE` and `UNINSTALL_SOFTWARE`
return `accepted` and complete later through `CompleteCommand` (decision 3).
`software.deny` also refuses `INSTALL_SOFTWARE` of a denied product.
