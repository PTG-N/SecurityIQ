# Proposal: `telemetry` policy section (windows lane)

Status: proposed — for the core lane to fold into `docs/agent/CONTRACTS.md`
Code: `agent/securityiq-agent/internal/modules/telemetry/policy.go` (`ParseConfig`)

## Schema

Every field is optional. A missing or `null` section means the defaults
below. Unknown keys are ignored (older agents accept newer documents);
invalid values reject the whole section and the agent keeps its previous
telemetry policy.

```json
{
  "enabled": true,
  "event_types": ["process_start", "process_exit", "network_connect", "dns_query",
                  "file_create", "file_delete", "file_rename", "fim_change"],
  "exclude_process_names": ["backupagent.exe"],
  "hash_processes": true,
  "poll_interval_seconds": 2,
  "fim": {
    "paths": ["C:\\Windows\\System32\\drivers\\etc", "/etc/ssh"],
    "interval_seconds": 300,
    "max_files": 20000,
    "hash_max_bytes": 33554432
  },
  "rate_limit": {
    "events_per_second": 200,
    "burst": 1000,
    "per_type_per_second": {"image_load": 50, "file_create": 50}
  }
}
```

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | `false` stops the sensor and FIM; health `disabled` |
| `event_types` | string[] | as above | Only `process_start`, `process_exit`, `image_load`, `file_create`, `file_modify`, `file_delete`, `file_rename`, `fim_change`, `network_connect`, `network_listen`, `dns_query`, `registry_set`, `registry_delete`, `logon`, `logoff`. Other types are rejected. |
| `exclude_process_names` | string[] | `[]` | Bare executable names, case-insensitive; events from those processes are dropped |
| `hash_processes` | bool | `true` | Fill `process_sha256` on `process_start` (cached by path, size, mtime) |
| `poll_interval_seconds` | int | `2` | 1–300; polling fallback period |
| `fim.paths` | string[] | `[]` | Absolute paths (native, `C:\…` or UNC), no `..`; FIM runs only if non-empty and `fim_change` is selected |
| `fim.interval_seconds` | int | `300` | 10–86400 |
| `fim.max_files` | int | `20000` | 1–200000; beyond it health is `degraded` and deletions are not reported |
| `fim.hash_max_bytes` | int | 32 MiB | 0–1 GiB; larger files are compared by size/mtime/mode only |
| `rate_limit.events_per_second` | int | `200` | 1–5000; token bucket over all events |
| `rate_limit.burst` | int | `1000` | 1–50000; raised to at least `events_per_second` |
| `rate_limit.per_type_per_second` | map | `image_load: 50, file_create: 50` | Per-type cap, checked before the global bucket |

## Behaviour the server should know

- Events over the rate limit, or optional events shed when the resource
  governor denies budget, are dropped and counted; health is `degraded` for
  one minute after any loss, with the counts in `detail`.
  `process_start`, `process_exit` and `fim_change` are never shed for budget.
- On Windows without administrator rights (no ETW session) the sensor polls
  the process list and reports `degraded`: process start/exit only, and
  processes shorter than the poll interval are missed.
- FIM's first scan of a new path set only builds the baseline (persisted in
  the module state directory); `fim_change` carries `raw_event.change` =
  `created | modified | deleted` plus old/new size, mode, mtime and hash.

## Windows coverage today

| Event type | Source | Notes |
| --- | --- | --- |
| `process_start` / `process_exit` | Kernel-Process 1/2 | command line, user and SHA-256 added when budget allows |
| `image_load` | Kernel-Process 5 | opt-in (volume) |
| `network_connect` | Kernel-Network 12/15/28/31 | TCP connect (outbound) and accept (inbound) |
| `dns_query` | DNS-Client 3008 | |
| `file_create` / `file_delete` / `file_rename` | Kernel-File 30/26/27 | rename carries the new path only (TODO: old path) |
| `registry_set` / `registry_delete` | Kernel-Registry 5/6/3 | opt-in; key may be relative (TODO: KeyObject tracking) |
| `fim_change` | portable poller | all OSes |
| `file_modify` | — | TODO: needs path-scoped Kernel-File write filtering to stay in budget |
| `network_listen` | — | TODO: GetExtendedTcpTable diff |
| `logon` / `logoff` | — | TODO: Security log subscription (EvtSubscribe) |

## Related requests to the core lane

1. Add the modules to `laneModules()` in `cmd/agent/modules.go`: `telemetry.New()` and
   `respond.New()` (packages `internal/modules/telemetry`,
   `internal/modules/respond`). Both report `unsupported` on an OS whose
   lane has not landed its platform file.
2. `CONTRACTS.md` lists `RUN_APPROVED_QUERY` and `COLLECT_ARTEFACT` under
   `telemetry`. The module does not claim them yet (no approved query or
   artefact catalogue exists), so the registry answers `unsupported`.
   Please either keep that row marked "planned" or move them.
