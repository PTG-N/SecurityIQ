# Proposal: `respond` policy section (windows lane)

Status: proposed — for the core lane to fold into `docs/agent/CONTRACTS.md`
Code: `agent/securityiq-agent/internal/modules/respond/policy.go` (`ParseConfig`)

## Schema

```json
{
  "allow_hosts": ["securityiq-cp.example.internal", "10.20.0.0/16", "10.1.1.5"],
  "enforce_blocklist": true,
  "quarantine_max_bytes": 536870912,
  "hash_max_bytes": 268435456
}
```

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `allow_hosts` | string[] | `[]` | At most 64 entries; each an IP, a CIDR prefix (not `/0`) or a DNS host name. Host names are resolved when `ISOLATE_ENDPOINT` runs. |
| `enforce_blocklist` | bool | `true` | User-mode enforcement of `BLOCK_PROCESS` / `BLOCK_HASH` (see below) |
| `quarantine_max_bytes` | int | 512 MiB | 1 B – 8 GiB; larger files are refused |
| `hash_max_bytes` | int | 256 MiB | Process images larger than this are not hashed for `BLOCK_HASH` |

Missing or `null` means the defaults. Invalid values reject the section and
the previous respond policy stays.

## Fail-closed rules

- `ISOLATE_ENDPOINT` is refused when `allow_hosts` is empty, or when any
  host name fails to resolve: an isolated device must always be able to
  reach its control plane, or it could only be released by hand.
- Isolation is refused if the current firewall configuration cannot be read
  and recorded, because release could not restore it.
- `TERMINATE_PROCESS`, block-list sweeps and enforcement refuse PID ≤ 4, the
  agent's own PID and protected names (`csrss.exe`, `smss.exe`,
  `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`, `svchost.exe`,
  `System`, `Registry`, `LsaIso.exe`, `Memory Compression`). The image name
  is re-verified on the same handle that terminates.
- `BLOCK_PROCESS` refuses protected names and the agent's own image name.
- `QUARANTINE_FILE` refuses symlinks, directories, files in the agent state
  directory, the agent executable, protected images and boot-critical files
  under `%SystemRoot%`, and WinSxS. With `sha256` given, a mismatching file is
  put back and the command fails.
- `RESTORE_FILE` refuses to overwrite an existing file and refuses a stored
  file whose hash no longer matches its record.
- A corrupt block-list file is never overwritten: block/unblock commands
  fail and health is `degraded` until it is repaired.

## Windows isolation mechanism

`netsh.exe` from System32, fixed argument lists, no shell. All rules are
named `SecurityIQ-Isolation` (netsh has no group argument; the shared name
is the group), and release deletes exactly that name:

1. record each profile's state and default policy to `isolation.json`;
2. add allow rules: in/out to `allow_hosts`, out to DNS (53 UDP/TCP),
   DHCPv4 (68→67) and DHCPv6 (546→547);
3. turn every profile on, set `blockinbound,blockoutbound`
   (`blockinboundalways` is kept if it was set).

Any failure rolls back to the recorded state. Known limitation:
pre-existing outbound **allow** rules on the host stay effective. Full
isolation needs Windows Filtering Platform filters through `fwpuclnt.dll`
(user mode, no driver) — the planned next step.

## Block-list enforcement (needs an architect decision)

Enforcement terminates a matching process *after* it starts, from the
process-start feed of the telemetry ETW sensor (or a 2-second Toolhelp32
poll when telemetry is not publishing). Pre-execution blocking needs a
file-system minifilter, which CLAUDE.md rule 5 puts out of scope.

CLAUDE.md rule 7 says device state is mutated only inside a command
handler. Enforcement kills happen later, outside `Execute`, as the standing
effect of an approved `BLOCK_*` command; each kill emits a
`response_action` event carrying that command's id and
`raw_event.trigger = "blocklist_enforcement"`. The lane reads this as
within rule 7's intent, but asks the architect to confirm it in
`docs/agent/decisions/`. Until then, `"enforce_blocklist": false` in the
policy turns enforcement (and the sweep of already-running processes) off
while still recording block entries.

## response_action events

Every command emits exactly one `response_action` with `command_id` and
`response_status`: `blocked` (terminate, block), `quarantined`, `isolated`,
`allowed` (every reversal), or `failed` with `raw_event.error`. Quarantine
events carry `file` (path, hash, size) and `raw_event.quarantine_id`; the
command result's `output.quarantineId` is what `RESTORE_FILE` takes.
