# Linux lane: proposals for the neutral telemetry/respond code and CLAUDE.md

Status: proposed by the linux lane. Nothing here is implemented outside the
linux lane's own files; each item needs its owner (windows lane for the
neutral module code, core lane for CLAUDE.md / CONTRACTS.md).

## 1. Sensor folder name (core: CLAUDE.md)

CLAUDE.md gives the linux lane `internal/sensors/ebpf/`. The Linux sources
use no eBPF at all (rule 5: user mode first), so the code lives in
`internal/sensors/linux/` (package `linux`). Proposal: change the linux row
of the ownership table to `internal/sensors/linux/`. If an eBPF source is
approved later it can live in `internal/sensors/linux/ebpf/`.

## 2. Real-time FIM on Linux vs the portable baseline scanner (windows lane)

The neutral telemetry module owns `fim_change` through its portable,
interval-based scanner (`fim.interval_seconds`, default 300 s). On Linux the
sensor additionally watches `fim.paths` with inotify and emits **typed**
`file_create` / `file_modify` / `file_delete` / `file_rename` events in real
time (each subject to `event_types`). It never emits `fim_change`, so the two
do not duplicate.

Proposal:

- Document in `docs/agent/CONTRACTS.md` (telemetry policy section) that on
  Linux, `file_*` events cover `fim.paths` only (no system-wide file
  telemetry without fanotify/eBPF), recursively, capped at 8192 inotify
  watches; over the cap the sensor reports degraded.
- Optional: add `SensorStatus.RealtimeFIM bool` so the scanner can lengthen
  its interval when the platform already watches the same paths.

## 3. Isolation must survive an agent restart and a reboot (windows lane)

**Status (core round 4, 9 Dec 2026): implemented.** The neutral module
(`isolation_state.go`, windows lane) persists the intent and re-applies it at
`Start` on every OS; the Linux responder's `Isolate` atomically replaces the
table, so a reboot re-loads the recorded allow list.
`TestLinuxIsolationSurvivesReboot` and
`TestLinuxIsolationReapplyFailureKeepsIntent` (`respond_linux_test.go`) run
the real Linux responder with a recording `nft`. The rule 7 exception is
documented in `windows-respond-policy.md`. Remaining window: boot until the
agent service starts (release lane: start the unit early, without
`After=network-online.target`).

nftables rules are not persistent: a reboot drops the
`inet securityiq_isolation` table, and an attacker with root can reboot to
escape isolation. Proposal for the neutral respond module:

- On successful `ISOLATE_ENDPOINT`, persist `{isolated: true, allow:
  [prefixes], command_id}` under `rt.StateDir()`.
- On `Start`, if that state says isolated, call `Responder.Isolate` again
  with the stored prefixes (re-applying is idempotent on Linux) and emit a
  `response_action` event referencing the original command id.
- `RELEASE_ISOLATION` deletes the state only after `ReleaseIsolation`
  succeeds.

This is a device-state mutation outside a command handler (rule 7), so it
needs the architect's sign-off as a documented exception: "re-assert a
previously commanded isolation".

## 4. Isolation semantics: no blanket "established" (all OS lanes)

The Linux ruleset accepts established/related traffic only for the allowed
flows (allow-listed prefixes, DNS replies, DHCP), not globally. A blanket
`ct state established accept` would keep an attacker's already-open C2
connection alive through isolation. Suggest the Windows (WFP) and macOS
(pf) implementations match, and that the `Responder.Isolate` doc says so.

## 5. Names the Linux responder matches (windows lane, informational)

`Terminate(pid, name)` matches `name` against the executable base name
(`/proc/<pid>/exe`) **or** `comm` (15-byte truncated). `ProcInfo.Name` from
`Processes`/`Watch` is the executable base name, falling back to `comm`.
Kernel threads are never listed or killed. On kernels without `pidfd_open`
(RHEL 8, 4.18) the kill falls back to `kill(2)` guarded by the process start
time read before and after the identity check.
