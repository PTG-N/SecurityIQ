# Linux lane: proposals for the neutral telemetry/respond code and CLAUDE.md

**Status (core round 6, 9 Dec 2026):** Item 1 ACCEPTED, NOT APPLIED: the Linux sources live in `internal/sensors/linux/`, but the ownership table is in the root `CLAUDE.md`, which the core lane session may not edit; the architect should change the linux row from `internal/sensors/ebpf/` to `internal/sensors/linux/`. Item 2: the Linux FIM behaviour is APPLIED to CONTRACTS.md (`telemetry`); the optional `SensorStatus.RealtimeFIM` is REJECTED (the two sources never emit the same type, so nothing is duplicated). Item 3: APPLIED in core round 4. Item 4: APPLIED as contract text (CONTRACTS.md `respond`, "no blanket established allow" on every OS). Item 5: informational, no change. Item 6 (linux round 2): the logon outcome convention is APPLIED (CONTRACTS.md "Event types": `logon` with `raw_event.outcome` = `success` | `failure`); the per-source table is summarised in STATUS.md; `file_modify` in the default `event_types` is ACCEPTED for the windows lane (`telemetry/policy.go` `DefaultConfig`, not core) and not yet done. Item 7: ACCEPTED for the windows lane (`Responder.Isolate` returning `closed_flows` / `flow_cut_error` for the `response_action` event is a change to the neutral respond code); STATUS.md records that Linux isolation cuts pre-existing TCP flows with SOCK_DESTROY. Item 8: SR-04 is covered by the shared validator `pathsafe.LocalAbs` (core round 6); `fim.paths` already rejects `\\` and `//` through the windows lane's interim `etw.CheckLocalAbs`, which should call `pathsafe.LocalAbs` (windows lane follow-up). SR-03 helpers: nothing for core.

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

---

# Round 2 (10 Dec 2026)

Linux lane round 2 closed the user-mode telemetry and respond gaps in its
own files (`internal/sensors/linux/`, `*_linux.go`). VM steps are in
`linux-test-guide.md`. The items below need another owner.

## 6. What the Linux sensor now emits, per source (core: CONTRACTS.md, STATUS.md)

| Events | Source | Notes |
| --- | --- | --- |
| `process_start`, `process_exit` | netlink proc connector; `/proc` polling without CAP_NET_ADMIN | Fork events give the parent of processes that exit before `/proc` can be read (`raw_event.enrichment` = partial). Datagrams not sent by the kernel are dropped and keep health degraded. ENOBUFS resyncs from `/proc` and degrades health for 5 min. |
| `network_connect`, `network_listen` | `NETLINK_SOCK_DIAG` snapshot diff, TCP/UDP, v4/v6; `/proc/net` per table where inet_diag cannot dump it | Owner pid from `/proc/*/fd` (budget-checked). Flows shorter than the poll interval (10 s) are missed. `raw_event.sensor` = `sock_diag` or `proc_net`. |
| `dns_query` | systemd-resolved query monitor (varlink, root-only socket, systemd 252+) | Ubuntu 24.04 yes; Ubuntu 22.04 (systemd 249) and RHEL 9 (resolved off by default) no: the DNS part reports `disabled`. No process attribution. Queries that bypass resolved are not seen. No packet capture, no raw sockets. |
| `logon`, `logoff` | wtmp; utmp names sessions open at start-up; utmp snapshot diff where wtmp is absent | |
| `logon` with `raw_event.outcome = "failure"`, severity low | btmp (sshd, login) | su/sudo/polkit failures are only in syslog or the journal and are **not** read: the journal is binary and usually compressed (zstd/lz4/xz), which the standard library cannot read, and free-text auth logs are not parsed. |
| `file_create`, `file_modify`, `file_rename` (old path), `file_delete` | inotify on `fim.paths` | Writes without close reported after 2 s quiet. `IN_Q_OVERFLOW` triggers a rescan against a size/mtime/inode index (100k files cap), `raw_event.trigger = overflow_rescan`. 8192-watch cap. |

Proposal: add the logon-failure convention to CONTRACTS.md "Event types":
"`logon` with `raw_event.outcome` = `success` | `failure`". Windows 4625
could use the same. Also add `file_modify` to the telemetry default
`event_types` (windows lane, `policy.go`): Linux and Windows both emit it,
but the default list leaves it out.

## 7. Isolation: closed pre-existing flows, DNS to resolvers only (windows lane: `Responder` doc; core: STATUS.md)

`Firewall.Isolate` now:

1. loads the table; DNS is allowed only to the resolvers in
   `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf` (never port 53
   to any address), matching the Windows WFP plan;
2. closes every TCP connection the table no longer allows with
   `SOCK_DESTROY` (inet_diag). The program sees ECONNABORTED at once.

Every packet of a non-allowed flow was already dropped (no blanket
`ct state established` accept), so step 2 changes only how fast an
implant notices. Conntrack entries are not flushed: `nft` has no command
for it, `conntrack(8)` is another binary we do not run, and no rule
accepts them. `reject with tcp reset` in the output chain was tried and
does not work: the kernel does not deliver the generated reset to the
local socket.

Limitation: `SOCK_DESTROY` needs `CONFIG_INET_DIAG_DESTROY`. Where it is
missing, old flows stall (blocked) until TCP times out.

Proposal (windows lane, neutral `respond`): let `Responder.Isolate` return
a small result (`closed_flows int`, `flow_cut_error string`) that the
module puts in the `response_action` event's `raw_event`. Today the Linux
responder has nowhere to report it except the `OnCut` callback.

## 8. Security review SR-03 / SR-04 on Linux (windows lane, prevent lane)

- SR-03: the Linux respond files have **no** quarantine or restore file
  operations; those are in the neutral `quarantine.go` (windows lane).
  Nothing to change on the Linux side. The Linux open helpers the review
  asks for (`openat2` with `RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH`) can live
  in `internal/sensors/linux` if the windows lane wants them: ask.
- SR-04: the Linux FIM watcher already rejects relative and unclean paths
  and ignores paths not starting with `/`. Round 2 adds: roots on network
  or FUSE filesystems (NFS, SMB/CIFS, FUSE, 9p, AFS, Ceph, Lustre, GPFS,
  …, by statfs magic) are refused and named in health; recursion does not
  descend into such a mount; changed files are hashed with
  `O_NOFOLLOW|O_NONBLOCK`. Proposal (windows lane, `policy.go`): reject
  `fim.paths` entries starting with `\\` or `//` in `ParseConfig`, for all
  OSes.
