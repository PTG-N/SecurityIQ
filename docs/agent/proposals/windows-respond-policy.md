# Proposal: `respond` policy section (windows lane)

**Status (core round 6, 9 Dec 2026):** APPLIED. The schema is in CONTRACTS.md (`respond`), checked against `respond/policy.go` (`hash_max_bytes` range is 1 B–4 GiB). Block-list enforcement was approved as decision 1. Still open: the isolation re-apply at start (implemented, and tested on Linux) is a rule 7 exception that has **no written architect decision** in `docs/agent/decisions/` yet.

Code: `agent/securityiq-agent/internal/modules/respond/policy.go` (`ParseConfig`)

## Schema

```json
{
  "allow_hosts": ["securityiq-cp.example.internal", "10.20.0.0/16", "10.1.1.5"],
  "enforce_blocklist": false,
  "quarantine_max_bytes": 536870912,
  "hash_max_bytes": 268435456,
  "isolation": {"allow_dns": true, "allow_dhcp": true, "allow_agent": false,
                "allow_hosts_any_process": false, "dns_dhcp_any_process": false}
}
```

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `allow_hosts` | string[] | `[]` | At most 64 entries; each an IP, a CIDR prefix (not `/0`) or a DNS host name. Host names are resolved when `ISOLATE_ENDPOINT` runs. |
| `enforce_blocklist` | bool | `false` | User-mode enforcement of `BLOCK_PROCESS` / `BLOCK_HASH` (see below). Off by default until the architect decides. |
| `quarantine_max_bytes` | int | 512 MiB | 1 B – 8 GiB; larger files are refused |
| `hash_max_bytes` | int | 256 MiB | Process images larger than this are not hashed for `BLOCK_HASH` |
| `isolation.allow_dns` | bool | `true` | Permit outbound DNS (UDP/TCP 53) during isolation: to the host's configured resolvers only (WFP), to any server (netsh fallback) |
| `isolation.allow_dhcp` | bool | `true` | Permit DHCPv4 (68↔67) and DHCPv6 (546↔547) during isolation |
| `isolation.allow_agent` | bool | `false` | Round 5 (SR2-03): permit outbound TCP from the agent's executable running as SYSTEM to the control plane's current addresses on its port only (WFP only; app id AND user AND address AND port). Needs the Runtime capability in `windows-control-plane-endpoint.md`; without it no permit is added. Before round 5 it reached any address and defaulted to true |

| `isolation.allow_hosts_any_process` | bool | `false` | Round 5 (SR2-04). `false`: the allow hosts are reachable by the agent only, outbound only (WFP: agent image AND SYSTEM; Linux: sockets of the agent's uid, replies in). `true`: every process, both directions (pre-round-5). Set it when an allow host is a VPN gateway or an IR host that connects in |
| `isolation.dns_dhcp_any_process` | bool | `false` | Round 5 (SR2-04). `false`: DNS to the resolvers only from SYSTEM and NETWORK SERVICE (Dnscache) on Windows, root and `systemd-resolve` on Linux; DHCP only from SYSTEM, LOCAL SERVICE and NETWORK SERVICE on Windows (Linux DHCP needs root anyway). `true`: every process (escape hatch if a VM shows a DNS or DHCP client under another account) |

### What stays open while isolated (round 5, SR2-04)

| Channel | Who can use it (defaults) | Residual risk |
| --- | --- | --- |
| Loopback | everyone | none off-host |
| Allow hosts | the agent only, outbound | none for other processes; an allow host on a shared front end (CDN, Front Door, shared App Gateway IPs) is reachable by the agent only. Prefer IP literals in `allow_hosts`; names are resolved through ordinary DNS at isolation time, so a DNS spoof at that moment can widen the list |
| Agent permit (`allow_agent`, off by default) | agent image as SYSTEM, control-plane addresses and port only | see `windows-control-plane-endpoint.md` |
| DNS to the configured resolvers | DNS client service and SYSTEM (Windows), root and systemd-resolved (Linux) | **Residual:** any process can still ask the DNS client service (or the 127.0.0.53 stub) to resolve a name, and a recursive resolver forwards it to the attacker's authoritative server: a slow DNS tunnel through the system resolver. Raw tunnels that open their own port-53 socket (iodine, dnscat2 direct mode) are blocked. For a high-confidence incident set `allow_dns: false` |
| DHCP (UDP 68→67 / 546→547) | DHCP client service, SYSTEM (Windows); root (Linux) | none at user level |
| ICMPv6 neighbour discovery | everyone | link-local only |

The netsh fallback (used only when WFP fails, reported as degraded) cannot
match on identity: there, allow hosts, DNS and DHCP stay open to every
process.

`isolation` (round 4) applies at the next `ISOLATE_ENDPOINT`. The options in
force when the command ran are stored in the isolation intent record and
re-used when the isolation is re-applied at start-up, so a reboot never
loosens an isolation before the policy arrives. Linux honours `allow_dns`,
`allow_dhcp` and the two `*_any_process` switches (round 5); macOS ignores
the object. Intent records written by older agents lack the two switches and
re-apply with the strict default. **Core lane:** please add the three keys to the `respond`
section in `CONTRACTS.md`.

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
- **Links and junctions (security review SR-03, round 4):** quarantine and
  restore never follow a symbolic link, junction or other reparse point in
  ANY component of the path. Unix: every component is opened with
  `openat(O_NOFOLLOW)` from `/`, and the file is read, created
  (`O_CREAT|O_EXCL|O_NOFOLLOW`) and unlinked only relative to the held
  folder descriptor (`quarantine_unix.go`). Windows: handles opened with
  `FILE_FLAG_OPEN_REPARSE_POINT`, reparse points refused, the folder held
  without `FILE_SHARE_DELETE`, and each handle's
  `GetFinalPathNameByHandleW` must equal the canonical path — on restore
  this is checked on the new, empty file before any byte is written; the
  file is moved and deleted by handle (`quarantine_windows.go`).
- Quarantine records the original folder's identity (dev:inode or volume
  serial:file index) and the owner (Unix uid/gid; Windows owner + DACL as
  SDDL). Restore refuses if the folder no longer exists (it never creates
  folders) or was replaced, re-applies the `QUARANTINE_FILE` path checks,
  and restores the original owner and permissions: Unix mode without
  set-uid/set-gid/sticky bits; Windows owner and DACL with
  `SeRestorePrivilege`. Records from older agents (no SDDL) get the
  folder's inherited permissions.
- **Local paths only (SR-04):** `QUARANTINE_FILE` and `RESTORE_FILE` refuse
  UNC and device paths (`\\server\share`, `//server/share`, `\\?\…`,
  `\\.\…`), drive-relative paths, `..`, alternate data streams, DOS device
  names and, on Windows, any drive that is not a local fixed or removable
  volume (mapped network and SUBST drives). Same rules for telemetry
  `fim.paths`. TEMPORARY local helper (`internal/sensors/etw/localpath*.go`)
  until the core lane's shared validator (`pathsafe.LocalAbs`) lands.
- **Protected paths (SR-18):** the Windows check canonicalises first
  (GetFullPathNameW, 8.3 names expanded) and compares whole path
  components case-insensitively; quarantine re-runs it on the handle's
  verified final path.
- A corrupt block-list file is never overwritten: block/unblock commands
  fail and health is `degraded` until it is repaired.

## Windows isolation mechanism (round 2: WFP)

Primary: **Windows Filtering Platform** through `fwpuclnt.dll` (user-mode
API, no driver; rule 5 respected). Code: `respond/wfp_plan.go` (which
filters), `wfp_firewall.go` (apply/verify/repair/release, tested with a fake
engine on every OS), `wfp_windows.go` (the syscalls, 64-bit only).

- One provider `{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B}` and one sublayer
  `{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6C}`, weight 0xFFFF. Across
  sublayers WFP lets a block win over a soft permit, so the host's own
  firewall allow rules can no longer open a hole (the netsh limitation is
  gone).
- At `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6`: block-all
  at weight 0; permits at higher weights for loopback (15), DHCP/DHCPv6
  and IPv6 neighbour discovery (14), DNS **to the host's configured
  resolvers only** (13, outbound, UDP or TCP 53; read with
  GetAdaptersAddresses at isolation time), `allow_hosts` in both
  directions (12), and the agent's own executable (11, outbound TCP only,
  connect layers only). With no resolvers found, DNS reaches the allow
  hosts only — never "port 53 to anywhere". DNS and DHCP permits follow
  `isolation.allow_dns` / `allow_dhcp`; neighbour discovery is always on
  (without it no IPv6 allow host is reachable).
- **Agent permit (round 4):** condition `FWPM_CONDITION_ALE_APP_ID` equal to
  the id from `FwpmGetAppIdFromFileName0(os.Executable())` (the NT device
  path, e.g. `\device\harddiskvolume3\program files\securityiq\agent.exe`),
  plus protocol TCP. It keeps the control-plane session alive if the
  control plane's address changes. If the id cannot be obtained, the
  permit is left out (stricter, never looser) and the record's
  `agent_app` is empty. Risk accepted with it: code running *as* the
  agent executable can reach any TCP address; replacing that file needs
  administrator rights, which could remove the filters anyway.
- The structures passed to fwpuclnt.dll live in
  `internal/sensors/etw/wfp` (OS-neutral): sizes and offsets are tested
  on every runner against the SDK values for x64/ARM64 and asserted at
  compile time for amd64 and arm64.
- **Health:** `respond` reports `isolation: WFP active, N persistent
  filters` (healthy) while isolated through WFP, and `isolation: netsh
  fallback active …` (degraded) on the fallback.
- No blanket "established" permit: WFP re-authorises existing flows on a
  policy change, so an open C2 connection is cut (matches Linux, proposal
  `linux-telemetry-respond.md` item 4). To be confirmed on the VM.
- **Persistence decision:** all objects are added outside a dynamic
  session with the PERSISTENT flag. Isolation therefore survives an agent
  crash, a service stop and a reboot (an attacker cannot reboot out of
  it). The filter keys are written to `<StateDir>/isolation-wfp.json`
  *before* the transaction commits; `RELEASE_ISOLATION` deletes exactly
  those keys (and the sublayer/provider if unused) and nothing else.
- Every change is one WFP transaction: a failure leaves no partial state;
  a failed re-isolation keeps the previous isolation.
- **Fallback:** if any WFP step fails (or on 32-bit Windows) the netsh
  mechanism below is used and module health is `degraded`.

### Re-apply at start (needs the architect's sign-off on rule 7)

The neutral module writes `<StateDir>/isolation-intent.json` (resolved
allow prefixes + command id) after a successful `ISOLATE_ENDPOINT`. On
`Start`, if it exists, the module calls `Isolate` again with exactly that
allow list. On Windows this verifies every recorded WFP filter by key and
re-adds missing ones under the same keys; on Linux it re-creates the
nftables table that a reboot dropped. The outcome is a `response_action`
event with the ORIGINAL command id and `raw_event.trigger =
"isolation_reapply"`. A corrupt record is never guessed at: health goes
`degraded`. `RELEASE_ISOLATION` deletes the record only after release
succeeded. This is a device-state change outside a command handler;
the lane reads it as re-asserting an approved command's standing effect
and asks the architect to record that in `docs/agent/decisions/`.

### netsh fallback

`netsh.exe` from System32, fixed argument lists, no shell. All rules are
named `SecurityIQ-Isolation` (netsh has no group argument; the shared name
is the group), and release deletes exactly that name:

1. record each profile's state and default policy to `isolation.json`;
2. add allow rules: in/out to `allow_hosts`, out to DNS (53 UDP/TCP),
   DHCPv4 (68→67) and DHCPv6 (546→547);
3. turn every profile on, set `blockinbound,blockoutbound`
   (`blockinboundalways` is kept if it was set).

Any failure rolls back to the recorded state. Limitation (why it is only
the fallback): pre-existing outbound **allow** rules stay effective, and
DNS is allowed to any server.

## Quarantine store on Windows

Mode bits mean nothing on Windows. The store directory and each stored
file get a protected DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (plus the
agent's own account when it is not SYSTEM, e.g. a developer running the
tests). If it cannot be applied, `QUARANTINE_FILE` is refused and health
is `degraded`. A restored file's DACL is reset to inherit from its
folder; its original ACL is not recorded.

## Block-list enforcement (needs an architect decision)

Enforcement terminates a matching process *after* it starts, from the
process-start feed of the telemetry ETW sensor (or a 2-second Toolhelp32
poll when telemetry is not publishing; its baseline is taken when the
watch starts, so nothing started in between is missed). Pre-execution blocking needs a
file-system minifilter, which CLAUDE.md rule 5 puts out of scope.

CLAUDE.md rule 7 says device state is mutated only inside a command
handler. Enforcement kills happen later, outside `Execute`, as the standing
effect of an approved `BLOCK_*` command; each kill emits a
`response_action` event carrying that command's id and
`raw_event.trigger = "blocklist_enforcement"`. The lane reads this as
within rule 7's intent, but asks the architect to confirm it in
`docs/agent/decisions/`. Until then **`enforce_blocklist` defaults to
`false`**, and the off path is inert (tested): no process watch is
started, `BLOCK_*` does not list or terminate any process (not even the
sweep of already-running ones, although that sweep runs inside the
command handler), and the command result says "recorded; enforcement is
disabled by policy". `TERMINATE_PROCESS` is unaffected. Turning the flag
on starts the watch; turning it off stops it.

Options for the architect: (a) approve as is (standing effect of an
approved command); (b) approve only the in-handler sweep, never later
kills; (c) require pre-execution blocking (minifilter / ESF / LSM), which
needs rule 5 approval.

## response_action events

Every command emits exactly one `response_action` with `command_id` and
`response_status`: `blocked` (terminate, block), `quarantined`, `isolated`,
`allowed` (every reversal), or `failed` with `raw_event.error`. Quarantine
events carry `file` (path, hash, size) and `raw_event.quarantine_id`; the
command result's `output.quarantineId` is what `RESTORE_FILE` takes.
