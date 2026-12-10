# Proposal: Apple Endpoint Security for the macOS agent

**Lane:** macos (round 3) · **Date:** 10 Dec 2026 · **Status:** proposal.
Needs the architect's rule-5 decision (§9) and Apple's grant of the
`com.apple.developer.endpoint-security.client` entitlement before anything
is switched on.

**What exists now (on `lane/macos`):** the Go side of the recommended
design, built and tested on Linux and cross-compiled for darwin, behind a
flag whose default is off:

| File | What |
| --- | --- |
| `internal/sensors/esf/esproto.go` | Wire protocol v1: framing, message types, strict decoder, canonical encoder |
| `internal/sensors/esf/esadapt.go` | Pure functions: NOTIFY message → `events.Event`; AUTH_EXEC → allow/deny (`Decide`); match → `response_action` (`AuthEvent`); the `ESConfig` flag |
| `internal/sensors/esf/esbridge.go` | One helper connection: Hello, Mode, cache flush, NOTIFY dispatch, AUTH verdicts with a bounded worker pool |
| `internal/sensors/esf/es*_test.go`, `testdata/esproto/*.hex` | Round-trip, 52 rejection cases, golden fixtures, a hand-assembled frame, fuzzing, bridge tests over `net.Pipe` |
| `docs/agent/proposals/macos-es-helper/` | **Reference only, not built, untested:** C helper (`es_helper.c`), Swift activator, entitlement plists, MDM profile |

Nothing in `telemetry_darwin.go` or `respond_darwin.go` calls any of this
yet. Turning it on needs the policy keys in §8 (other lanes) and the
release work in §10.

---

## 1. What ES gives us, and what it does not

ES (`libEndpointSecurity.dylib`, macOS 10.15+) delivers kernel-sourced
events to one entitled, root, Full-Disk-Access client through a C callback
(a block on a libdispatch queue). Two kinds of message:

- **NOTIFY**: after the fact, never blocks the system.
- **AUTH**: the kernel holds the operation until the client answers
  `es_respond_auth_result(ALLOW | DENY, cache)` or a per-message deadline
  passes.

For us that closes the gaps listed in `macos-status.md` §2:

| Today (user mode, polling) | With ES |
| --- | --- |
| Blocked program killed up to ~1 s after it started | `AUTH_EXEC`: denied before its first instruction |
| Processes shorter than one poll (2 s) are missed | `NOTIFY_EXEC` / `NOTIFY_EXIT` for every process |
| File events only under `fim.paths`, ≤ 512 kqueue directories | `NOTIFY_CREATE`, `CLOSE`(modified), `RENAME`, `UNLINK` system-wide, with the acting process |
| SHA-256 of the file at the path | Code-signing identity of the exact image: cdhash, signing id, team id, platform-binary flag |
| Screen lock/unlock not seen | `NOTIFY_LW_SESSION_LOCK` / `UNLOCK` / `LOGIN` / `LOGOUT`, `AUTHENTICATION`, `OPENSSH_LOGIN`/`LOGOUT` (macOS 13+) |
| Mounts not seen | `NOTIFY_MOUNT` |

ES does **not** give DNS queries or per-connection network flows (those
need Network Extension providers, separate entitlements; out of scope
here).

## 2. Options for calling ES from Go

### (a) cgo behind a build tag, built on a macOS runner

`//go:build darwin && cgo && es` file with a C shim that creates the
client and forwards each message to Go through an exported callback.

- **Works**, and cgo is part of the standard toolchain, so the
  "standard library only" rule is not broken in letter.
- **Breaks the build model.** Every darwin build needs the macOS SDK and a
  Mac runner; `CGO_ENABLED=0` cross-builds from Linux (what CI and every
  lane do today) stop producing the real binary.
- **Puts the restricted entitlement on the whole agent.** The ES
  entitlement is only honoured with a provisioning profile, which only an
  app-like bundle can embed, and it needs Full Disk Access. Today the agent
  is a plain executable with a TLS client, a policy engine, the collect
  module, patching, and so on. Giving all of that the ES entitlement makes
  the largest component the most privileged one.
- **The AUTH path runs through the Go runtime.** Each ES callback comes on
  a foreign (libdispatch) thread; cgo must attach it to the runtime
  (`needm`), and a GC stop-the-world or a scheduling stall delays the
  answer. A missed deadline makes ES **kill the client**, which here is the
  whole agent.
- A crash anywhere in the agent takes ES down with it, and an agent
  upgrade restarts the ES client.

### (b) A small separate helper (system extension) streaming to the agent — **recommended**

A ~650-line C (or Swift) system extension `com.securityiq.agent.es` holds
the ES client and nothing else. It streams fixed, versioned binary frames
to the Go agent over a local Unix socket and applies the agent's AUTH
verdicts. The Go agent stays pure Go, `CGO_ENABLED=0`, cross-built as
today.

- The entitled, FDA-holding code is small, single-purpose and reviewable.
- Apple's supported packaging for ES: a system extension, loaded by
  `sysextd` from `/Library/SystemExtensions` (SIP-protected), approved by
  MDM, harder for a local admin to remove than a daemon.
- The helper, not the agent, owns the deadline: it answers ALLOW on its own
  timer whatever the agent does (§7.3). ES never kills the client because
  the agent was slow.
- An agent restart or upgrade does not restart the ES client.
- Costs: a second binary in a second language, built only on a Mac; an IPC
  surface that must be authenticated (§5); a host app to activate the
  extension (§10).

### (c) Runtime `dlopen` without cgo — not feasible

Go can call C functions without cgo only the way the runtime and
`golang.org/x/sys/unix` reach libSystem on darwin: `//go:cgo_import_dynamic`
plus assembly trampolines and `//go:linkname` to `runtime`/`syscall`
internals. For ES this fails on every point:

1. **Callbacks.** `es_new_client` takes an Objective-C **block** that
   libdispatch calls on threads Go did not create. Without cgo the runtime
   has no way to adopt a foreign thread (`needm`/`cgocallback` exist only
   when cgo is linked in, `iscgo`). A call into Go code from such a thread
   crashes.
2. **Block ABI.** We would have to hand-build block literals (isa pointer
   to `_NSConcreteGlobalBlock`, descriptor, invoke function pointer) in Go
   memory that the GC may move or free.
3. **Toolchain restrictions.** `//go:cgo_import_dynamic` outside cgo files
   and new `//go:linkname` pulls into `runtime` are refused by the Go 1.23+
   linker ("push linkname" list); depending on them ties every Go upgrade
   to an unsupported hack.
4. **It would still need an entitled bundle** — the same packaging problem
   as (a), with none of its safety.

So (c) is not an option; (b) gives everything (a) gives without moving the
agent off pure Go.

## 3. Recommendation: (b), and its security trade-offs

| Topic | Decision |
| --- | --- |
| **Privilege** | The helper runs as root (sysextd starts it), holds the ES entitlement and FDA. The agent keeps running as the root launchd daemon it is today, also with FDA (it already reads every file for FIM/quarantine). Neither gains a privilege it lacks now except the helper's ES client. The helper has no network access, no command handling, no configuration input: its subscriptions and mute list are fixed at build time; the only thing the agent can change is AUTH_EXEC on/off (Mode) and the verdicts. |
| **Who decides** | The **agent** decides (`esf.Decide`, Go, unit-tested, same block list as the post-exec enforcement). The helper only applies the verdict or, failing one in time, allows. One source of truth; no block-list logic duplicated in C. |
| **IPC direction** | The agent listens on `/var/run/com.securityiq.agent/es.sock` (directory root:wheel 0700, socket 0600); the helper connects and reconnects every 2 s. Non-root processes cannot reach the socket at all. |
| **IPC authentication** | Both ends check the peer (§5). The helper checks the agent's **code signature** from the socket's audit token against a requirement pinned at build time (team id + identifier). The agent, which has no Security framework without cgo, checks peer **uid 0** and that the peer's executable is our extension under SIP-protected `/Library/SystemExtensions/`, and once per connection runs `/usr/bin/codesign --verify -R=<requirement> <pid>` (fixed argument vector, no shell; rule 1 holds). |
| **Integrity of the stream** | Strict decoder on both ends, any malformed frame drops the connection (and the helper then allows everything pending). Sequence numbers must increase. |
| **Code signing** | Developer ID Application, hardened runtime, the ES entitlement in a Developer ID provisioning profile embedded in the extension, notarised and stapled (§10). The agent binary keeps its current signing with identifier `com.securityiq.agent`. |
| **Threat model honesty** | Against root malware none of this is a wall: root can stop the agent daemon (the helper then fails open) or flood the socket. SIP protects the extension's files and the ES client from being unloaded without MDM or the host app. That matches the commercial products we replace. |

## 4. Wire protocol v1

Specified in the package comment of `esproto.go`; summary:

- **Frame:** 12-byte header (`"SQES"`, version 1, kind, 16-bit flags = 0,
  32-bit payload length), then the payload. Little-endian. **Max frame
  64 KiB**; the length is checked before any allocation.
- **Payload:** `{tag u8, len u16, value}` fields in **strictly increasing
  tag order**; per (kind, event) a fixed table of allowed and required
  tags. Unknown tags, missing required tags, reserved flag bits,
  out-of-range enums, empty optional strings, booleans other than 0/1 and
  trailing bytes are errors. A new field is a new version.
- **Canonical:** whatever decodes re-encodes to the same bytes (checked by
  the fuzz test), so the Go encoder doubles as the reference for the
  helper's encoder.
- **Kinds:** helper → agent `Hello` (helper version, `es_new_client`
  result, subscribed events, macOS version), `Notify`, `AuthExec` (with the
  deadline as Unix ns), `Status` (dropped, defaulted, queue depth); agent →
  helper `Verdict` (seq, allow/deny, cache — a deny is never cached),
  `ClearCache`, `Mode` (AUTH_EXEC on/off).
- **Events** use our own numbering (`EvExec` … `EvSSHLogout`), not Apple's
  `es_event_type_t`, which grows with each macOS.
- **Field rules:** paths absolute, ≤ 1024 bytes, no NUL, **any other byte
  allowed** (newlines, invalid UTF-8 on SMB/FAT volumes): the decoder must
  never let an odd file name hide a file. Signing ids and user names:
  UTF-8 without control characters, ≤ 255. Team id: 10 × `[A-Z0-9]`.
  cdhash: 20 bytes. Times between 2020 and 2200. AUTH deadline window
  (deadline − time) between 0 and 10 minutes. Exec target pid = process
  pid. Argument list ≤ 1024 entries; the helper truncates to fit and sets
  `ProcArgsTruncated`.
- **Golden fixtures:** `internal/sensors/esf/testdata/esproto/*.hex`, one
  per message shape (23). The helper's own unit tests (on the Mac
  runner) must produce these bytes from the same inputs; that is the
  cross-language contract. Regenerate with `ESF_UPDATE_FIXTURE=1 go test
  -run WriteESFixtures` only together with a version bump.

## 5. Connection and peer checks

1. Agent starts; if `ESConfig.Enabled`, it creates the socket directory
   and socket (0700/0600, root) and accepts one connection at a time.
2. Helper connects, reads `LOCAL_PEERTOKEN`, verifies the agent's code
   signature (`SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity`
   with `anchor apple generic and identifier "com.securityiq.agent" and
   certificate leaf[subject.OU] = "<TEAMID>"`), mutes the agent's process
   (`es_mute_process`), sends `Hello`.
3. Agent checks the peer: `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` through
   `syscall.Syscall6` (no cgo) → euid 0 and pid; executable path from
   `kern.procargs2` (already in `esf`) must be
   `/Library/SystemExtensions/<uuid>/com.securityiq.agent.es.systemextension/Contents/MacOS/com.securityiq.agent.es`;
   then `codesign --verify -R=…` on the pid. Any failure: close, health
   "ES helper failed peer check", retry on the next connect. *(The darwin
   wiring that does this is the next macOS slice; `Bridge.Serve` takes the
   already-checked connection.)*
4. `Bridge.Serve` reads `Hello` (5 s timeout), reports
   `ClientStatus.Detail()` in health, sends `Mode{auth_exec}` and
   `ClearCache` (the ES cache outlives a reconnect and the block list may
   have changed meanwhile), then serves.
5. Either side closing ends the session; the helper allows every pending
   AUTH and unsubscribes AUTH_EXEC until the next `Mode`.

## 6. Mapping to our events and to the `respond` block list

The helper subscribes to: `NOTIFY_EXEC`, `EXIT`, `CREATE`, `CLOSE`,
`RENAME`, `UNLINK`, `MOUNT`, `LW_SESSION_LOGIN/LOGOUT/LOCK/UNLOCK`,
`AUTHENTICATION`, `OPENSSH_LOGIN/LOGOUT`, and `AUTH_EXEC` only after
`Mode{auth_exec=1}`.

| ES event | Our event (`esf.NotifyEvent`) | Mapping |
| --- | --- | --- |
| `NOTIFY_EXEC` | `process_start` | `process` = target image (pid, ppid = `original_ppid`, path, name, start time); `parent_*` = the image that called exec (for fork+exec, the parent's); `command_line` from argv, joined, capped at `MaxCmdLine`, **redacted** with `events.RedactCommandLine`; `signer` = team id, or `apple` for platform binaries; raw `signing_id`, `team_id`, `cdhash`, `platform_binary`, `euid`, `pid_version`, `instigator_path`, `args_truncated` |
| `NOTIFY_EXIT` | `process_exit` | raw `exit_status` (wait status), `exit_code` or `signal` |
| `NOTIFY_CREATE` | `file_create` | `file.file_path`; acting process in `process`, raw `actor_*` |
| `NOTIFY_CLOSE` (modified) | `file_modify` | **`CLOSE` with `modified=true`, not `NOTIFY_WRITE`**: one event per edit session instead of one per `write(2)` (thousands per second for a log file) |
| `NOTIFY_RENAME` | `file_rename` | `old_file_path` = source, `file_path` = destination |
| `NOTIFY_UNLINK` | `file_delete` | |
| `NOTIFY_MOUNT` | `device_connect` | raw `action: mount`, `mount_point`, `fs_type`, `source` |
| `LW_SESSION_LOGIN` / `LOGOUT` | `logon` / `logoff` | `logon_type: interactive`, `console: true`, `graphical_session_id` |
| `LW_SESSION_UNLOCK` | `logon` | `logon_type: unlock` — as Windows reports an unlock (4624 type 7) |
| `LW_SESSION_LOCK` | `logoff` | `logon_type: lock`. The contract has no lock type; pairing lock/unlock as logoff/logon keeps a session timeline balanced. If core prefers dedicated `session_lock`/`session_unlock` types, that is a contract change for core; the adapter changes one line |
| `AUTHENTICATION` | `logon` | `logon_type: authentication`, `auth_method` (`od`, `touchid`, `token`, `auto_unlock`), `outcome`; a failure is severity low (CONTRACTS.md convention) |
| `OPENSSH_LOGIN` / `LOGOUT` | `logon` / `logoff` | `logon_type: remote`, `remote_host`, `network.source_ip`, `outcome` |
| `AUTH_EXEC` | `response_action` (`esf.AuthEvent`) only when the block list matched | `trigger: blocklist_enforcement` (same as post-exec), `stage: pre_exec`, `blocklist_match`, `command_id` of the BLOCK command; `blocked`, or `detected` + `would_block` when exempt |

All events carry raw `sensor: endpoint-security`, `es_event`, `es_seq`.
Invalid UTF-8 in a path is replaced by U+FFFD in the event (raw
`invalid_utf8: true`); the raw bytes were still decoded and matched.

When ES is on, the polling sources it replaces (kern.proc poll, kqueue
FIM watches, utmpx) are turned off by the darwin wiring for the event types
the helper's Hello says it subscribes to; network polling stays (ES has no
network events).

**Block list (`Decide`):**

1. Not an AUTH_EXEC → allow (`invalid_request`).
2. Flag off, AUTH off or no block list → allow (`disabled`).
3. Less than the margin (2 s) before the deadline → allow (`deadline`).
4. Name match on `lower(basename(target path))` (the same key as
   `BLOCK_PROCESS`), else SHA-256 match (`BLOCK_HASH`). The SHA-256 is
   computed by the caller with the respond module's hash cache within
   `ESConfig.AuthBudget` (≤ 500 ms, never past the margin); not computed
   in time → allow, `hash_unknown`, not cached — the post-exec kill still
   applies.
5. Match on a **platform binary** (Apple-signed), a **protected** name or
   path (respond's protect list, the agent, the helper) → allow,
   `would_block` (an exec block on `/bin/sh` would brick the Mac).
6. `enforce_blocklist` off → allow, `would_block`.
7. Otherwise **deny**.

The post-exec enforcement in `respond` stays on: it covers a deadline
allow, a hash computed too late, and the helper being down.

## 7. ES client lifecycle

### 7.1 `es_new_client` results

The helper keeps running whatever the result and reports it in `Hello`
(`esf.ClientStatus`), so the console shows why instead of a crash loop:

| Result | Health detail | Fix |
| --- | --- | --- |
| `ERR_NOT_ENTITLED` | "not entitled" | Signature/provisioning profile lacks the ES entitlement: release build problem |
| `ERR_NOT_PERMITTED` | "not permitted (Full Disk Access …)" | Push the PPPC payload (§10); TCC needs it for the **helper's** bundle id |
| `ERR_NOT_PRIVILEGED` | "not privileged" | Not running as root: only when someone runs the binary by hand |
| `ERR_TOO_MANY_CLIENTS` | "too many ES clients" | Another product's clients; remove the replaced EDR |
| `ERR_INVALID_ARGUMENT`, `ERR_INTERNAL` | as named | Helper bug / OS problem |
| `es_subscribe` failed | "es_subscribe failed" | An event type the macOS version lacks; the helper subscribes the macOS 13 set only on 13+ |

### 7.2 Muting

- `es_mute_process` the helper itself and, on connect, the agent (audit
  token from the socket). This removes the feedback loop (agent writes
  spool → file event → agent writes spool) and guarantees an agent exec
  (`/sbin/pfctl`) never waits for an AUTH answer from the agent itself.
- The agent's state folder is **not** muted by target path: another
  process writing there is tampering.
- File events only (`es_mute_path_events`, macOS 13+) for Spotlight and
  Time Machine workers (`mds_stores`, `mdworker_shared`, `backupd`), a
  fixed list in the helper. Exec is never muted.

### 7.3 AUTH deadline: allow by default (fail-open)

- Every AUTH message has its own deadline (`msg->deadline`, mach absolute
  time). It is not a documented constant and differs by event type and
  macOS release, so it is read for every message and sent to the agent as
  Unix ns. If a client misses it, **ES kills the client**.
- The helper arms a timer on its own high-priority queue at
  deadline − 1.5 s; if the agent has not answered by then it answers
  **ALLOW, not cached**, and counts it (`Status.AuthDefaulted`, shown in
  health). The timer queue never waits on the socket; socket writes have
  a 200 ms send timeout, after which the agent is dropped and everything
  pending is allowed.
- The agent answers ALLOW itself with 2 s margin, bounds its own work to
  `MaxAuthBudget`, and answers ALLOW at once (`busy`) when all AUTH workers
  are busy.
- No agent connected → the helper answers ALLOW at once.

**Why allow and not deny.** Deny-on-timeout turns any stall — agent
restart, upgrade, GC pause under memory pressure, a hung disk — into "no
program can start": logins fail, launchd cannot restart services, the Mac
needs Recovery mode to fix. An attacker who can stall the agent gets a
denial of service for free. This is also the usual practice for ES
clients, which must answer before the deadline in any case (a missed
deadline kills the client). The cost — a blocked program may run when the agent
is stalled — is the risk we carry today with post-exec kill, which stays
on as the backstop. Rule 4 ("fail closed") is about missing keys,
tokens and signatures; this is an availability exception and must be
recorded in the decision (§9).

### 7.4 Cache policy

`es_respond_auth_result(…, cache)` lets ES skip asking again for the same
executable until the file changes or `es_clear_cache` is called.

- **Allow** is cached only when it cannot change for unchanged file
  content: no `BLOCK_PROCESS` name entries (a name rule follows the path,
  and a hard link under a blocked name could hit a cached allow), and, if
  `BLOCK_HASH` entries exist, the hash was actually computed and did not
  match.
- **Deny is never cached** (the decoder on both sides refuses such a
  verdict): every attempt is reported, and an entry with `expiresAt` lifts
  without a cache flush.
- Deadline, busy and disabled allows are never cached.
- **Every block-list change** (BLOCK/UNBLOCK commands, expiry) calls
  `Bridge.ClearCache`; every new connection starts with one. The wiring
  should coalesce flushes to at most one per second (es_clear_cache is
  expensive).

### 7.5 Memory and CPU budget (rule 6)

| Measure | Where |
| --- | --- |
| Frames ≤ 64 KiB; length checked before allocation | both |
| NOTIFY queue: at most 4096 **retained ES messages** (not encoded frames), one static 64 KiB encode buffer; over the limit the message is dropped and counted | helper |
| AUTH in flight ≤ 1024; over → allow at once | helper |
| `CLOSE(modified)` instead of `WRITE`; Spotlight/Time Machine file events muted | helper |
| AUTH workers 4 (`Bridge.Workers`); full → allow at once | agent |
| NOTIFY events go through the telemetry emitter, which applies `rt.Budget().Allow()` and the module's rate limit and dedup; over budget they are dropped and counted, never queued without bound | agent (wiring) |
| SHA-256 only when hash rules exist, bounded by `HashMaxBytes` and the respond hash cache (path, size, mtime); in AUTH within `AuthBudget` | agent |
| Helper `Status` every 30 s: dropped, defaulted, queue depth → health | both |

To measure on the VM (§11): agent + helper together under 2 % average CPU
and 150 MB, with a build (`xcodebuild` of a sample project) as the
file-event load.

## 8. Feature flags and policy keys (requests to other lanes)

`esf.ESConfig` is the flag; its zero value is off, so nothing changes
until a signed policy turns it on. The policy parsers belong to the
windows lane (neutral `telemetry` and `respond` code), so this lane asks
for:

- **windows lane (telemetry policy):** `telemetry.macos_es` (bool, default
  `false`): use the ES helper on macOS when connected. Ignored on other
  OSes.
- **windows lane (respond policy):** `respond.pre_exec_block` (bool,
  default `false`): answer AUTH_EXEC with the block list. Effective only
  with `telemetry.macos_es`, `enforce_blocklist`, and the rule-5 decision
  recorded. Ignored on other OSes.
- **core:** add both keys to `docs/agent/CONTRACTS.md` policy sections;
  no event type is added (§6 uses existing types). Optional: dedicated
  `session_lock` / `session_unlock` types (§6).

## 9. Rule-5 decision request for the architect

**Request:** approve the macOS ES helper to **block program execution**
(AUTH_EXEC deny) for programs on the signed, approved block list, as a
pre-execution form of decision 1 (automatic block-list enforcement).

**What blocking means here:**

- Only `exec` is ever denied. No file, network, mount or other AUTH event
  is subscribed.
- Only a live `BLOCK_PROCESS` / `BLOCK_HASH` entry (created by signed,
  approved commands through the eight decision gates; may carry
  `expiresAt`) can cause a deny. There is no other deny path: no
  heuristics, no rules pushed as code.
- Never for Apple platform binaries, protected system processes, the agent
  or the helper; those are reported as `would_block`.
- Every deny emits a `response_action` (`stage: pre_exec`, `command_id`).
- Off by default twice: `telemetry.macos_es` and `respond.pre_exec_block`,
  per device group by signed policy, plus the existing `enforce_blocklist`.
- User mode: the helper is an Apple-sanctioned system extension, not a
  kernel extension; it cannot panic the kernel.

**Fail behaviour (please approve explicitly):**

- **Deadline, agent down, helper overloaded, malformed stream → ALLOW
  (fail-open)**, never cached, counted in health. Reasoning in §7.3.
  Post-exec kill remains as the backstop.
- Helper missing or not entitled → no ES; the agent keeps today's polling
  sensors and post-exec enforcement, health says why.

**Industry practice:** commercial macOS EDRs (for example CrowdStrike
Falcon and Microsoft Defender for Endpoint) ship an ES system extension and
use AUTH events for prevention, deployed with the same MDM profile
payloads as §10. Their exact timeout behaviour is not public; ours is
stated below so it can be approved explicitly.

**To record** in `docs/agent/decisions/` if approved: the above, the
exemption list, and that rule 4 does not apply to AUTH deadlines.

## 10. Release lane: what changes

**Bundle layout** (new; the current `.pkg` content stays):

```
/Applications/SecurityIQ.app                     (bundle id com.securityiq.app)
  Contents/Info.plist
  Contents/MacOS/SecurityIQ                      Swift activator (Activate.swift), no UI
  Contents/embedded.provisionprofile             Developer ID profile: system-extension.install
  Contents/Library/SystemExtensions/
    com.securityiq.agent.es.systemextension/
      Contents/Info.plist                        CFBundleIdentifier com.securityiq.agent.es
                                                 (from Xcode's Endpoint Security extension template)
      Contents/MacOS/com.securityiq.agent.es     es_helper.c
      Contents/embedded.provisionprofile         Developer ID profile with the ES entitlement
/Library/SecurityIQ/bin/securityiq-agent         unchanged (pure Go, CGO_ENABLED=0)
```

- macOS loads system extensions only from an app in `/Applications`, so
  the app exists just to carry and activate the extension. The postinstall
  runs `SecurityIQ.app/Contents/MacOS/SecurityIQ --activate` once; the
  uninstaller runs `--deactivate` (or MDM removes it).
- **Entitlements:** `macos-es-helper/es_helper.entitlements`
  (`com.apple.developer.endpoint-security.client`) and
  `host_app.entitlements` (`com.apple.developer.system-extension.install`).
  Both are restricted: they need Developer ID provisioning profiles from
  the Apple Developer account once Apple grants the ES request.
- **Signing:** `codesign --options runtime --timestamp --entitlements …`
  inside-out (extension, then app), Developer ID Application; the agent
  binary signed as today with `-i com.securityiq.agent` (the helper's pinned
  requirement depends on that identifier).
- **Notarisation:** the existing `notarytool submit --wait` + `stapler
  staple` on the `.pkg` covers the app and extension inside it; the
  extension will not activate un-notarised outside developer mode.
- **CI:** a macOS runner job builds the Xcode target; the Go job is
  unchanged. Secrets: the two provisioning profiles join the existing
  signing secrets (never committed; gitleaks).
- **MDM profile** (`macos-es-helper/SecurityIQ-ES.mobileconfig`, example
  with placeholders):
  1. `com.apple.system-extension-policy`: `AllowedSystemExtensions`
     `{TEAMID: [com.securityiq.agent.es]}`, `AllowedSystemExtensionTypes`
     `{TEAMID: [EndpointSecurityExtension]}`, `AllowUserOverrides false` —
     activation without a user prompt.
  2. `com.apple.TCC.configuration-profile-policy`,
     `SystemPolicyAllFiles` (Full Disk Access) **Allow** for bundle id
     `com.securityiq.agent.es` (else `ERR_NOT_PERMITTED`) and for the agent
     by path `/Library/SecurityIQ/bin/securityiq-agent`, each with its
     code requirement. Only honoured from an MDM-installed profile.
  3. `com.apple.servicemanagement` (macOS 13+): managed background item by
     team id, so users cannot switch the daemon off.
  The profile must be installed **before** the package, or the first
  activation needs a user approval in System Settings.

## 11. Test plan on a Mac (once entitled)

1. `systemextensionsctl list` shows `com.securityiq.agent.es` *activated
   enabled*; `devcp devices` health shows "ES client running".
2. Without the PPPC profile: health shows "not permitted (Full Disk
   Access…)". Without the ES entitlement (ad-hoc signed): "not entitled".
3. Events: `/usr/bin/true` (a process shorter than any poll) produces
   `process_start` + `process_exit`; a file edited in `~/Documents`
   (outside `fim.paths`) produces `file_modify`; lock and unlock the screen;
   `ssh localhost`; mount a USB stick or a DMG.
4. Blocking: `BLOCK_PROCESS processName=siq-test` with `pre_exec_block`
   on: `/tmp/siq-test` fails with "Operation not permitted" before
   running; `response_action` `stage: pre_exec`. `BLOCK_PROCESS sh`: `sh`
   still runs, `would_block`.
5. Fail-open: `sudo kill -STOP <agent pid>`, run `/usr/bin/true`: runs
   after the deadline window; `Status.AuthDefaulted` increments; `kill
   -CONT`. Stop the agent: execs run at once.
6. Budget: 30 min with the build load, CPU and RSS of both processes.

## 12. Open points to verify on a Mac

- Whether ES's AUTH_EXEC cache entry is invalidated on every write to the
  executable on all supported macOS versions (we rely on it for cached
  allows; ClearCache on block-list change does not cover file edits).
- Whether an ES system extension may connect to a Unix socket under
  `/var/run` without a sandbox exception (ES extensions are not required
  to be sandboxed; confirm with the final entitlements).
- The `LOCAL_PEERTOKEN` option number and audit-token layout used by the
  agent-side peer check (from `<sys/un.h>` / `<bsm/libbsm.h>`); add a
  layout test as for `kinfo_proc`.
- `es_mute_path_events` and the macOS 13 event types need macOS 13; the
  helper must subscribe the 10.15 set on older releases, or the fleet
  minimum must be macOS 13. Decide the minimum version.
- That `codesign --verify -R=<requirement> <pid>` accepts a pid on the
  fleet's macOS versions; otherwise the agent checks the extension bundle
  on disk by path (SIP-protected) instead.
