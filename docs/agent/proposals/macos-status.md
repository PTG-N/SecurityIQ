# macOS lane: status, limits and how to test on a Mac

> **For testers:** the ordered checklist for every OS is now `docs/agent/TESTING.md`. This guide stays as the detailed reference.

Status: written by the macos lane, 9 Dec 2026 (round 2: network, logon and
an accurate health state); round 3 (10 Dec 2026) added the Endpoint
Security plan and its Go side, switched off (section 2a). Code:
`lane/macos`.

Everything below runs in **user mode**, standard library only, built with
`CGO_ENABLED=0`. Nothing uses Apple's Endpoint Security framework (ES):
that needs the `com.apple.developer.endpoint-security.client` entitlement,
which we do not hold, and cgo. The code lives in
`internal/sensors/esf/` (the folder CLAUDE.md gives this lane) and in
`telemetry_darwin.go` / `respond_darwin.go`.

On a Mac, `telemetry` and `respond` are supported. Since round 2,
`telemetry` reports **degraded** only for what is really missing, and names
it: a wanted event type that no user-mode source can provide (`dns_query`,
`image_load`), or a source that is failing (for example "logon: utmpx:
permission denied"). With the default event types the detail is
"not collected on macOS: dns_query (needs a Network Extension DNS proxy; …)".
A policy that does not ask for `dns_query` or `image_load` shows **healthy**.
The known limits of polling (section 1) are documented here, not reported
as a fault.

## 1. What works in user mode

| Capability | How | Limits |
| --- | --- | --- |
| `process_start`, `process_exit` | `kern.proc.all` sysctl every `poll_interval_seconds` (default 2 s, clamped 0.5–60 s), diffed; path and arguments from `kern.procargs2` | A process that starts and exits between two polls is never seen. Without root, path and arguments of other users' processes are unreadable (the event then has the 16-byte `p_comm` name only). The environment is never read. Command lines are redacted |
| `process_sha256` | SHA-256 of the executable path, cached, skipped over budget | Hashes the file at the path, not the exact image that ran (no equivalent of `/proc/<pid>/exe`) |
| `file_create`, `file_delete`, `file_rename`, `file_modify` | kqueue `EVFILT_VNODE` on the directories in `fim.paths` (recursive, at most 512 descriptors); each change named by re-reading the directory | In-place writes to a file inside a watched directory are seen at the next rescan (60 s), not at once. Files listed directly in `fim.paths` are watched themselves and seen at once. A move between two watched directories is a delete plus a create. Over 512 directories the rest is covered only by the periodic scan, and health says so |
| `fim_change` | The module's portable scanner, unchanged | Same as on other OSes |
| `network_listen`, `network_connect` | The `net.inet.tcp.pcblist_n` and `net.inet.udp.pcblist_n` sysctls (what `netstat -an` reads; no root needed), every `max(poll_interval_seconds, 5)` s, at most 60 s, diffed by socket (`inp_gencnt`). IPv4, IPv6 and dual-stack sockets. Owner pid from `xsocket_n.so_last_pid`; name, path, parent and command line from the process poller's table or `kern.proc.pid` + `kern.procargs2`; user from `so_uid` | Each socket once for its lifetime. The first read reports what is already open (`raw_event.snapshot = true`), as on Linux. TCP counts from `SYN_SENT` (attempts are reported, even if they fail) through `TIME_WAIT`, so a short connection such as one `curl` is still seen: macOS keeps it in `TIME_WAIT` for about 30 s. A connection that never reached the table (refused at once, UDP to an address that answered within the poll) can be missed. Loopback-to-loopback connections are skipped (loopback listeners are reported). Direction is inbound when the local port is a listening port. `so_last_pid` is the *last* process that used the socket: for a socket handed over by launchd (socket activation) or opened by a daemon for an app it may name launchd or the daemon; `raw_event.effective_pid` then carries `so_e_pid` (the app). Flows of the Skywalk user-space stack have no kernel socket (`raw_event.stack = "userland"`) |
| `logon`, `logoff` | `/var/run/utmpx` (world-readable, written by `login`, `sshd`, `loginwindow`, Terminal) checked with one `stat` every `max(poll_interval_seconds, 2)` s and re-read only when it changed; `USER_PROCESS` entries diffed | A session that appears and is gone between two reads is missed. Sessions open when the agent starts are not reported (baseline). Every Terminal tab is a session on its own tty, as on Linux. The GUI session is the tty `console` (`raw_event.console = true`); ssh sessions have `logon_type = remote`, `remote_host`, and `network.source_ip`. Logoff time is the time of the `DEAD_PROCESS` entry that replaced the session, else the poll time. After a reboot every open session becomes a logoff at the first read. **Screen lock and unlock are not seen** (they are not in utmpx; they need ES or Unified Logging) |
| `TERMINATE_PROCESS` | `kill(SIGKILL)` after checking the executable name (or `p_comm`), and that the process start time is the same just before the kill | No pidfd on macOS, so check and kill are two steps; a pid would have to be reused within microseconds to slip through |
| Protect list | Neutral rules (pid ≤ 4, the agent itself) plus macOS names added in `respond_darwin.go` `init()` (launchd, kernel_task, WindowServer, loginwindow, logd, securityd, …) | The neutral code lets OS files add names, so no proposal was needed |
| `BLOCK_PROCESS`, `BLOCK_HASH` with `enforce_blocklist` | Same neutral enforcement as Windows and Linux. New processes come from the telemetry sensor through the shared feed, or from a 1 s poll of its own when telemetry is off | **After execution**: the program runs for up to about one poll interval before it is killed |
| `QUARANTINE_FILE`, `RESTORE_FILE` | The neutral quarantine store (folder 0700, files 0600) | macOS system paths (`/System`, `/usr/bin`, `/usr/lib`, …) are refused with a clear message |
| `ISOLATE_ENDPOINT`, `RELEASE_ISOLATION` | pf: a ruleset written to the agent state folder (0600) and loaded into its own anchor with `/sbin/pfctl` (fixed arguments, no shell); pf enabled with `pfctl -E`, and the token kept so release runs `pfctl -X <token>` | See section 3 |

Not collected on macOS in user mode without cgo, and named in the health
detail when the policy asks for them:

- `dns_query`: there is no sound user-mode source. mDNSResponder logs
  queries to Unified Logging only as `<private>` unless a logging profile
  turns private data on, and reading them would mean running `log stream`;
  `/etc/resolv.conf`, `scutil --dns` and the pf log carry no queries; the
  only other way is packet capture (`/dev/bpf*`, root, parsing every DNS
  packet), which we decided against. ES has no DNS events either. A DNS
  proxy Network Extension (`NEDNSProxyProvider`, its own entitlement) is
  the supported way.
- `image_load`: needs ES (`ES_EVENT_TYPE_NOTIFY_MMAP`).

How the parsers were checked (all tests run on Linux): the record layouts
were transcribed from the open-source headers — XNU
`bsd/netinet/in_pcb.h` (`xinpgen`, `xinpcb_n`), `bsd/sys/socketvar.h`
(`xsocket_n`, `xsockbuf_n`, `xsockstat_n`), `bsd/netinet/tcp_var.h`
(`xtcpcb_n`), the stream format from `bsd/netinet/in_pcblist.c`
`get_pcblist_n()` and `bsd/net/ntstat.c` (Skywalk flows); Libc
`gen/utmpx-darwin.h` and `gen/NetBSD/utmpx.c` for utmpx. Two traps: the
socket structures are declared under `#pragma pack(4)` (64-bit fields are
4-byte aligned: `xinpcb_n` is 104 bytes, not 112), and `/var/run/utmpx`
holds `struct utmpx32` (628 bytes, 32-bit `ut_tv`), not the 640-byte
`struct utmpx` of `<utmpx.h>`. The tests mirror each structure field by
field as Go types, check every offset the parser uses, build fixture byte
streams from the mirrors (`testdata/pcblist_{tcp,udp}_{amd64,arm64}.hex`,
`testdata/utmpx.hex`; the layout is the same on both architectures, the
contents differ), and parse them back. The parser walks the stream by each
part's own `{len, kind}` header, as netstat does, and refuses a part whose
length differs from the known layout, so a future macOS that changes the
structures shows up as "network: … xinpcb_n is N bytes, parser knows 104"
in health instead of wrong addresses. **None of this has run on a Mac
yet**: the live tests in 4.0 are compiled only.

## 2. What needs the ES entitlement

- **Blocking an exec before the program runs** (`ES_EVENT_TYPE_AUTH_EXEC`).
  Today blocking is kill-after-start, as on Windows and Linux.
- **Seeing every process**, including ones that live for a few
  milliseconds (`NOTIFY_EXEC`, `NOTIFY_FORK`, `NOTIFY_EXIT`).
- **File events system-wide without polling or a watch per folder**
  (`NOTIFY_CREATE`, `NOTIFY_WRITE`, `NOTIFY_RENAME`, `NOTIFY_UNLINK`), with
  the acting process.
- The exact executable image and its code-signing identity (signer, team
  ID) for each exec.
- Screen lock and unlock (`ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK` /
  `UNLOCK`), and logons that never write utmpx.
- `image_load` (`NOTIFY_MMAP`).
- Every connection with its process, including ones shorter than a poll,
  needs a Network Extension content filter (`NEFilterDataProvider`); DNS
  queries need a DNS proxy extension. Both are separate entitlements.

ES also needs cgo (or an Objective-C helper), a signed and notarised
system extension, and Full Disk Access granted by MDM.

## 2a. Endpoint Security plan (round 3)

Design: [`macos-endpoint-security.md`](macos-endpoint-security.md). In
short:

- **Recommended design: a separate ES helper.** A small C system
  extension (`com.securityiq.agent.es`) holds the ES entitlement and Full
  Disk Access, and streams events to the Go agent over a root-only Unix
  socket with a fixed, versioned binary protocol. The agent stays pure Go
  with `CGO_ENABLED=0`. cgo in the agent was rejected because the whole
  agent would then hold the entitlement and sit in the AUTH path. dlopen
  without cgo is not feasible: ES calls back on foreign threads through an
  Objective-C block.
- **Blocking.** For AUTH_EXEC the agent decides (`esf.Decide`, using the
  same block list as today's post-exec kill), and the helper applies the
  verdict. If no verdict arrives 1.5 s before the deadline, the helper
  **allows** (fail-open). It never denies platform binaries or protected
  processes. Denies are never cached, and allows are cached only when
  that is safe. The post-exec kill stays on as the backstop.
- **Built now, off:** `internal/sensors/esf/esproto.go` (framing, 64 KiB
  max, strict decoder, canonical encoder), `esadapt.go` (ES → events,
  AUTH → verdict, `ESConfig` zero value = off), `esbridge.go` (one helper
  connection). Tests cover round trips, 52 rejection cases, 23 golden
  fixtures (`testdata/esproto/`, the byte contract for the helper), a
  hand-assembled frame, a fuzz target (1.1 M executions clean) and bridge
  sessions over `net.Pipe`. Nothing in `telemetry_darwin.go` or
  `respond_darwin.go` calls this code yet.
- **Reference only, not built, untested:**
  `macos-es-helper/` (C helper, Swift activator, entitlement plists, MDM
  profile with system-extension policy, Full Disk Access and managed
  background item payloads).
- **Needed before it can be switched on:**
  1. Apple grants the entitlement.
  2. The architect records the rule-5 decision (design doc §9: exec-only
     blocking, fail-open on deadline).
  3. The windows lane adds policy keys `telemetry.macos_es` and
     `respond.pre_exec_block`, both default false, and core documents
     them (§8).
  4. The release lane adds the app bundle, provisioning profiles, a macOS
     CI job and the MDM profile (§10).
  5. The macos lane's next slice: the darwin wiring (socket, peer check,
     hand-off to the emitter and block list, cache flush on block-list
     change) and the Mac test plan (§11).

## 3. pf isolation: how it works

- Rules (golden copy in `internal/sensors/esf/testdata/isolation.pf.golden`):
  loopback, every `respond.allow_hosts` prefix both ways, DNS only to the
  resolvers in `/etc/resolv.conf` (so the agent can look up its server's
  name; not DNS to any server), DHCP, IPv6 neighbour discovery, then
  `block drop quick all`. All pass rules are stateless: there is no
  blanket "established" rule that would keep an attacker's open session
  alive. Isolate also flushes the pf state table for the same reason.
- **Anchor name `com.apple/000.com.securityiq.isolation`, not
  `com.securityiq.isolation`.** pf only evaluates an anchor that the main
  ruleset refers to. We never edit `/etc/pf.conf`, and the stock file
  refers only to `com.apple/*`. A top-level anchor would load without
  error and filter nothing. Before loading, the agent checks that the
  main ruleset contains `anchor "com.apple/*"` and refuses if it does
  not. If someone has added their own `pass quick` rules before that
  line in `/etc/pf.conf`, those rules win.
- Empty `allow_hosts` is refused, as on the other OSes.
- Restart: the neutral `isolation_state.go` re-applies the isolation at
  start-up. On a Mac this reloads the anchor and takes a new pf token (the
  old one is released). It also covers a reboot: pf anchors do not survive
  a reboot, but the agent puts them back when it starts.
- Release flushes only our anchor and drops only our pf reference. If
  something else (a VPN client) had pf enabled, pf stays enabled for it.

## 4. Test on a MacBook with devcp

Follow `agent/securityiq-agent/cmd/devcp/README.md` sections 1–3 (Mac
commands) to build both programs from `feature/endpoint-agent` (the macOS lane is merged there), start `devcp serve` in
Terminal window 1, and start the agent with `sudo` in window 2. Use window 3
for the commands below. Wherever the README writes `.\devcp.exe`, use
`./devcp`.

### 4.0 Unit tests on the Mac (no root needed)

```sh
cd ~/src/securityiq/agent/securityiq-agent
go test ./internal/sensors/esf ./internal/modules/telemetry ./internal/modules/respond
```

**Pass:** all `ok`. This runs the macOS-only tests: the live process list,
kill of a child `sleep`, a file created in a watched folder, a TCP listener
opened by the test seen as `network_listen` with the test's own pid, health
degraded naming only `dns_query` when the policy asks for it, and the live
`/var/run/utmpx` parsing (signature found). Add `-v -run Utmpx` to see how
many records it read.

### 4.1 Policy for the Mac

```sh
mkdir -p ~/siq-watch
cp examples/test-policy.json examples/mac-policy.json
```

Edit `examples/mac-policy.json` and replace the `telemetry` line with
(use your own user name in the path; one line in the file):

```json
"telemetry": { "enabled": true, "poll_interval_seconds": 2,
  "event_types": ["process_start", "process_exit", "file_create", "file_delete", "file_rename", "fim_change",
                  "network_connect", "network_listen", "logon", "logoff"],
  "fim": { "paths": ["/Users/YOUR-NAME/siq-watch"] } },
```

```sh
./devcp policy first examples/mac-policy.json
./devcp devices
```

**Pass:** `POLICY-ACK`. In `devices`, `telemetry` and `respond` are
**healthy**. Then add `"dns_query"` to `event_types`, load the policy again,
and check that `telemetry` turns **degraded** with a detail that names
`dns_query` and nothing else. Remove it again.

### 4.2 Process and file events

```sh
./devcp events -f            # leave running in window 3
# in a 4th window:
/bin/sleep 5
echo hello > ~/siq-watch/a.txt
mv ~/siq-watch/a.txt ~/siq-watch/b.txt
rm ~/siq-watch/b.txt
```

**Pass:** within about 2 seconds, `process_start` for `sleep` with path
`/bin/sleep` and a SHA-256, then `process_exit` about 5 seconds later.
`file_create`, `file_rename` (old and new path) and `file_delete` for the
files in `siq-watch`.

### 4.2a Network events

```sh
./devcp events -f            # leave running in window 3
# in window 4: an outbound connection
curl -sS -o /dev/null https://www.apple.com
# a listener, then a connection to it from another machine (or skip that part)
nc -l 7777                   # leave running
# from a second machine on the network:  nc <mac-ip> 7777
# compare with what the kernel lists:
netstat -anv -p tcp | grep -E '7777|\.443 '
```

**Pass:** within about 5 seconds of each step:

- `network_connect`, `protocol tcp`, `direction outbound`, destination the
  Apple address on port 443, with `process_name curl`, `process_path
  /usr/bin/curl` and your user name, `raw_event.state` `ESTABLISHED` or
  `TIME_WAIT` (curl is gone by then; the pid is still there and the name
  may be missing if curl exited before the poll; run
  `curl -sS -o /dev/null --limit-rate 20k https://www.apple.com/library/test/success.html`
  or a large download to keep it alive longer).
- `network_listen` on port 7777 (`source_port 7777`), with `process_name nc`.
- From the second machine: `network_connect` `direction inbound`, source
  the other machine's address, destination port 7777, process `nc`.
- The pid in each event matches the pid column of `netstat -anv` for the
  same line.

When the agent starts, it also reports every socket that is already open,
marked `raw_event.snapshot = true`; that is expected.

### 4.2b Logon and logoff

```sh
ssh localhost                # needs Remote Login on (System Settings > General > Sharing); or open a new Terminal tab
exit
last | head -3               # the same session as macOS records it
```

**Pass:** `logon` for your user with `tty` `ttys00N` (and `logon_type
remote`, `remote_host` such as `::1` or `localhost` for ssh; `network.source_ip`
is set only when it is an address) within about 2
seconds, then `logoff` for the same tty when you exit. Locking and
unlocking the screen produce **no** events (expected; see section 2).

### 4.3 Block a program

```sh
cp /bin/sleep /tmp/siq-test
./devcp send first BLOCK_PROCESS processName=siq-test expiresAt=+3m
/tmp/siq-test 60
```

**Pass:** `SUCCEEDED`; `/tmp/siq-test` is killed within about 2 seconds
(the shell reports that it was killed); `./devcp events -type response_action`
shows `status=blocked`, `trigger=blocklist_enforcement`. After 3 minutes
15 seconds: `trigger=block_expired`, and `/tmp/siq-test 5` runs to the
end.

### 4.4 Terminate one process

```sh
/bin/sleep 300 &  echo $!        # note the pid
./devcp send first TERMINATE_PROCESS pid=<pid> processName=sleep
./devcp send first TERMINATE_PROCESS pid=1 processName=launchd
```

**Pass:** the first `SUCCEEDED` and the `sleep` is gone. The second
`FAILED` with "refused".

### 4.5 Quarantine and restore

```sh
echo test > ~/siq-watch/q.txt
shasum -a 256 ~/siq-watch/q.txt
./devcp send first QUARANTINE_FILE path=$HOME/siq-watch/q.txt sha256=<hash>
sudo ls -l /var/tmp/siq-agent-state/modules/respond/quarantine
./devcp send first RESTORE_FILE quarantineId=<id from the result>
```

**Pass:** the file disappears, appears in the quarantine folder as
`-rw-------` owned by root, and comes back on restore.

### 4.6 Isolation: only on a Mac you can recover

> **Warning.** Isolation cuts the Mac off the network, except devcp on
> the same Mac. It **survives stopping the agent**, and the agent puts it
> back when it starts again, even after a reboot. Do this on a **spare
> Mac or a macOS virtual machine** (for example UTM on Apple silicon, with
> a snapshot), **not on your main laptop**. Close anything that needs the
> network first. You need local access to the machine (keyboard and
> screen, or the UTM window), not SSH or screen sharing.

```sh
sudo pfctl -s rules | grep 'com.apple'     # must show: anchor "com.apple/*" all
./devcp send first ISOLATE_ENDPOINT
curl -m 5 -sS https://www.apple.com -o /dev/null; echo "exit $?"
sudo pfctl -a com.apple/000.com.securityiq.isolation -s rules
./devcp devices
```

**Pass:** `SUCCEEDED`; `curl` fails (non-zero exit); the anchor lists the
rules ending in `block drop quick all`; `devices` shows `ISOLATED true` and
LAST SEEN keeps updating.

Then stop the agent (Ctrl+C), start it again with the same command, and
check that `curl` still fails (isolation re-applied). Release:

```sh
./devcp send first RELEASE_ISOLATION
curl -m 5 -sS https://www.apple.com -o /dev/null; echo "exit $?"
```

**Pass:** `SUCCEEDED`, `ISOLATED false`, `curl` exit 0.

**If release fails, recover by hand** (in this order):

```sh
sudo rm /var/tmp/siq-agent-state/modules/respond/isolation-intent.json
sudo pfctl -a com.apple/000.com.securityiq.isolation -F rules
```

The first line stops the agent from re-applying isolation when it starts
(the path is under the agent's `--state` folder). If the
network is still blocked, `sudo pfctl -d` turns pf off completely (also for
anything else that used it); a reboot without the agent also clears it.

### 4.7 CPU and memory

Use the Mac line in README section 4 f) for 30 minutes with the
`mac-policy.json` policy loaded. **Pass:** average CPU under 2, memory
under 150 MB. Paste the CSV in the PR.

## 5. Requests to other lanes (nothing changed outside this lane)

- **windows (neutral policy), core, release, architect:** Endpoint
  Security requests, listed in `macos-endpoint-security.md` §8–§10
  (round 3).

- **core:** `docs/agent/STATUS.md` row "telemetry + respond, macOS" can
  move from "Not started" to "Built in user mode; needs a Mac test (this
  file, section 4)". The comments in `cmd/agent/modules.go` can say
  "windows + linux + macos lanes". `cmd/devcp/README.md` "What does not
  work yet" can drop the Mac line for blocking (a) and isolation (e), and
  point to section 4 here.
- **core / architect:** the macOS anchor name differs from the one first
  planned (`com.securityiq.isolation`); see section 3 for why. Please
  record it if a decision note is wanted.
- **windows (neutral telemetry):** none now. Round 2 made the macOS
  sensor report degraded only for missing event types or failing sources,
  so the earlier request for a "working with known gaps" state is
  withdrawn.
- **core:** `docs/agent/STATUS.md` can list macOS `network_connect`,
  `network_listen`, `logon`, `logoff` as built (Mac test pending, section
  4.2a/4.2b), and `dns_query` / `image_load` as not available on macOS
  without a Network Extension / ES.
