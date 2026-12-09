# macOS lane: status, limits and how to test on a Mac

Status: written by the macos lane, 9 Dec 2026. Code: `lane/macos`.

Everything below runs in **user mode**, standard library only, built with
`CGO_ENABLED=0`. Nothing uses Apple's Endpoint Security framework (ES):
that needs the `com.apple.developer.endpoint-security.client` entitlement,
which we do not hold, and cgo. The code lives in
`internal/sensors/esf/` (the folder CLAUDE.md gives this lane) and in
`telemetry_darwin.go` / `respond_darwin.go`.

With this branch, the agent no longer reports `telemetry` and `respond` as
**unsupported** on a Mac. `telemetry` reports **degraded** all the time, on
purpose: it is polling, and the health detail says what it misses.

## 1. What works in user mode

| Capability | How | Limits |
| --- | --- | --- |
| `process_start`, `process_exit` | `kern.proc.all` sysctl every `poll_interval_seconds` (default 2 s, clamped 0.5–60 s), diffed; path and arguments from `kern.procargs2` | A process that starts and exits between two polls is never seen. Without root, path and arguments of other users' processes are unreadable (the event then has the 16-byte `p_comm` name only). The environment is never read. Command lines are redacted |
| `process_sha256` | SHA-256 of the executable path, cached, skipped over budget | Hashes the file at the path, not the exact image that ran (no equivalent of `/proc/<pid>/exe`) |
| `file_create`, `file_delete`, `file_rename`, `file_modify` | kqueue `EVFILT_VNODE` on the directories in `fim.paths` (recursive, at most 512 descriptors); each change named by re-reading the directory | In-place writes to a file inside a watched directory are seen at the next rescan (60 s), not at once. Files listed directly in `fim.paths` are watched themselves and seen at once. A move between two watched directories is a delete plus a create. Over 512 directories the rest is covered only by the periodic scan, and health says so |
| `fim_change` | The module's portable scanner, unchanged | Same as on other OSes |
| `TERMINATE_PROCESS` | `kill(SIGKILL)` after checking the executable name (or `p_comm`), and that the process start time is the same just before the kill | No pidfd on macOS, so check and kill are two steps; a pid would have to be reused within microseconds to slip through |
| Protect list | Neutral rules (pid ≤ 4, the agent itself) plus macOS names added in `respond_darwin.go` `init()` (launchd, kernel_task, WindowServer, loginwindow, logd, securityd, …) | The neutral code lets OS files add names, so no proposal was needed |
| `BLOCK_PROCESS`, `BLOCK_HASH` with `enforce_blocklist` | Same neutral enforcement as Windows and Linux. New processes come from the telemetry sensor through the shared feed, or from a 1 s poll of its own when telemetry is off | **After execution**: the program runs for up to about one poll interval before it is killed |
| `QUARANTINE_FILE`, `RESTORE_FILE` | The neutral quarantine store (folder 0700, files 0600) | macOS system paths (`/System`, `/usr/bin`, `/usr/lib`, …) are refused with a clear message |
| `ISOLATE_ENDPOINT`, `RELEASE_ISOLATION` | pf: a ruleset written to the agent state folder (0600) and loaded into its own anchor with `/sbin/pfctl` (fixed arguments, no shell); pf enabled with `pfctl -E`, and the token kept so release runs `pfctl -X <token>` | See section 3 |

Not collected on macOS in user mode without cgo, and named in the health
detail when the policy asks for them: `network_connect`,
`network_listen`, `dns_query`, `image_load`, `logon`, `logoff`.
(Sockets with their owning process need `proc_pidinfo` from libproc, which
needs cgo or a hand-written libSystem trampoline; we chose not to.)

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
- Network flows per process need a Network Extension, which is a separate
  entitlement.

ES also needs cgo (or an Objective-C helper), a signed and notarised
system extension, and Full Disk Access granted by MDM.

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
kill of a child `sleep`, and a file created in a watched folder.

### 4.1 Policy for the Mac

```sh
mkdir -p ~/siq-watch
cp examples/test-policy.json examples/mac-policy.json
```

Edit `examples/mac-policy.json` and replace the `telemetry` line with
(use your own user name in the path):

```json
"telemetry": { "enabled": true, "poll_interval_seconds": 2, "fim": { "paths": ["/Users/YOUR-NAME/siq-watch"] } },
```

```sh
./devcp policy first examples/mac-policy.json
./devcp devices
```

**Pass:** `POLICY-ACK`. In `devices`, `telemetry` is **degraded** with a
note about polling, and `respond` is **healthy**. Neither is
`unsupported`.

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

- **core:** `docs/agent/STATUS.md` row "telemetry + respond, macOS" can
  move from "Not started" to "Built in user mode; needs a Mac test (this
  file, section 4)". The comments in `cmd/agent/modules.go` can say
  "windows + linux + macos lanes". `cmd/devcp/README.md` "What does not
  work yet" can drop the Mac line for blocking (a) and isolation (e), and
  point to section 4 here.
- **core / architect:** the macOS anchor name differs from the one first
  planned (`com.securityiq.isolation`); see section 3 for why. Please
  record it if a decision note is wanted.
- **windows (neutral telemetry):** optional. A `SensorStatus` field (or
  a module health state) for "working as designed, with known gaps" would
  let a Mac show something other than permanent "degraded". Until then,
  degraded with a clear detail is the honest choice.
