# Proposal (release lane): tell systemd when isolation is back in force

**For:** core lane (`internal/agent`, `cmd/agent/serve.go`). **Status:** applied by the core lane 9 Dec 2026 (unit now Type=notify); was proposed
9 Dec 2026. Small, Linux-only behaviour; no contract change.

## Problem

The release lane's unit now starts the agent early
(`packaging/linux/systemd/securityiq-agent.service`: `DefaultDependencies=no`,
`After=local-fs.target`, `Before=network-pre.target`,
`Wants=network-pre.target`), as STATUS.md asked, so a device isolated by
`respond` is isolated again before the network comes up after a reboot.

But the unit is `Type=simple`. For systemd the agent is "started" as soon as
the process has been forked, so `network-pre.target` (and with it
NetworkManager, systemd-networkd, ifupdown) can go ahead **before**
`respond.Start` has run `reapplyIsolation` (`internal/modules/respond/isolation_state.go`).
The ordering is right but it only orders the fork, so a window remains.

## Design

1. `agent.Config.OnStarted func()`: called once in `Agent.Run` right after
   `a.registry.StartAll(...)` returns. `respond.Start` re-applies the recorded
   isolation synchronously (bounded by `reapplyTimeout`, 2 min), so this is
   the point where isolation is back in force. An agent that is not enrolled
   returns from `Run` before this point and never reports ready, which is
   right: there is nothing to re-apply.
2. `serve` sets `OnStarted: notifyReady` where `notifyReady` (new file
   `cmd/agent/sdnotify_linux.go`, no-op elsewhere) sends `READY=1` to
   `$NOTIFY_SOCKET` when it is set, with the standard library only:

   ```go
   //go:build linux

   func notifyReady() {
   	path := os.Getenv("NOTIFY_SOCKET")
   	if path == "" {
   		return
   	}
   	if path[0] == '@' { // abstract namespace
   		path = "\x00" + path[1:]
   	}
   	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
   	if err != nil {
   		return
   	}
   	defer c.Close()
   	_, _ = c.Write([]byte("READY=1"))
   }
   ```

   It writes one fixed string to a socket systemd created; it reads nothing
   and runs nothing (rule 1).
3. When this lands, the release lane changes the unit to
   `Type=notify`, `NotifyAccess=main`, `TimeoutStartSec=3min` (above the
   2 min re-apply bound). `Restart=always` still covers a start that never
   reports ready.

## Test

- Unit test: `OnStarted` is called once after modules start, and not at all
  when `Run` returns early (no token).
- `sdnotify_linux_test.go`: listen on a temporary `unixgram` socket, set
  `NOTIFY_SOCKET`, call `notifyReady`, read `READY=1`.
- On a VM (release lane): isolate, reboot, check with
  `systemd-analyze critical-chain network-pre.target` that the agent is on
  the chain, and that `nft list table inet securityiq_isolation` exists before the
  first DHCP request in `journalctl -b`.
