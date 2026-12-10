// Package esf holds the macOS sensors and responders behind the telemetry
// and respond modules. It is owned by the macos lane.
//
// The folder is named after Apple's Endpoint Security Framework (ESF), the
// event source a commercial macOS EDR uses. ESF needs the
// com.apple.developer.endpoint-security.client entitlement, which Apple
// grants per developer team and which we do not hold yet, and it needs cgo
// (libEndpointSecurity). So nothing here uses ESF today. Everything is
// user mode, standard library only, and builds with CGO_ENABLED=0
// (CLAUDE.md rule 5):
//
//   - processes: the kern.proc.all sysctl (struct kinfo_proc) polled and
//     diffed; executable path and arguments from kern.procargs2.
//   - files: kqueue EVFILT_VNODE on a bounded set of watched directories,
//     each change confirmed by re-reading the directory.
//   - network: the net.inet.{tcp,udp}.pcblist_n sysctls (what netstat
//     reads) polled and diffed; the owner is xsocket_n.so_last_pid.
//   - logon/logoff: /var/run/utmpx (struct utmpx32 records) diffed.
//   - response: kill(2) after an identity check, and pf isolation in a
//     dedicated anchor loaded with /sbin/pfctl (fixed argument vector, no
//     shell).
//
// What polling cannot do, and ESF would: see a process that starts and exits
// between two polls, block an exec before the program runs (ES AUTH events),
// report file events system-wide without a watch per directory, and report
// image loads (NOTIFY_MMAP). DNS queries need a Network Extension (DNS
// proxy); there is no user-mode source for them.
//
// Prepared for when the entitlement is granted (design:
// docs/agent/proposals/macos-endpoint-security.md): ES itself will run in a
// separately signed system extension (the "helper"), which streams events
// to the agent over a local Unix socket. esproto.go is that stream's
// versioned, strictly validated frame format; esadapt.go maps helper
// messages to events and AUTH_EXEC requests to allow/deny verdicts (pure
// functions); esbridge.go serves one helper connection. All of it is off
// unless ESConfig enables it, and nothing calls it yet.
//
// The parsers (kinfo_proc, procargs2, pcblist_n, utmpx), the process,
// socket, session and directory differs and the pf anchor generator are
// platform-neutral so their tests run on every OS. Everything
// that calls into the kernel is in *_darwin.go files.
package esf
