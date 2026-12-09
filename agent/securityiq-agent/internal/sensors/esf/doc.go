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
//   - response: kill(2) after an identity check, and pf isolation in a
//     dedicated anchor loaded with /sbin/pfctl (fixed argument vector, no
//     shell).
//
// What polling cannot do, and ESF would: see a process that starts and exits
// between two polls, block an exec before the program runs (ES AUTH events),
// and report file events system-wide without a watch per directory.
//
// The parsers, the process differ, the directory differ and the pf anchor
// generator are platform-neutral so their tests run on every OS. Everything
// that calls into the kernel is in *_darwin.go files.
package esf
