// Package respond is the response module: kill, block, quarantine, isolate,
// and their reversals. Module name: "respond".
//
// The platform-neutral code (this package without an OS suffix) is owned by
// the windows lane: command dispatch, the quarantine store, the persisted
// block lists, the protected-process rules, policy parsing and the
// response_action events. The OS lanes add one Responder each.
//
// # Platform hook — how an OS lane plugs in
//
// The neutral code declares
//
//	var platformResponder ResponderFactory
//
// and exactly one OS-specific file sets it in init():
//
//	//go:build linux
//
//	package respond
//
//	func init() {
//		platformResponder = newLinuxResponder
//		// Optional: add OS-critical process names (lower case).
//		criticalProcessNames["systemd"] = true
//	}
//
//	func newLinuxResponder(rt module.Runtime) (Responder, error) { ... }
//
// When no file sets it, Supported() returns an error and the registry reports
// the module as "unsupported", so every GOOS compiles without its responder.
//
// # What the neutral code guarantees before calling a Responder
//
//   - Terminate is only called after CheckTerminate passed: PID > 4, not the
//     agent's own PID, name not in criticalProcessNames. The Responder must
//     still verify, on the same process handle it kills through, that the
//     process image name equals the expected name (PID reuse).
//   - Isolate receives only parsed IP prefixes (hostnames from policy are
//     resolved first); an empty allow list is refused before the call, so an
//     isolated device can always reach its control plane.
//   - Quarantine and the block lists are handled entirely in neutral code
//     under rt.StateDir(); Responders do not touch them.
//
// # Block-list enforcement
//
// Enforcement is off by default and is switched on per device group by the
// signed policy (respond.enforce_blocklist, decision 1). Entries may carry
// an expiry (the command's expiresAt) and lift themselves then; each lift
// emits a response_action event.
//
// BLOCK_PROCESS and BLOCK_HASH are enforced in user mode: Watch reports new
// processes, the module checks name and SHA-256 against the persisted lists,
// and terminates matches through Terminate. Each kill emits a
// response_action event carrying the ID of the BLOCK command that created
// the entry. This is post-execution: the blocked program has already started
// when it is killed. Pre-execution blocking needs a file-system minifilter
// (Windows), an ESF AUTH client (macOS) or a blocking LSM/eBPF program
// (Linux); CLAUDE.md rule 5 puts those out of scope without the architect's
// written approval.
package respond

import (
	"context"
	"net/netip"

	"github.com/securityiq/agent/internal/module"
)

// Name is the module name used in events, health reports and policy.
const Name = "respond"

// ProcInfo is one running process.
type ProcInfo struct {
	PID  int64
	PPID int64
	Name string // executable file name
	Path string // full path to the image, when known
}

// Responder is the OS-specific half of the module.
type Responder interface {
	// Terminate kills pid if, and only if, its image name equals name
	// (case-insensitively on Windows). It must open the process once and
	// both verify and terminate through that handle.
	Terminate(pid int64, name string) error
	// Processes lists running processes (used to sweep existing instances
	// when a block entry is added).
	Processes() ([]ProcInfo, error)
	// Watch calls fn for every new process until ctx is cancelled (returns
	// nil) or the source fails (returns the error; the module retries).
	Watch(ctx context.Context, fn func(ProcInfo)) error
	// Isolate cuts the device off the network except for allow, DNS and
	// DHCP. It must be idempotent and leave no partial state on failure.
	Isolate(ctx context.Context, allow []netip.Prefix) error
	// ReleaseIsolation removes exactly what Isolate added and restores what
	// it changed. Releasing a device that is not isolated is not an error.
	ReleaseIsolation(ctx context.Context) error
}

// ResponderFactory builds the platform Responder once, at Start.
type ResponderFactory func(rt module.Runtime) (Responder, error)

// platformResponder is set in init() by exactly one OS-specific file.
var platformResponder ResponderFactory

// criticalProcessNames are never terminated or blocked, whatever the command
// says. Keys are lower case. OS files may add entries in init().
var criticalProcessNames = map[string]bool{
	// Windows: killing any of these crashes or destabilises the OS.
	"system":             true,
	"registry":           true,
	"smss.exe":           true,
	"csrss.exe":          true,
	"wininit.exe":        true,
	"services.exe":       true,
	"lsass.exe":          true,
	"winlogon.exe":       true,
	"svchost.exe":        true,
	"lsaiso.exe":         true,
	"memory compression": true,
}
