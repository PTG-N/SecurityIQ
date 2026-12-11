package module

import (
	"sort"
	"time"
)

// Isolation methods a module may report (IsolationStatus.Method). The
// closed set is mirrored in docs/agent/WIRE.md and in the server's
// heartbeat ingestion.
const (
	IsolationWFP   = "wfp"   // Windows Filtering Platform filters
	IsolationNetsh = "netsh" // Windows Firewall rules (netsh fallback)
	IsolationNft   = "nft"   // Linux nftables table
	IsolationPF    = "pf"    // macOS pf anchor
)

// IsolationStatus is a module's own report of network isolation, sent in
// every heartbeat (controlplane.Heartbeat.Isolation).
type IsolationStatus struct {
	// Isolated is true while an isolation is commanded and not released:
	// for respond, exactly while its persisted isolation record exists
	// (so it survives restarts and is re-asserted at start). A failure to
	// enforce it is reported in the module's health, not here.
	Isolated bool
	// Since is when the isolation took effect (zero when not isolated or
	// unknown).
	Since time.Time
	// Method is the mechanism enforcing it now: IsolationWFP, IsolationNetsh,
	// IsolationNft or IsolationPF; empty when not isolated or not applied
	// since start (for example a failed re-apply).
	Method string
}

// IsolationReporter is optionally implemented by the module that owns
// network isolation (respond). IsolationStatus returns nil when the module
// cannot tell (not started); the heartbeat then carries no isolation
// report and the server falls back to command history.
type IsolationReporter interface {
	IsolationStatus() *IsolationStatus
}

// IsolationStatus merges the reports of every module implementing
// IsolationReporter: the first (by name) that says isolated wins; otherwise
// "not isolated" if at least one module reported; nil if none did. A panic
// in a reporter counts as no report.
func (r *Registry) IsolationStatus() *IsolationStatus {
	r.mu.RLock()
	names := append([]string(nil), r.order...)
	r.mu.RUnlock()
	sort.Strings(names)
	var out *IsolationStatus
	for _, name := range names {
		rep, ok := r.get(name).(IsolationReporter)
		if !ok {
			continue
		}
		var s *IsolationStatus
		if err := r.guard(name, func() error { s = rep.IsolationStatus(); return nil }); err != nil || s == nil {
			continue
		}
		if s.Isolated {
			c := *s
			return &c
		}
		if out == nil {
			out = &IsolationStatus{}
		}
	}
	return out
}
