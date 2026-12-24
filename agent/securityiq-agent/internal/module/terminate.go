package module

import (
	"context"
	"errors"

	"github.com/securityiq/agent/internal/events"
)

// LocalTerminate is an optional Runtime capability (decision 17, SME EPP-04;
// docs/agent/BITLOCKER-RANSOMWARE.md 3.3): stop the process tree a module
// has just detected as ransomware, under signed policy, like the decision-10
// automatic quarantine. The runtime routes the call to the one registered
// TerminateProvider (respond), which takes a fresh process snapshot,
// verifies the root by pid and image, collects its descendants and refuses
// critical system processes and the agent itself. It never runs a command.
// Fails closed (ErrNoTerminate) without a running provider; the agent's
// guard refuses it in safe mode, under a kill switch or a tripped breaker,
// on a protected device and for protected processes.
type LocalTerminate interface {
	TerminateTreeDetected(ctx context.Context, root ProcessRef, d Detection) ([]TreeKill, error)
}

// TerminateProvider is implemented by the single module that terminates
// processes (respond). The runtime has stamped Detection.Module and checked
// it with ValidateAction.
type TerminateProvider interface {
	TerminateTreeDetected(ctx context.Context, root ProcessRef, d Detection) ([]TreeKill, error)
}

// LocalIsolate is an optional Runtime capability: isolate this device from
// the network because a module detected ransomware and its policy says
// `isolate: auto`. Routed to the one IsolateProvider (respond): the same
// isolation as ISOLATE_ENDPOINT, the control-plane permit kept, released by
// the usual reversal. Fails closed (ErrNoIsolate).
type LocalIsolate interface {
	IsolateDetected(ctx context.Context, d Detection) error
}

// IsolateProvider is implemented by the module that isolates (respond).
type IsolateProvider interface {
	IsolateDetected(ctx context.Context, d Detection) error
}

// ProcessRef names the root of a tree to stop. PID and Path must both
// match the live process (Path compared case-insensitively on Windows);
// StartTime, when set, must match too, so a reused pid is never killed.
type ProcessRef struct {
	PID       int64
	Name      string
	Path      string
	StartTime int64 // creation time, provider-specific units (0 = unknown)
}

// TreeKill is the outcome for one process of the tree.
type TreeKill struct {
	PID     int64  `json:"pid"`
	PPID    int64  `json:"ppid,omitempty"`
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Outcome string `json:"outcome"` // terminated | refused | gone | failed
	Detail  string `json:"detail,omitempty"`
}

// TreeKill outcomes.
const (
	KillTerminated = "terminated"
	KillRefused    = "refused"
	KillGone       = "gone"
	KillFailed     = "failed"
)

// Errors of LocalTerminate and LocalIsolate.
var (
	ErrNoTerminate = errors.New("automatic process termination is not available: no terminate provider is running")
	ErrNoIsolate   = errors.New("automatic isolation is not available: no isolation provider is running")
)

// ValidateAction checks a Detection that asks for an action other than a
// quarantine (no file hash): name, severity high or critical, module set.
func (d Detection) ValidateAction() error {
	if !detectionNameRe.MatchString(d.Name) {
		return errors.New("refused: detection name must be 1-128 letters, digits or _.:-")
	}
	if d.Severity != events.SevHigh && d.Severity != events.SevCritical {
		return errors.New("refused: only high or critical detections may act automatically")
	}
	if d.Module == "" {
		return errors.New("refused: detecting module unknown")
	}
	return nil
}
