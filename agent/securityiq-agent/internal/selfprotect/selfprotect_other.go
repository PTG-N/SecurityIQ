//go:build !windows && !linux

package selfprotect

import "errors"

// Harden on macOS: launchd's KeepAlive and the package's file modes are the
// controls (AGENT-CONTROL-GUARDRAILS.md A.6); nothing to apply here.
func Harden(o Options) (Report, error) {
	return Report{Skipped: []string{"no user-mode hardening to apply on this OS (launchd KeepAlive and file modes come from the package)"}}, nil
}

// Undo: nothing to undo.
func Undo(o Options) (Report, error) { return Report{}, nil }

// IsImmutable is not checked on this OS.
func IsImmutable(string) (bool, error) { return false, errors.New("not supported on this OS") }
