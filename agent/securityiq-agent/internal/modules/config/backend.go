package config

import (
	"context"
	"encoding/json"
	"errors"
)

// Backend is the fixed code of one remediation on one platform. Every path,
// registry location, key and program is a constant inside the backend;
// Params are the only input and are already within bounds.
type Backend interface {
	// Applicable returns nil, or ErrNotApplicable (wrapped with the reason)
	// when a precondition is missing (sshd not installed, Defender inactive).
	Applicable(ctx context.Context) error
	// Read returns the current value, JSON-encoded deterministically. It is
	// the record REVERT_CONFIG restores and compares against.
	Read(ctx context.Context) (json.RawMessage, error)
	// InTarget reports whether cur already is the value Apply(p) would set.
	InTarget(cur json.RawMessage, p Params) bool
	// Safe returns nil, or why applying p now could cut off the control
	// plane or lock out every administrator (CONFIG-ENFORCEMENT.md 5).
	Safe(ctx context.Context, p Params) error
	Apply(ctx context.Context, p Params) error
	// Restore puts back a value returned by Read.
	Restore(ctx context.Context, prev json.RawMessage) error
}

// ErrNotApplicable marks a missing precondition (outcome not_applicable).
var ErrNotApplicable = errors.New("not applicable")

// reportOnly is the backend of report-only remediations: it never changes
// anything (Apply and Restore refuse).
type reportOnly struct{}

func (reportOnly) Applicable(context.Context) error              { return nil }
func (reportOnly) Read(context.Context) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }
func (reportOnly) InTarget(json.RawMessage, Params) bool         { return true }
func (reportOnly) Safe(context.Context, Params) error            { return errors.New("report-only remediation") }
func (reportOnly) Apply(context.Context, Params) error           { return errors.New("report-only remediation") }
func (reportOnly) Restore(context.Context, json.RawMessage) error {
	return errors.New("report-only remediation")
}

func mustJSON(v interface{}) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only fixed structs are marshalled
	}
	return b
}
