// Package collect gathers endpoint security posture as structured facts.
//
// The fact model deliberately mirrors osquery's shape — named tables of flat
// rows — so an osquery-backed collector can be dropped in later without the
// rule engine or the wire format changing.
package collect

import (
	"runtime"
	"time"
)

// Row is one record in a fact table. Values are string, float64 or bool.
type Row map[string]interface{}

// Table is a named collection of rows plus how the collection went. The
// distinction between "collected zero rows" and "could not collect" is
// load-bearing: an agent that cannot read BitLocker state has NOT proven
// non-compliance, and the rule engine must be able to tell the difference.
type Table struct {
	Name       string `json:"name"`
	Rows       []Row  `json:"rows"`
	Supported  bool   `json:"supported"`
	Err        string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// Snapshot is one complete posture sweep of a device.
type Snapshot struct {
	DeviceID    string            `json:"device_id"`
	Hostname    string            `json:"hostname"`
	Platform    string            `json:"platform"`
	CollectedAt time.Time         `json:"collected_at"`
	AgentVer    string            `json:"agent_version"`
	SchemaVer   string            `json:"schema_version"`
	Tables      map[string]*Table `json:"tables"`

	// ClockSkewMs is reported rather than corrected. The server compares
	// event_time against ingest_time and downgrades telemetry quality when
	// the device clock cannot be trusted.
	ClockSkewMs int64 `json:"clock_skew_ms"`
}

func (s *Snapshot) Table(name string) *Table {
	if s.Tables == nil {
		return nil
	}
	return s.Tables[name]
}

// Collector produces one fact table. Implementations must never block
// indefinitely and must never mutate device state.
type Collector interface {
	Name() string
	Collect() ([]Row, error)
}

// ErrUnsupported signals "this control does not exist on this platform",
// which becomes a not_applicable result rather than a failure.
type ErrUnsupported struct{ Reason string }

func (e ErrUnsupported) Error() string { return "unsupported: " + e.Reason }

// Platform returns the normalised platform identifier used in rule scoping.
func Platform() string { return runtime.GOOS }
