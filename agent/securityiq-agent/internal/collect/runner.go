package collect

import (
	"os"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// AgentVersion is stamped at build time via -ldflags.
var AgentVersion = "0.1.0-dev"

// SchemaVersion versions the fact model itself. The server records it on every
// snapshot so a schema change never silently reinterprets historical evidence.
const SchemaVersion = "1.0.0"

// Sweep runs every platform collector and returns a complete snapshot.
// A failing collector degrades one table; it never aborts the sweep.
func Sweep(deviceID string) *Snapshot {
	return sweep(deviceID, nil)
}

// SweepTables collects only the named tables (a table this platform does not
// collect is absent from the snapshot, which the rule engine reads as not
// applicable). The config module uses it to re-run one posture check after a
// change without a full sweep (docs/agent/CONFIG-ENFORCEMENT.md 4.1).
func SweepTables(deviceID string, names ...string) *Snapshot {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	return sweep(deviceID, want)
}

func sweep(deviceID string, only map[string]bool) *Snapshot {
	host, _ := os.Hostname()
	snap := &Snapshot{
		DeviceID:    deviceID,
		Hostname:    host,
		Platform:    Platform(),
		CollectedAt: time.Now().UTC(),
		AgentVer:    AgentVersion,
		SchemaVer:   SchemaVersion,
		Tables:      map[string]*Table{},
	}

	for _, c := range platformCollectors() {
		if only != nil && !only[c.Name()] {
			continue
		}
		start := time.Now()
		rows, err := c.Collect()
		tbl := &Table{
			Name:       c.Name(),
			Rows:       rows,
			Supported:  true,
			DurationMs: time.Since(start).Milliseconds(),
		}
		if err != nil {
			if _, unsupported := err.(ErrUnsupported); unsupported {
				tbl.Supported = false
			}
			tbl.Err = err.Error()
		}
		if tbl.Rows == nil {
			tbl.Rows = []Row{}
		}
		// Command lines can carry credentials (installers pass enrolment
		// tokens on the command line); never record them in a snapshot.
		for _, row := range tbl.Rows {
			if cmd, ok := row["cmdline"].(string); ok {
				row["cmdline"] = events.RedactCommandLine(cmd)
			}
		}
		snap.Tables[c.Name()] = tbl
	}
	return snap
}

// TableNames lists what this platform can collect — used by `agent collect`
// and by the server to know what a device is capable of reporting.
func TableNames() []string {
	names := make([]string, 0)
	for _, c := range platformCollectors() {
		names = append(names, c.Name())
	}
	return names
}
