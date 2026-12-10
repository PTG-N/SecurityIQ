// Fuzz harness (security review 2): parsed Security-log XML through the
// logon mapper must always yield a valid event. Copy into
// internal/modules/telemetry/: go test -run XXX -fuzz FuzzSecLogonMapper -fuzztime 60s ./internal/modules/telemetry/
package telemetry

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sensors/etw"
)

func FuzzSecLogonMapper(f *testing.F) {
	ms, _ := filepath.Glob("../../sensors/etw/testdata/sec*.xml")
	for _, m := range ms {
		if b, err := os.ReadFile(m); err == nil {
			f.Add(string(b))
		}
	}
	m := newSecLogonMapper(true)
	f.Fuzz(func(t *testing.T, doc string) {
		e, err := etw.ParseSecEvent(doc)
		if err != nil {
			return
		}
		ev, ok := m.Map(e, time.Now())
		if !ok {
			return
		}
		ev.ID, ev.DeviceID, ev.Module = "k", "DEV-1", "telemetry"
		if ev.Severity == "" {
			ev.Severity = "info"
		}
		if err := ev.Validate(); err != nil {
			t.Fatalf("invalid event from Security log: %v", err)
		}
	})
}
