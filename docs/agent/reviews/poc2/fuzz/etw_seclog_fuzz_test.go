// Fuzz harness (security review 2). Copy into internal/sensors/etw/ of a
// TEMPORARY tree: go test -run XXX -fuzz FuzzParseSecEvent -fuzztime 60s ./internal/sensors/etw/
package etw

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzParseSecEvent(f *testing.F) {
	ms, _ := filepath.Glob("testdata/sec*.xml")
	for _, m := range ms {
		if b, err := os.ReadFile(m); err == nil {
			f.Add(string(b))
		}
	}
	f.Fuzz(func(t *testing.T, doc string) {
		e, err := ParseSecEvent(doc)
		if err != nil {
			return
		}
		_ = e.Account()
		_ = LogonTypeName(e.LogonType)
		_ = FailureReason(e.Status, e.SubStatus)
	})
}
