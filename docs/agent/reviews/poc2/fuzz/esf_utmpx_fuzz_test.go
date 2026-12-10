// Fuzz harness (security review 2). Copy into internal/sensors/esf/:
//
//	go test -run XXX -fuzz FuzzParseUtmpx -fuzztime 60s ./internal/sensors/esf/
package esf

import (
	"testing"
	"time"
)

func FuzzParseUtmpx(f *testing.F) {
	f.Add(make([]byte, 628*2))
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, err := ParseUtmpx(b)
		if err != nil {
			return
		}
		var lt LogonTracker
		for _, c := range lt.Update(recs, time.Now()) {
			ev := LogonEvent(c)
			_ = ev
		}
	})
}
