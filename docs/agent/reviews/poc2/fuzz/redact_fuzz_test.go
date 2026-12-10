// Fuzz harnesses (security review 2): the redactors must stay fast (CPU
// budget) on hostile command lines. events: copy into internal/events/;
// collect: change the package to collect and call redactValue.
//
//	go test -run XXX -fuzz FuzzRedactCommandLine -fuzztime 60s ./internal/events/
package events

import (
	"strings"
	"testing"
	"time"
)

func FuzzRedactCommandLine(f *testing.F) {
	f.Add(`curl -u admin:S3cretPass -H "Authorization: Bearer abcdefghijkl" https://x`)
	f.Add(strings.Repeat("password=", 50))
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 64<<10 {
			return
		}
		start := time.Now()
		out := RedactCommandLine(s)
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Fatalf("redaction of %d bytes took %v", len(s), d)
		}
		if out2 := RedactCommandLine(out); out2 != out {
			t.Fatalf("not idempotent:\n%q\n%q", out, out2)
		}
	})
}
