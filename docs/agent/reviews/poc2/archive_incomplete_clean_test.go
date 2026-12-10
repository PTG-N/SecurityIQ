// PoC (security review 2, 11 Dec 2026, SR2-08). NOT part of the build.
// Copy into internal/modules/prevent/ of a TEMPORARY copy of the agent tree
// (it reuses the helpers of archive_test.go) and run:
//
//	go test -run TestPoC2 -v ./internal/modules/prevent/
package prevent

import (
	"fmt"
	"testing"
)

// An archive whose malicious member sits past a limit (member count, depth)
// is reported CLEAN; only archive.incomplete says that it was not all read.
// Contrast SR-11's fix: an exhausted rule budget is reported suspicious.
func TestPoC2ArchiveLimitHidesMember(t *testing.T) {
	e := markerEngine(t)
	// 1. Member-count limit (default 1000).
	ms := make([]member, 0, 1001)
	for i := 0; i < 1000; i++ {
		ms = append(ms, member{name: fmt.Sprintf("f%04d.txt", i), data: []byte("x")})
	}
	ms = append(ms, member{name: "payload.dat", data: sample()})
	r := scanBytesAsFile(t, e, "many.zip", mkZip(t, ms...), Limits{})
	t.Logf("1001 members, marker last: verdict=%s incomplete=%q findings=%v", r.Verdict, r.Archive.Incomplete, memberFindings(r))
	// 2. Depth limit (default 3): zip in zip in zip in zip.
	z := mkZip(t, member{name: "payload.dat", data: sample()})
	for i := 0; i < 3; i++ {
		z = mkZip(t, member{name: fmt.Sprintf("l%d.zip", i), data: z})
	}
	r = scanBytesAsFile(t, e, "deep.zip", z, Limits{})
	t.Logf("depth 4: verdict=%s incomplete=%q findings=%v", r.Verdict, r.Archive.Incomplete, memberFindings(r))
	// 3. Encrypted member (classic phishing delivery).
	r = scanBytesAsFile(t, e, "enc.zip", mkZip(t, member{name: "invoice.exe", data: sample(), enc: true}), Limits{})
	t.Logf("encrypted member: verdict=%s encrypted=%d findings=%v", r.Verdict, r.Archive.Encrypted, memberFindings(r))
}
