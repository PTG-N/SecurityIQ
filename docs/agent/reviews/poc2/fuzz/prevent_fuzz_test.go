// Fuzz harnesses (security review 2) for prevent: the YARA-subset compiler
// and matcher, and archive expansion. Copy into internal/modules/prevent/ of
// a TEMPORARY tree (reuses archive_test.go / yara_test.go helpers):
//
//	go test -run XXX -fuzz FuzzCompileRules -fuzztime 60s ./internal/modules/prevent/
package prevent

import (
	"testing"
	"time"
)

func FuzzCompileRules(f *testing.F) {
	f.Add(testMarkerRule, []byte("hello"))
	f.Add(`rule a { strings: $h = { 4D 5A [0-100] 50 45 } $s = "abc" nocase wide condition: $h and #s > 2 and uint16(0) == 0x5A4D }`, []byte("MZ....PE abc"))
	f.Add(`rule b { strings: $r = /ab+c/ condition: any of them and filesize < 100KB }`, []byte("abbbc"))
	f.Fuzz(func(t *testing.T, src string, data []byte) {
		rs, err := CompileRules(RuleSource{Name: "f", Text: src})
		if err != nil {
			return
		}
		start := time.Now()
		_ = rs.Scan(data, int64(len(data)))
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("scan of %d bytes took %v", len(data), d)
		}
	})
}

func FuzzArchiveScan(f *testing.F) {
	f.Add(mkZip(f, member{name: "a.txt", data: []byte("hello")}))
	f.Add(mkTar(f, member{name: "a.txt", data: []byte("hello")}))
	f.Add(mkGzip(f, "a.txt", mkTar(f, member{name: "b", data: sample()})))
	f.Fuzz(func(t *testing.T, data []byte) {
		e := markerEngine(t)
		start := time.Now()
		r := scanBytesAsFile(t, e, "f.bin", data, Limits{})
		if d := time.Since(start); d > 35*time.Second {
			t.Fatalf("archive scan took %v (budget 30 s)", d)
		}
		_ = r
	})
}
