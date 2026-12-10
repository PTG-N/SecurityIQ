package prevent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type member struct {
	name string
	data []byte
	enc  bool // set the zip "encrypted" flag
}

func mkZip(t testing.TB, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, m := range ms {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate}
		if m.enc {
			h.Flags |= 1
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mkTar(t testing.TB, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range ms {
		if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mkGzip(t testing.TB, name string, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	w.Name = name
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func markerEngine(t testing.TB) *Engine {
	t.Helper()
	return &Engine{Rules: mustCompile(t, testMarkerRule), Hashes: NewHashSet()}
}

func scanBytesAsFile(t testing.TB, e *Engine, name string, data []byte, lim Limits) FileResult {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	writeFile(t, p, data)
	return e.ScanFile(p, lim, nil)
}

func memberFindings(r FileResult) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Member+"="+f.Rule)
	}
	return out
}

func TestArchiveZipMember(t *testing.T) {
	e := markerEngine(t)
	z := mkZip(t, member{name: "readme.txt", data: []byte("hello")}, member{name: "bin/payload.dat", data: sample()})
	r := scanBytesAsFile(t, e, "a.zip", z, Limits{})
	if r.Verdict != VerdictMalicious || r.Archive == nil || r.Archive.Members != 2 || r.Archive.Incomplete != "" {
		t.Fatalf("result = %+v archive=%+v", r, r.Archive)
	}
	got := memberFindings(r)
	if len(got) != 1 || got[0] != "bin/payload.dat=SIQ_Test_Marker" || r.Findings[0].MemberSHA256 != sha(sample()) {
		t.Fatalf("findings = %v", got)
	}
	// Clean archive stays clean; archives can be switched off.
	if r := scanBytesAsFile(t, e, "c.zip", mkZip(t, member{name: "a.txt", data: []byte("hi")}), Limits{}); r.Verdict != VerdictClean {
		t.Fatalf("clean zip = %+v", r)
	}
	if r := scanBytesAsFile(t, e, "a.zip", z, Limits{Archive: ArchiveLimits{Disabled: true}}); r.Verdict != VerdictClean || r.Archive != nil {
		t.Fatalf("disabled = %+v", r)
	}
}

func TestArchiveNested(t *testing.T) {
	e := markerEngine(t)
	// gzip -> tar -> zip -> marker: three levels.
	inner := mkZip(t, member{name: "deep/marker.bin", data: sample()})
	tb := mkTar(t, member{name: "docs/a.txt", data: []byte("plain")}, member{name: "pkg/inner.zip", data: inner})
	tgz := mkGzip(t, "bundle.tar", tb)
	r := scanBytesAsFile(t, e, "bundle.tar.gz", tgz, Limits{})
	got := memberFindings(r)
	want := "bundle.tar!pkg/inner.zip!deep/marker.bin=SIQ_Test_Marker"
	if r.Verdict != VerdictMalicious || len(got) != 1 || got[0] != want {
		t.Fatalf("findings = %v (want %s), archive = %+v", got, want, r.Archive)
	}
	if r.Archive.Format != "gzip" || r.Archive.Members != 4 {
		t.Fatalf("archive = %+v", r.Archive)
	}
	// A block-listed hash of an intermediate container (the tar) is found
	// although the tar is consumed as a stream.
	hs := NewHashSet()
	addBlock(t, hs, sha(tb))
	e2 := &Engine{Hashes: hs}
	r = scanBytesAsFile(t, e2, "bundle.tar.gz", tgz, Limits{})
	if got := memberFindings(r); r.Verdict != VerdictMalicious || len(got) != 1 || !strings.HasPrefix(got[0], "bundle.tar=hash_set:") {
		t.Fatalf("container hash: %v", got)
	}
}

func addBlock(t testing.TB, hs *HashSet, hexSum string) {
	t.Helper()
	h, err := parseHash(hexSum)
	if err != nil {
		t.Fatal(err)
	}
	hs.block[h] = blockInfo{name: "Test.Block", severity: "critical", source: "hash_set:test"}
}

func TestArchiveDepthLimit(t *testing.T) {
	e := markerEngine(t)
	data := mkZip(t, member{name: "marker.bin", data: sample()})
	for i := 0; i < 5; i++ {
		data = mkZip(t, member{name: fmt.Sprintf("level%d.zip", i), data: data})
	}
	r := scanBytesAsFile(t, e, "deep.zip", data, Limits{})
	if r.Verdict != VerdictIncomplete || r.Archive == nil || !strings.Contains(r.Archive.Incomplete, "nesting deeper than 3") {
		t.Fatalf("deep = %+v %+v", r, r.Archive)
	}
	r = scanBytesAsFile(t, e, "deep.zip", data, Limits{Archive: ArchiveLimits{MaxDepth: 6}})
	if r.Verdict != VerdictMalicious {
		t.Fatalf("depth 6 = %+v %+v", r, r.Archive)
	}
}

func TestArchiveBombs(t *testing.T) {
	e := markerEngine(t)
	zeros := make([]byte, 40<<20)
	cases := []struct {
		name string
		data []byte
		lim  Limits
		want string // substring of Incomplete
		bomb bool
	}{
		// Declared ratio in the zip central directory.
		{"ratio.zip", mkZip(t, member{name: "zeros.bin", data: zeros}), Limits{}, "declares a", true},
		// Ratio enforced on the bytes actually decompressed (gzip has no
		// trustworthy declared size).
		{"ratio.gz", mkGzip(t, "zeros.bin", zeros), Limits{}, "expanded more than", true},
		// Many members.
		{"many.zip", mkZip(t, manyMembers(1200)...), Limits{}, "more than 1000 members", false},
		// Total decompressed cap.
		{"total.tar", mkTar(t, member{name: "a", data: make([]byte, 3<<20)}, member{name: "b", data: make([]byte, 3<<20)}),
			Limits{Archive: ArchiveLimits{MaxTotal: 4 << 20, MaxRatio: 1000}}, "decompressed bytes", false},
		// Time budget: the slow engine's clock advances a second per
		// reading, so a 1 ms budget is spent before the first member
		// whatever the platform's timer resolution.
		{"slow.zip", mkZip(t, member{name: "a", data: []byte("x")}), Limits{Archive: ArchiveLimits{MaxDuration: time.Millisecond}}, "time budget", false},
	}
	slow := markerEngine(t)
	slow.now = steppingClock(time.Second)
	for _, tc := range cases {
		start := time.Now()
		eng := e
		if tc.name == "slow.zip" {
			eng = slow
		}
		r := scanBytesAsFile(t, eng, tc.name, tc.data, tc.lim)
		if r.Archive == nil || !strings.Contains(r.Archive.Incomplete, tc.want) {
			t.Errorf("%s: archive = %+v, want %q", tc.name, r.Archive, tc.want)
			continue
		}
		isBomb := len(r.Findings) == 1 && r.Findings[0].Rule == RuleArchiveBomb
		if isBomb != tc.bomb || (tc.bomb && r.Verdict != VerdictSuspicious) {
			t.Errorf("%s: bomb=%v verdict=%s findings=%+v", tc.name, isBomb, r.Verdict, r.Findings)
		}
		if r.Archive.Bytes > 256<<20 {
			t.Errorf("%s: decompressed %d bytes", tc.name, r.Archive.Bytes)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s: took %s", tc.name, d)
		}
	}
	// A member over max_member is skipped without reading it all.
	r := scanBytesAsFile(t, e, "big.tar", mkTar(t, member{name: "big", data: make([]byte, 2<<20)}, member{name: "m", data: sample()}),
		Limits{Archive: ArchiveLimits{MaxMember: 1 << 20, MaxRatio: 1000}})
	if r.Archive.Skipped != 1 || r.Verdict != VerdictMalicious {
		t.Fatalf("max_member: %+v %+v", r, r.Archive)
	}
}

// steppingClock returns a clock that moves forward by step on every reading.
func steppingClock(step time.Duration) func() time.Time {
	var mu sync.Mutex
	t := time.Unix(1_700_000_000, 0)
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t = t.Add(step)
		return t
	}
}

// TestArchiveTimeBudgetClock: the budget is read from the engine's clock,
// both before a member and while its bytes flow, and a clock that does not
// move never stops a scan.
func TestArchiveTimeBudgetClock(t *testing.T) {
	frozen := time.Unix(1_700_000_000, 0)
	e := markerEngine(t)
	e.now = func() time.Time { return frozen }
	data := mkZip(t, member{name: "a", data: []byte("x")}, member{name: "marker.bin", data: sample()})
	r := scanBytesAsFile(t, e, "ok.zip", data, Limits{Archive: ArchiveLimits{MaxDuration: time.Nanosecond}})
	if r.Archive == nil || r.Archive.Incomplete != "" || r.Archive.Members != 2 || r.Verdict != VerdictMalicious {
		t.Fatalf("frozen clock: %+v %+v", r, r.Archive)
	}
	// Expires on the third reading: deadline set, member 1 starts, then
	// the budget is spent while member 1's bytes are read.
	var mu sync.Mutex
	n := 0
	e.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n >= 3 {
			return frozen.Add(time.Hour)
		}
		return frozen
	}
	r = scanBytesAsFile(t, e, "mid.zip", data, Limits{Archive: ArchiveLimits{MaxDuration: time.Minute}})
	// No verdict check: a writer that stores the marker member (Go 1.27)
	// leaves it matchable in the container's own raw scan.
	if r.Archive == nil || r.Archive.Incomplete != "archive time budget spent" || r.Archive.Members != 1 {
		t.Fatalf("mid-member expiry: %+v %+v", r, r.Archive)
	}
}

func manyMembers(n int) []member {
	out := make([]member, n)
	for i := range out {
		out[i] = member{name: fmt.Sprintf("f%04d.txt", i), data: []byte("x")}
	}
	return out
}

func TestArchiveEncryptedAndCorrupt(t *testing.T) {
	e := markerEngine(t)
	r := scanBytesAsFile(t, e, "enc.zip", mkZip(t, member{name: "secret.bin", data: sample(), enc: true}, member{name: "ok.txt", data: []byte("x")}), Limits{})
	if r.Archive.Encrypted != 1 || r.Verdict != VerdictIncomplete {
		t.Fatalf("encrypted: %+v %+v", r, r.Archive)
	}
	// Truncated archives never panic and still report what was readable.
	z := mkZip(t, member{name: "a.txt", data: bytes.Repeat([]byte("abc"), 1000)}, member{name: "m.bin", data: sample()})
	for cut := 4; cut < len(z); cut += 13 {
		_ = scanBytesAsFile(t, e, "cut.zip", z[:cut], Limits{})
	}
	tgz := mkGzip(t, "x.tar", mkTar(t, member{name: "m.bin", data: sample()}))
	for cut := 3; cut < len(tgz); cut += 5 {
		_ = scanBytesAsFile(t, e, "cut.tgz", tgz[:cut], Limits{})
	}
	// Control characters in member names are neutralised.
	r = scanBytesAsFile(t, e, "names.zip", mkZip(t, member{name: "evil\x1b[31m\nname.bin", data: sample()}), Limits{})
	if len(r.Findings) != 1 || strings.ContainsAny(r.Findings[0].Member, "\x1b\n") {
		t.Fatalf("member name = %q", r.Findings[0].Member)
	}
}

func TestArchiveMemberSHA(t *testing.T) {
	s := sha256.Sum256(sample())
	e := markerEngine(t)
	r := scanBytesAsFile(t, e, "x.tar", mkTar(t, member{name: "m", data: sample()}), Limits{})
	if len(r.Findings) != 1 || r.Findings[0].MemberSHA256 != fmt.Sprintf("%x", s) {
		t.Fatalf("findings = %+v", r.Findings)
	}
}

func TestArchivePacedByBudget(t *testing.T) {
	e := markerEngine(t)
	p := filepath.Join(t.TempDir(), "paced.zip")
	writeFile(t, p, mkZip(t, member{name: "a.txt", data: []byte("x")}, member{name: "m.bin", data: sample()}))
	calls := 0
	sb := &scanBuffer{pace: func() bool { calls++; return calls < 2 }}
	r := e.ScanFile(p, Limits{}, sb)
	if r.Archive == nil || r.Archive.Incomplete != "resource budget unavailable" || r.Verdict != VerdictIncomplete {
		t.Fatalf("paced = %+v %+v", r, r.Archive)
	}
	// An incomplete archive is never cached as clean.
	c := NewScanCache([32]byte{}, CacheConfig{})
	calls = 0
	sb = &scanBuffer{pace: func() bool { calls++; return calls < 2 }, cache: c}
	e.ScanFile(p, Limits{}, sb)
	if c.Len() != 0 {
		t.Fatal("incomplete archive cached")
	}
}

// A stored (uncompressed) member leaves the marker readable in the
// container's raw bytes too. Whether a compressor stores or deflates a
// member is its own choice (Go 1.27's deflate stores the small test sample
// that Go 1.24 compresses), so the engine reports the match once, on the
// most specific member, whichever way the member was written.
func TestArchiveStoredMemberReportedOnce(t *testing.T) {
	e := markerEngine(t)
	stored := func(ms ...member) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, m := range ms {
			f, err := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			f.Write(m.data)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	z := stored(member{name: "m.bin", data: sample()})
	if !bytes.Contains(z, sample()) {
		t.Fatal("stored zip does not hold the raw sample")
	}
	r := scanBytesAsFile(t, e, "s.zip", z, Limits{})
	if got := memberFindings(r); r.Verdict != VerdictMalicious || len(got) != 1 || got[0] != "m.bin=SIQ_Test_Marker" {
		t.Fatalf("stored zip: %v", got)
	}
	tgz := mkGzip(t, "bundle.tar", mkTar(t, member{name: "pkg/inner.zip", data: stored(member{name: "deep/marker.bin", data: sample()})}))
	r = scanBytesAsFile(t, e, "bundle.tar.gz", tgz, Limits{})
	if got := memberFindings(r); len(got) != 1 || got[0] != "bundle.tar!pkg/inner.zip!deep/marker.bin=SIQ_Test_Marker" {
		t.Fatalf("nested stored zip: %v", got)
	}
	// A match in the container outside any member (here: data appended
	// after the archive) is still reported on the container.
	r = scanBytesAsFile(t, e, "tail.zip", append(mkZip(t, member{name: "a.txt", data: []byte("x")}), sample()...), Limits{})
	if got := memberFindings(r); len(got) != 1 || got[0] != "=SIQ_Test_Marker" {
		t.Fatalf("appended marker: %v", got)
	}
}

// Member names that would escape an extraction folder ("../") are exactly
// what malicious archives use. With GODEBUG=zipinsecurepath=0 archive/zip
// returns ErrInsecurePath together with a usable reader; the members must
// still be scanned, not the whole archive skipped.
func TestArchiveInsecureMemberNamesScanned(t *testing.T) {
	t.Setenv("GODEBUG", "zipinsecurepath=0")
	e := markerEngine(t)
	r := scanBytesAsFile(t, e, "escape.zip", mkZip(t, member{name: "../../evil.bin", data: sample()}), Limits{})
	if got := memberFindings(r); r.Verdict != VerdictMalicious || len(got) != 1 || got[0] != "../../evil.bin=SIQ_Test_Marker" || r.Archive.Skipped != 0 {
		t.Fatalf("insecure names: %v %+v", got, r.Archive)
	}
}
