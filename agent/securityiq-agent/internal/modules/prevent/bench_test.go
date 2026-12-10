package prevent

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// benchData is deterministic mixed content: mostly printable text with some
// binary runs, roughly like documents and scripts on an endpoint.
func benchData(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	words := []string{"the ", "file ", "power", "shell ", "data ", "key ", "encrypt", "Net.", "Web", "Client ", "\x00\x00", "MZ\x90\x00", "\r\n"}
	b := make([]byte, 0, n+16)
	for len(b) < n {
		if r.IntN(8) == 0 {
			for i := 0; i < 16; i++ {
				b = append(b, byte(r.IntN(256)))
			}
			continue
		}
		b = append(b, words[r.IntN(len(words))]...)
	}
	return b[:n]
}

func manyRules(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "rule gen%d { strings: $a = \"marker-%06d-x\" nocase $b = { 4D 5A ?? %02X [2-6] %02X 50 } condition: $a or $b }\n", i, i, i%256, (i*7)%256)
	}
	return sb.String()
}

func benchRuleSet(b *testing.B, rs *RuleSet) {
	data := benchData(16 << 20)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.Scan(data, int64(len(data)))
	}
}

// BenchmarkScanStarterRules: rules only, starter set.
func BenchmarkScanStarterRules(b *testing.B) {
	rs, err := CompileRules(starterSources(b)...)
	if err != nil {
		b.Fatal(err)
	}
	benchRuleSet(b, rs)
}

// BenchmarkScan1000Rules: rules only, 1000 generated rules (2000 strings).
func BenchmarkScan1000Rules(b *testing.B) {
	rs, err := CompileRules(append(starterSources(b), RuleSource{Name: "gen", Text: manyRules(1000)})...)
	if err != nil {
		b.Fatal(err)
	}
	benchRuleSet(b, rs)
}

// BenchmarkScanFile: end to end per file, read + SHA-256 + rules.
func BenchmarkScanFile(b *testing.B) {
	e := starterEngine(b)
	p := filepath.Join(b.TempDir(), "data.bin")
	data := benchData(16 << 20)
	writeFile(b, p, data)
	sb := &scanBuffer{}
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := e.ScanFile(p, Limits{}, sb); r.Verdict == VerdictError {
			b.Fatal(r.Reason)
		}
	}
}

// BenchmarkScanZip: end to end per zip file on disk: read, hash, expand
// (deflate) and match every member. MB/s counts uncompressed bytes.
func BenchmarkScanZip(b *testing.B) {
	e := starterEngine(b)
	var ms []member
	total := 0
	for i := 0; i < 16; i++ {
		d := benchData(1 << 20)
		ms = append(ms, member{name: fmt.Sprintf("doc%02d.txt", i), data: d})
		total += len(d)
	}
	p := filepath.Join(b.TempDir(), "bench.zip")
	writeFile(b, p, mkZip(b, ms...))
	sb := &scanBuffer{}
	b.SetBytes(int64(total))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := e.ScanFile(p, Limits{}, sb); r.Archive == nil || r.Archive.Members != 16 {
			b.Fatalf("archive = %+v", r.Archive)
		}
	}
}

// BenchmarkScanTreeCached: a scheduled rescan of 2000 unchanged small
// files, all answered by the cache (open + fstat + two salted hashes).
func BenchmarkScanTreeCached(b *testing.B) {
	dir := b.TempDir()
	for i := 0; i < 2000; i++ {
		writeFile(b, filepath.Join(dir, fmt.Sprintf("d%02d", i%20), fmt.Sprintf("f%04d.txt", i)), benchData(8<<10))
	}
	e := starterEngine(b)
	c := NewScanCache([32]byte{}, CacheConfig{})
	opts := ScanOptions{Cache: c}
	e.ScanTreeOpts(context.Background(), dir, Limits{}, nil, nil, opts) // fill
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s := e.ScanTreeOpts(context.Background(), dir, Limits{}, nil, nil, opts); s.Cached != 2000 {
			b.Fatalf("cached = %d", s.Cached)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*2000), "ns/file")
}

// BenchmarkScanTreeUncached is the same tree without the cache.
func BenchmarkScanTreeUncached(b *testing.B) {
	dir := b.TempDir()
	for i := 0; i < 2000; i++ {
		writeFile(b, filepath.Join(dir, fmt.Sprintf("d%02d", i%20), fmt.Sprintf("f%04d.txt", i)), benchData(8<<10))
	}
	e := starterEngine(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.ScanTree(context.Background(), dir, Limits{}, nil, nil)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*2000), "ns/file")
}

// BenchmarkScanPEWithModuleRules: a 4 MB PE through rules that use the pe
// and math modules (parse once, imports, sections, entropy).
func BenchmarkScanPEWithModuleRules(b *testing.B) {
	rs, err := CompileRules(append(starterSources(b), RuleSource{Name: "exe", Text: exeRules})...)
	if err != nil {
		b.Fatal(err)
	}
	pe := buildPE(b, peOpts{noisyText: true, overlay: 4 << 20})
	b.SetBytes(int64(len(pe)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.Scan(pe, int64(len(pe)))
	}
}

// TestScanMemoryPerScan measures heap growth of one 16 MB file scan and of
// one archive scan, against the 150 MB agent budget. Run with -v to see
// the numbers (recorded in docs/agent/proposals/prevent-clamav-parity.md).
func TestScanMemoryPerScan(t *testing.T) {
	if testing.Short() {
		t.Skip("memory measurement")
	}
	e := starterEngine(t)
	dir := t.TempDir()
	big := filepath.Join(dir, "big.bin")
	writeFile(t, big, benchData(16<<20))
	var ms []member
	for i := 0; i < 16; i++ {
		ms = append(ms, member{name: fmt.Sprintf("m%02d", i), data: benchData(4 << 20)})
	}
	inner := mkZip(t, member{name: "inner.bin", data: benchData(4 << 20)})
	ms = append(ms, member{name: "nested.zip", data: inner})
	zp := filepath.Join(dir, "big.zip")
	writeFile(t, zp, mkZip(t, ms...))
	measure := func(name, path string) {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		sb := &scanBuffer{}
		r := e.ScanFile(path, Limits{}, sb)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d MB allocated during the scan, heap in use after %d MB (verdict %s)",
			name, alloc>>20, after.HeapInuse>>20, r.Verdict)
		runtime.KeepAlive(sb)
		if after.HeapInuse > 150<<20 {
			t.Errorf("%s: heap %d MB over the 150 MB budget", name, after.HeapInuse>>20)
		}
	}
	measure("16 MB file", big)
	measure("68 MB zip (16 x 4 MB + nested)", zp)
}
