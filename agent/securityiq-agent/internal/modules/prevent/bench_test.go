package prevent

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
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
