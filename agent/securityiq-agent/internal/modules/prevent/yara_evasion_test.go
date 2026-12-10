package prevent

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// TestJumpBudgetEvasion is the security review's PoC (SR-11,
// poc/yara_budget_evasion_test.go) as a regression test: padding made of
// repeated atom bytes in front of a real match must not hide it.
func TestJumpBudgetEvasion(t *testing.T) {
	rs := mustCompile(t, `rule evil { strings: $h = { 4D 5A 90 00 [0-1000] 50 45 00 00 } condition: $h }`)
	payload := append(append([]byte{0x4D, 0x5A, 0x90, 0x00}, make([]byte, 500)...), 0x50, 0x45, 0x00, 0x00)
	if len(rs.Scan(payload, int64(len(payload)))) != 1 {
		t.Fatal("baseline: payload alone should match")
	}
	for _, unit := range [][]byte{{0x4D, 0x5A, 0x90, 0x00}, {0x50, 0x45, 0x00, 0x00}} {
		for _, reps := range []int{64 << 10, 1 << 20} { // 256 KiB and 4 MiB of atom repeats
			pad := bytes.Repeat(unit, reps)
			buf := append(append(pad, make([]byte, 2048)...), payload...)
			start := time.Now()
			ms, incomplete := rs.ScanDetail(buf, int64(len(buf)), nil)
			if len(ms) != 1 {
				t.Errorf("padding % X x%d hides the match (incomplete=%v)", unit, reps, incomplete)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("padding % X x%d: scan took %s", unit, reps, d)
			}
		}
	}
}

// naiveMatch is a brute-force reference for a hex string with jumps.
func naiveMatch(buf []byte, frags [][]byte, jumps [][2]int) bool {
	var at func(k, p int) bool
	at = func(k, p int) bool {
		f := frags[k]
		if p < 0 || p+len(f) > len(buf) || !bytes.Equal(buf[p:p+len(f)], f) {
			return false
		}
		if k == len(frags)-1 {
			return true
		}
		for g := jumps[k][0]; g <= jumps[k][1]; g++ {
			if at(k+1, p+len(f)+g) {
				return true
			}
		}
		return false
	}
	for p := range buf {
		if at(0, p) {
			return true
		}
	}
	return false
}

// TestJumpMatcherDifferential compares the amortised matcher with the
// brute-force reference on random small alphabets, where fragments repeat
// often and windows overlap heavily.
func TestJumpMatcherDifferential(t *testing.T) {
	r := newTestRand(42)
	for iter := 0; iter < 400; iter++ {
		nf := 2 + r.IntN(3)
		var frags [][]byte
		var jumps [][2]int
		src := "rule d { strings: $h = { "
		for k := 0; k < nf; k++ {
			f := make([]byte, 2+r.IntN(2))
			for i := range f {
				f[i] = byte('a' + r.IntN(3))
			}
			frags = append(frags, f)
			for _, b := range f {
				src += fmt.Sprintf("%02X ", b)
			}
			if k < nf-1 {
				lo := r.IntN(6)
				hi := lo + r.IntN(30)
				jumps = append(jumps, [2]int{lo, hi})
				src += fmt.Sprintf("[%d-%d] ", lo, hi)
			}
		}
		src += "} condition: $h }"
		rs := mustCompile(t, src)
		buf := make([]byte, 200+r.IntN(2000))
		for i := range buf {
			buf[i] = byte('a' + r.IntN(4))
		}
		want := naiveMatch(buf, frags, jumps)
		ms, inc := rs.ScanDetail(buf, int64(len(buf)), nil)
		if got := len(ms) == 1; got != want || inc {
			t.Fatalf("iter %d: %s on %q: got %v (incomplete %v), want %v", iter, src, buf, got, inc, want)
		}
	}
}

// TestJumpBudgetIncomplete: when a hostile rule and file do exhaust the
// budget, the result says so instead of claiming clean.
func TestJumpBudgetIncomplete(t *testing.T) {
	rs := mustCompile(t, `rule j { strings: $h = { AA AA [0-4000] AA AA [0-4000] AA AA [0-4000] DD DD } condition: $h }`)
	buf := bytes.Repeat([]byte{0xAA}, 256<<10)
	start := time.Now()
	ms, inc := rs.ScanDetail(buf, int64(len(buf)), nil)
	if len(ms) != 0 || !inc {
		t.Fatalf("matches %v incomplete %v; want no match, incomplete", ms, inc)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %s", d)
	}
	e := &Engine{Rules: rs, Hashes: NewHashSet()}
	res := e.ScanBytes("hostile.bin", buf)
	if res.Verdict != VerdictSuspicious || !res.RulesIncomplete || topFinding(res).Rule != RuleScanIncomplete {
		t.Fatalf("result = %+v", res)
	}
}

// TestWideJumpMatches: a jump of the full 4096 bytes can match (the old
// per-candidate step cap made jumps wider than 4096 unmatchable).
func TestWideJumpMatches(t *testing.T) {
	rs := mustCompile(t, `rule w { strings: $h = { 11 22 33 [4096] 44 55 66 } condition: $h }`)
	buf := append(append([]byte{0x11, 0x22, 0x33}, make([]byte, 4096)...), 0x44, 0x55, 0x66)
	if len(rs.Scan(buf, int64(len(buf)))) != 1 {
		t.Fatal("full-width jump did not match")
	}
	if _, err := CompileRules(RuleSource{Name: "x", Text: `rule w { strings: $h = { 11 22 [4097] 44 55 } condition: $h }`}); err == nil {
		t.Fatal("jump over 4096 compiled")
	}
}

func newTestRand(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, seed+1)) }
