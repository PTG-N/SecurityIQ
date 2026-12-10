package prevent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// SR2-08: an archive that could not be fully inspected is never reported
// clean. Every case hides the harmless test marker (sample()) where the
// scanner cannot reach it, or holds no marker at all.

func hasRule(r FileResult, rule string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return f, true
		}
	}
	return Finding{}, false
}

// noise returns n incompressible, deterministic bytes.
func noise(n int) []byte {
	b := make([]byte, n)
	x := uint64(0x9e3779b97f4a7c15)
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

func TestArchiveUnscannableEachLimit(t *testing.T) {
	e := markerEngine(t)
	slow := markerEngine(t)
	slow.now = steppingClock(time.Second)

	many := manyMembers(1000)
	many = append(many, member{name: "payload.dat", data: sample()}) // the 1,001st member

	deep := mkZip(t, member{name: "payload.dat", data: sample()})
	for i := 0; i < 3; i++ { // depth 4
		deep = mkZip(t, member{name: fmt.Sprintf("l%d.zip", i), data: deep})
	}

	cases := []struct {
		name    string
		eng     *Engine
		data    []byte
		lim     Limits
		reason  string
		verdict Verdict
		rule    string
	}{
		{"members", e, mkZip(t, many...), Limits{}, ReasonMembers, VerdictIncomplete, RuleArchiveIncomplete},
		{"depth", e, deep, Limits{}, ReasonDepth, VerdictIncomplete, RuleArchiveIncomplete},
		{"time", slow, mkZip(t, member{name: "payload.dat", data: sample()}),
			Limits{Archive: ArchiveLimits{MaxDuration: time.Millisecond}}, ReasonTime, VerdictIncomplete, RuleArchiveIncomplete},
		{"total size", e, mkTar(t, member{name: "a", data: make([]byte, 3<<20)}, member{name: "b", data: make([]byte, 3<<20)},
			member{name: "payload.dat", data: sample()}),
			Limits{Archive: ArchiveLimits{MaxTotal: 4 << 20, MaxRatio: 1000}}, ReasonSize, VerdictIncomplete, RuleArchiveIncomplete},
		{"member size (tar header)", e, mkTar(t, member{name: "big.dat", data: make([]byte, 2<<20)}),
			Limits{Archive: ArchiveLimits{MaxMember: 1 << 20, MaxRatio: 1000}}, ReasonSize, VerdictIncomplete, RuleArchiveIncomplete},
		{"member size (zip)", e, mkZip(t, member{name: "big.dat", data: noise(2 << 20)}),
			Limits{Archive: ArchiveLimits{MaxMember: 1 << 20, MaxRatio: 1000}}, ReasonSize, VerdictIncomplete, RuleArchiveIncomplete},
		{"ratio", e, mkZip(t, member{name: "zeros.bin", data: make([]byte, 40<<20)}), Limits{},
			ReasonRatio, VerdictSuspicious, RuleArchiveBomb},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := scanBytesAsFile(t, tc.eng, "x.archive", tc.data, tc.lim)
			if r.Verdict == VerdictClean || r.Verdict != tc.verdict {
				t.Fatalf("verdict = %s, want %s; findings=%v", r.Verdict, tc.verdict, memberFindings(r))
			}
			if r.Archive == nil || !slices.Contains(r.Archive.Reasons, tc.reason) || r.Archive.Incomplete == "" {
				t.Fatalf("archive = %+v, want reason %q", r.Archive, tc.reason)
			}
			f, ok := hasRule(r, tc.rule)
			if !ok {
				t.Fatalf("no %s finding: %v", tc.rule, memberFindings(r))
			}
			if f.Severity != events.SevLow && f.Severity != events.SevMedium {
				t.Fatalf("severity = %s", f.Severity)
			}
			if !r.Flagged() {
				t.Fatal("not flagged")
			}
			// With ignore the finding goes, the verdict stays not clean.
			lim := tc.lim
			lim.Archive.IgnoreUnscannable = true
			r = scanBytesAsFile(t, tc.eng, "x.archive", tc.data, lim)
			if _, ok := hasRule(r, RuleArchiveIncomplete); ok || r.Verdict != tc.verdict {
				t.Fatalf("ignore: verdict=%s findings=%v", r.Verdict, memberFindings(r))
			}
			if tc.verdict == VerdictIncomplete && r.Flagged() {
				t.Fatal("ignore: flagged")
			}
		})
	}
}

func TestArchiveUnscannableEncrypted(t *testing.T) {
	e := markerEngine(t)
	cases := []struct {
		name string
		sev  events.Severity
	}{
		{"invoice.exe", events.SevMedium},
		{"run.PS1", events.SevMedium},
		{"notes.txt", events.SevLow},
	}
	for _, tc := range cases {
		r := scanBytesAsFile(t, e, "enc.zip", mkZip(t, member{name: "readme.txt", data: []byte("hi")},
			member{name: tc.name, data: sample(), enc: true}), Limits{})
		if r.Verdict != VerdictIncomplete || r.Severity != tc.sev {
			t.Fatalf("%s: verdict=%s severity=%s", tc.name, r.Verdict, r.Severity)
		}
		f, ok := hasRule(r, RuleArchiveEncrypted)
		if !ok || f.Severity != tc.sev || f.Member != tc.name {
			t.Fatalf("%s: finding = %+v", tc.name, f)
		}
		if _, ok := hasRule(r, RuleArchiveIncomplete); ok {
			t.Fatalf("%s: encrypted alone should not raise Incomplete", tc.name)
		}
		if !slices.Equal(r.Archive.Reasons, []string{ReasonEncrypted}) || r.Archive.EncryptedNames[0] != tc.name {
			t.Fatalf("%s: archive = %+v", tc.name, r.Archive)
		}
	}
	// A detection elsewhere in the archive still wins.
	r := scanBytesAsFile(t, e, "mixed.zip", mkZip(t, member{name: "m.dat", data: sample()},
		member{name: "x.exe", data: []byte("x"), enc: true}), Limits{})
	if r.Verdict != VerdictMalicious {
		t.Fatalf("mixed: %s %v", r.Verdict, memberFindings(r))
	}
	// ignore_rules dropping the finding still leaves the verdict incomplete.
	e.Hashes.ignore = map[string]string{RuleArchiveEncrypted: "test"}
	r = scanBytesAsFile(t, e, "enc.zip", mkZip(t, member{name: "x.exe", data: sample(), enc: true}), Limits{})
	if r.Verdict != VerdictIncomplete || len(r.Findings) != 0 || r.Suppressed != 1 {
		t.Fatalf("ignore_rules: %+v", r)
	}
}

func TestArchiveUnscannableCorrupt(t *testing.T) {
	e := markerEngine(t)
	// A valid outer tar holding a gzip member whose stream is broken.
	gz := mkGzip(t, "inner.dat", []byte("hello hello hello hello"))
	gz[len(gz)/2] ^= 0xff
	gz = gz[:len(gz)-6]
	r := scanBytesAsFile(t, e, "c.tar", mkTar(t, member{name: "inner.gz", data: gz}), Limits{})
	if r.Verdict != VerdictIncomplete || r.Archive == nil || !slices.Contains(r.Archive.Reasons, ReasonCorrupt) {
		t.Fatalf("corrupt: %s %+v", r.Verdict, r.Archive)
	}
}

func TestArchiveCompleteStaysClean(t *testing.T) {
	e := markerEngine(t)
	r := scanBytesAsFile(t, e, "ok.zip", mkZip(t, member{name: "a.txt", data: []byte("hi")},
		member{name: "b.tar", data: mkTar(t, member{name: "c.txt", data: []byte("x")})}), Limits{})
	if r.Verdict != VerdictClean || len(r.Archive.Reasons) != 0 || r.Archive.Incomplete != "" {
		t.Fatalf("complete: %s %+v", r.Verdict, r.Archive)
	}
}

func TestArchiveUnscannablePolicy(t *testing.T) {
	for v, ok := range map[string]bool{"": true, "report": true, "ignore": true, "Ignore": false, "drop": false} {
		p := ArchivePolicy{Unscannable: v}
		if err := p.validate(); (err == nil) != ok {
			t.Errorf("%q: err = %v", v, err)
		}
		if got := p.limits().IgnoreUnscannable; got != (v == "ignore") {
			t.Errorf("%q: ignore = %v", v, got)
		}
	}
}

// The walker counts incomplete files, emits them with "report", and never
// caches them as clean.
func TestArchiveUnscannableWalkAndModule(t *testing.T) {
	f := newFixture(t)
	f.apply(nil)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "enc.zip"), mkZip(t, member{name: "invoice.exe", data: []byte("x"), enc: true}))
	writeFile(t, filepath.Join(dir, "plain.txt"), []byte("hello"))
	res := f.m.Execute(context.Background(), scanCmd(dir))
	out, _ := json.Marshal(res.Output)
	var got struct {
		Incomplete int `json:"incomplete"`
		Findings   []struct {
			Verdict string `json:"verdict"`
			Rule    string `json:"rule"`
		} `json:"findings"`
	}
	_ = json.Unmarshal(out, &got)
	if got.Incomplete != 1 || len(got.Findings) != 1 || got.Findings[0].Verdict != "incomplete" ||
		got.Findings[0].Rule != RuleArchiveEncrypted {
		t.Fatalf("scan output = %s (%s)", out, res.Detail)
	}
	var ev *events.Event
	for _, e := range eventsOf(f.rt, events.ScanResult) {
		if e.File != nil && filepath.Base(e.File.Path) == "enc.zip" {
			e := e
			ev = &e
		}
	}
	if ev == nil || ev.Raw["verdict"] != "incomplete" || ev.Severity != events.SevMedium {
		t.Fatalf("event = %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	arch, _ := ev.Raw["archive"].(map[string]interface{})
	if rs, _ := arch["reasons"].([]interface{}); len(rs) != 1 || rs[0] != ReasonEncrypted {
		t.Fatalf("archive raw = %+v", arch)
	}
	if len(eventsOf(f.rt, events.Detection)) != 0 {
		t.Fatal("incomplete archive raised a detection")
	}

	// Never cached as clean.
	c := NewScanCache([32]byte{}, CacheConfig{})
	e := markerEngine(t)
	p := filepath.Join(dir, "enc.zip")
	if r := e.ScanFile(p, Limits{Archive: ArchiveLimits{IgnoreUnscannable: true}}, &scanBuffer{cache: c}); r.Verdict != VerdictIncomplete || c.Len() != 0 {
		t.Fatalf("cache: %s len=%d", r.Verdict, c.Len())
	}
}
