package detrules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// libraryDir is the repository's detection library.
var libraryDir = filepath.Join("..", "..", "..", "..", "content", "detections")

type manifest struct {
	Format  string                    `json:"format"`
	Version string                    `json:"version"`
	Total   int                       `json:"total"`
	Counts  map[string]map[string]int `json:"counts"`
	Rules   map[string]struct {
		Rule       string `json:"rule"`
		RuleSHA256 string `json:"rule_sha256"`
		Test       string `json:"test"`
		TestSHA256 string `json:"test_sha256"`
		Platform   string `json:"platform"`
		Tactic     string `json:"tactic"`
		Technique  string `json:"technique"`
	} `json:"rules"`
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type libRule struct {
	c    *Compiled
	test *TestFile
}

func loadLibrary(t *testing.T) (manifest, map[string]libRule) {
	t.Helper()
	var m manifest
	b, err := os.ReadFile(filepath.Join(libraryDir, "library.json"))
	if err != nil {
		t.Fatalf("library manifest: %v", err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]libRule{}
	// Every rule file and every test file on disk must be in the manifest.
	for _, plat := range []string{"windows", "linux", "darwin"} {
		names, _ := filepath.Glob(filepath.Join(libraryDir, "rules", plat, "*.json"))
		for _, p := range names {
			id := strings.TrimSuffix(filepath.Base(p), ".json")
			if _, ok := m.Rules[id]; !ok {
				t.Errorf("%s is not in library.json (run node tools/detection-content/manifest.mjs)", p)
			}
		}
	}
	tests, _ := filepath.Glob(filepath.Join(libraryDir, "tests", "*.json"))
	for _, p := range tests {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		if _, ok := m.Rules[id]; !ok {
			t.Errorf("test file %s has no rule", p)
		}
	}
	for id, e := range m.Rules {
		rp, tp := filepath.Join(libraryDir, e.Rule), filepath.Join(libraryDir, e.Test)
		if fileSHA(t, rp) != e.RuleSHA256 || fileSHA(t, tp) != e.TestSHA256 {
			t.Errorf("%s: library.json is stale (run node tools/detection-content/manifest.mjs)", id)
		}
		rb, _ := os.ReadFile(rp)
		r, err := ParseRule(rb)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if r.ID != id || r.Attack.Tactic != e.Tactic || r.Attack.Technique != e.Technique || !contains(r.Platforms, e.Platform) {
			t.Errorf("%s: manifest entry does not match the rule", id)
		}
		tb, err := os.ReadFile(tp)
		if err != nil {
			t.Errorf("%s: no test case (a rule without a test case is not released): %v", id, err)
			continue
		}
		tf, err := ParseTestFile(tb)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if tf.Rule != id {
			t.Errorf("%s: test file names rule %s", id, tf.Rule)
		}
		c, _ := Compile(r)
		out[id] = libRule{c: c, test: tf}
	}
	return m, out
}

// TestLibrary is the CI gate of DETECTION-CONTENT.md 2.4 on the device
// evaluator: every rule is valid and has a test case, every fire case fires
// it exactly once, every benign case does not, and no rule misfires on
// another rule's cases.
func TestLibrary(t *testing.T) {
	m, lib := loadLibrary(t)
	if len(lib) != m.Total || m.Total < 60 {
		t.Fatalf("library holds %d valid rules (manifest %d); at least 60 are required", len(lib), m.Total)
	}
	windows := 0
	for _, l := range lib {
		if contains(l.c.Rule.Platforms, "windows") {
			windows++
		}
	}
	if windows < 60 {
		t.Errorf("only %d Windows rules; at least 60 are required", windows)
	}
	byPlatform := map[string][]*Compiled{}
	ids := make([]string, 0, len(lib))
	for id := range lib {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, p := range lib[id].c.Rule.Platforms {
			byPlatform[p] = append(byPlatform[p], lib[id].c)
		}
	}
	for _, id := range ids {
		l := lib[id]
		for _, f := range CheckTestFile(l.c, byPlatform[l.c.Rule.Platforms[0]], l.test) {
			t.Error(f)
		}
	}
	// The SME's Phase 1 behaviours each have a rule.
	for _, want := range []string{"T1059.001", "T1547.001", "T1003.001", "T1021.002", "T1204.002", "T1505.003"} {
		found := false
		for _, l := range lib {
			if l.c.Rule.Attack.Technique == want {
				found = true
			}
		}
		if !found {
			t.Errorf("no rule for SME Phase 1 technique %s", want)
		}
	}
}

// TestLibraryRuleSet: the whole library, wrapped as a rule set, is accepted.
func TestLibraryRuleSet(t *testing.T) {
	_, lib := loadLibrary(t)
	var rules []json.RawMessage
	for _, l := range lib {
		r := *l.c.Rule
		r.Lifecycle = "active"
		b, _ := json.Marshal(r)
		rules = append(rules, b)
	}
	doc, _ := json.Marshal(map[string]interface{}{
		"format": RuleSetFormat, "version": "dr-1", "issued_at": "2026-12-24T00:00:00Z", "library_version": "1.0.0",
		"rules": rules, "exceptions": []interface{}{},
	})
	s, err := ParseRuleSet(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Compiled) != len(lib) {
		t.Fatalf("compiled %d of %d", len(s.Compiled), len(lib))
	}
}
