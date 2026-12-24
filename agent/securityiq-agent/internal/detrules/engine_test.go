package detrules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

type conformance struct {
	Regex []struct {
		Pattern string `json:"pattern"`
		OK      bool   `json:"ok"`
	} `json:"regex"`
	Rules []struct {
		Name string          `json:"name"`
		Rule json.RawMessage `json:"rule"`
		OK   bool            `json:"ok"`
	} `json:"rules"`
	Fields []struct {
		Event json.RawMessage `json:"event"`
		Field string          `json:"field"`
		Value interface{}     `json:"value"`
	} `json:"fields"`
}

func loadConformance(t *testing.T) conformance {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(libraryDir, "conformance", "validator.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c conformance
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestConformanceVectors: the shared vectors the TypeScript engine also
// runs (content/detections/conformance/validator.json).
func TestConformanceVectors(t *testing.T) {
	c := loadConformance(t)
	for _, r := range c.Regex {
		err := checkPortableRegex(r.Pattern)
		if (err == nil) != r.OK {
			t.Errorf("regex %q: accepted=%v, want %v (%v)", r.Pattern, err == nil, r.OK, err)
		}
	}
	for _, r := range c.Rules {
		_, err := ParseRule(r.Rule)
		if (err == nil) != r.OK {
			t.Errorf("rule %q: accepted=%v, want %v (%v)", r.Name, err == nil, r.OK, err)
		}
	}
	for i, f := range c.Fields {
		var e events.Event
		if err := json.Unmarshal(f.Event, &e); err != nil {
			t.Fatal(err)
		}
		v := (&record{e: &e}).get(f.Field)
		switch want := f.Value.(type) {
		case nil:
			if v.ok {
				t.Errorf("field %d %s: got %q, want absent", i, f.Field, v.text)
			}
		case float64:
			if !v.ok || !v.isNum || v.num != want {
				t.Errorf("field %d %s: got %+v, want %v", i, f.Field, v, want)
			}
		case string:
			if !v.ok || v.text != want {
				t.Errorf("field %d %s: got %q (ok %v), want %q", i, f.Field, v.text, v.ok, want)
			}
		}
	}
}

func mustRule(t *testing.T, js string) *Compiled {
	t.Helper()
	r, err := ParseRule([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := Compile(r)
	return c
}

const countRule = `{"id":"SIQ-WIN-TEST-001","title":"t","description":"d","version":1,"platforms":["windows"],
 "attack":{"tactic":"credential_access","technique":"T1110","technique_name":"Brute Force"},"severity":"high","confidence":0.7,
 "logsource":{"event_types":["logon"]},"detection":{"sel":{"raw.outcome":"failure"},"condition":"sel"},
 "correlation":{"type":"event_count","group_by":["network.source_ip"],"timespan_s":60,"gte":3},
 "falsepositives":["x"],"test":"SIQ-WIN-TEST-001"}`

func fail(ip string, at time.Time) *events.Event {
	return &events.Event{Type: events.Logon, OccurredAt: at, Network: &events.Network{SrcIP: ip},
		Raw: map[string]interface{}{"outcome": "failure"}}
}

func TestCorrelationWindowCooldownAndGroups(t *testing.T) {
	c := mustRule(t, countRule)
	e := NewEngine("windows", []*Compiled{c})
	t0 := TestBase
	n := 0
	for i := 0; i < 9; i++ { // 3 fire at i=2, cooldown 60 s, 3 more fire at i=8? i*10 s: 0,10,20 fire; 30..70 cooldown; 80
		n += len(e.Evaluate(fail("10.0.0.1", t0.Add(time.Duration(i*10)*time.Second))))
	}
	if n != 1 {
		t.Fatalf("fired %d times in one window, want 1", n)
	}
	n = 0
	for i := 0; i < 3; i++ {
		n += len(e.Evaluate(fail("10.0.0.1", t0.Add(time.Duration(90+i)*time.Second))))
	}
	if n != 1 {
		t.Fatalf("did not re-arm after the cooldown: %d", n)
	}
	// Other source: own group. Old entries leave the window.
	e = NewEngine("windows", []*Compiled{c})
	e.Evaluate(fail("10.0.0.2", t0))
	e.Evaluate(fail("10.0.0.2", t0.Add(30*time.Second)))
	if hits := e.Evaluate(fail("10.0.0.2", t0.Add(70*time.Second))); len(hits) != 0 {
		t.Fatal("an entry older than the window counted")
	}
	// Bounded groups.
	e = NewEngine("windows", []*Compiled{c})
	for i := 0; i < MaxGroups+50; i++ {
		e.Evaluate(fail(fmt.Sprintf("10.1.%d.%d", i/250, i%250), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	if g := len(e.state[0].groups); g != MaxGroups {
		t.Fatalf("%d groups, want the cap %d", g, MaxGroups)
	}
	// Platform filter.
	if len(NewEngine("linux", []*Compiled{c}).Rules()) != 0 {
		t.Fatal("a Windows rule ran on Linux")
	}
}

func ruleSetDoc(rules []string, exceptions string) []byte {
	return []byte(`{"format":"securityiq.detection-rules/v1","version":"dr-3","issued_at":"2026-12-24T00:00:00Z","library_version":"1.0.0",
	 "rules":[` + strings.Join(rules, ",") + `],"exceptions":` + exceptions + `}`)
}

func TestRuleSetFailClosedAndExceptions(t *testing.T) {
	active := strings.Replace(countRule, `"test":"SIQ-WIN-TEST-001"`, `"test":"SIQ-WIN-TEST-001","lifecycle":"active"`, 1)
	exc := `[{"id":"x1","rule":"SIQ-WIN-TEST-001","field":"network.source_ip","op":"equals","value":"10.0.0.9","expires_at":"2099-01-01T00:00:00Z"}]`
	s, err := ParseRuleSet(ruleSetDoc([]string{active}, exc))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine("windows", s.Compiled)
	var hit Hit
	for i := 0; i < 3; i++ {
		if h := e.Evaluate(fail("10.0.0.9", TestBase.Add(time.Duration(i)*time.Second))); len(h) > 0 {
			hit = h[0]
		}
	}
	if hit.Rule == nil || s.Suppressed(hit, TestBase) != "x1" {
		t.Fatal("the exception did not suppress the hit")
	}
	if s.Suppressed(hit, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) != "" {
		t.Fatal("an expired exception still suppressed")
	}
	bad := map[string][]byte{
		"draft lifecycle":      ruleSetDoc([]string{strings.Replace(active, `"active"`, `"draft"`, 1)}, `[]`),
		"no lifecycle":         ruleSetDoc([]string{countRule}, `[]`),
		"duplicate rule":       ruleSetDoc([]string{active, active}, `[]`),
		"exception bad field":  ruleSetDoc([]string{active}, strings.Replace(exc, "network.source_ip", "process.pid", 1)),
		"exception other rule": ruleSetDoc([]string{active}, strings.Replace(exc, `"rule":"SIQ-WIN-TEST-001"`, `"rule":"SIQ-WIN-TEST-002"`, 1)),
		"exception no expiry":  ruleSetDoc([]string{active}, strings.Replace(exc, `,"expires_at":"2099-01-01T00:00:00Z"`, ``, 1)),
		"wrong format":         []byte(strings.Replace(string(ruleSetDoc([]string{active}, `[]`)), "detection-rules/v1", "detection-rules/v9", 1)),
		"unknown key":          []byte(strings.Replace(string(ruleSetDoc([]string{active}, `[]`)), `"version"`, `"run":"x","version"`, 1)),
		"empty":                {},
	}
	for name, doc := range bad {
		if _, err := ParseRuleSet(doc); err == nil {
			t.Errorf("%s: rule set accepted", name)
		}
	}
}

func TestTemporalOrdered(t *testing.T) {
	js := `{"id":"SIQ-WIN-TEST-002","title":"t","description":"d","version":1,"platforms":["windows"],
	 "attack":{"tactic":"lateral_movement","technique":"T1021.002","technique_name":"SMB"},"severity":"high","confidence":0.7,
	 "logsource":{"event_types":["process_start"]},"detection":{"sel_a":{"process.process_name":"a.exe"},"sel_b":{"process.process_name":"b.exe"},"condition":"1 of sel_*"},
	 "correlation":{"type":"temporal_ordered","sequence":["sel_a","sel_b"],"timespan_s":10},
	 "falsepositives":["x"],"test":"SIQ-WIN-TEST-002"}`
	c := mustRule(t, js)
	p := func(name string, s int) *events.Event {
		return &events.Event{Type: events.ProcessStart, OccurredAt: TestBase.Add(time.Duration(s) * time.Second), Process: &events.Process{Name: name}}
	}
	run := func(seq ...*events.Event) int {
		e := NewEngine("windows", []*Compiled{c})
		n := 0
		for _, x := range seq {
			n += len(e.Evaluate(x))
		}
		return n
	}
	if run(p("a.exe", 0), p("b.exe", 5)) != 1 {
		t.Error("a then b did not fire")
	}
	if run(p("b.exe", 0), p("a.exe", 5)) != 0 {
		t.Error("b then a fired")
	}
	if run(p("a.exe", 0), p("b.exe", 11)) != 0 {
		t.Error("fired outside the window")
	}
	if run(p("a.exe", 0), p("a.exe", 20), p("b.exe", 25)) != 1 {
		t.Error("an expired start did not restart the sequence")
	}
}
