package detrules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// TestFile is content/detections/tests/<rule>.json (DETECTION-CONTENT.md 2.4).
type TestFile struct {
	Rule   string     `json:"rule"`
	Fire   []TestCase `json:"fire"`
	Benign []TestCase `json:"benign"`
}

// TestCase is one recorded or synthetic event sequence.
type TestCase struct {
	Name string `json:"name"`
	// AlsoFires lists other rules this sequence legitimately fires.
	AlsoFires []string          `json:"also_fires,omitempty"`
	Events    []json.RawMessage `json:"events"`
}

// TestBase is the time of a test case's first event.
var TestBase = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// ParseTestFile decodes a test file strictly.
func ParseTestFile(data []byte) (*TestFile, error) {
	var t TestFile
	if err := decodeStrict(data, &t); err != nil {
		return nil, err
	}
	if len(t.Fire) == 0 || len(t.Benign) == 0 {
		return nil, fmt.Errorf("test %s: needs at least one fire and one benign case", t.Rule)
	}
	for _, c := range append(append([]TestCase{}, t.Fire...), t.Benign...) {
		if c.Name == "" || len(c.Events) == 0 || len(c.Events) > 500 {
			return nil, fmt.Errorf("test %s: every case needs a name and 1-500 events", t.Rule)
		}
	}
	return &t, nil
}

// CaseEvents turns a case's events into agent events: offset_s places each
// in time after TestBase; device, module and event_key are filled in.
func CaseEvents(c TestCase) ([]events.Event, error) {
	out := make([]events.Event, 0, len(c.Events))
	for i, raw := range c.Events {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("case %q event %d: %v", c.Name, i, err)
		}
		offset := 0.0
		if o, ok := m["offset_s"]; ok {
			if err := json.Unmarshal(o, &offset); err != nil || offset < 0 || offset > 3600 {
				return nil, fmt.Errorf("case %q event %d: offset_s must be 0-3600", c.Name, i)
			}
			delete(m, "offset_s")
		}
		b, _ := json.Marshal(m)
		var e events.Event
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("case %q event %d: %v", c.Name, i, err)
		}
		e.OccurredAt = TestBase.Add(time.Duration(offset * float64(time.Second)))
		if e.ID == "" {
			e.ID = fmt.Sprintf("test-%03d", i)
		}
		e.DeviceID, e.Module = "test-device", "telemetry"
		if e.Severity == "" {
			e.Severity = events.SevInfo
		}
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("case %q event %d is not a valid agent event: %v", c.Name, i, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// CaseResult is what one engine did with one case.
type CaseResult struct {
	Fired map[string]int // rule id -> hits
}

// RunCase feeds a case through a fresh engine holding rules.
func RunCase(platform string, rules []*Compiled, c TestCase) (CaseResult, error) {
	evs, err := CaseEvents(c)
	if err != nil {
		return CaseResult{}, err
	}
	eng := NewEngine(platform, rules)
	res := CaseResult{Fired: map[string]int{}}
	for i := range evs {
		for _, h := range eng.Evaluate(&evs[i]) {
			res.Fired[h.Rule.Rule.ID]++
		}
	}
	return res, nil
}

// CheckTestFile runs a rule's test file: alone (each fire case fires it
// exactly once, each benign case not at all) and against the whole library
// (no other rule fires unless the case lists it in also_fires). It returns
// one message per failure.
func CheckTestFile(rule *Compiled, all []*Compiled, t *TestFile) []string {
	var fails []string
	platform := rule.Rule.Platforms[0]
	check := func(kind string, c TestCase, want int) {
		alone, err := RunCase(platform, []*Compiled{rule}, c)
		if err != nil {
			fails = append(fails, fmt.Sprintf("%s %s %q: %v", rule.Rule.ID, kind, c.Name, err))
			return
		}
		if got := alone.Fired[rule.Rule.ID]; got != want {
			fails = append(fails, fmt.Sprintf("%s %s %q: fired %d times, want %d", rule.Rule.ID, kind, c.Name, got, want))
		}
		lib, err := RunCase(platform, all, c)
		if err != nil {
			fails = append(fails, err.Error())
			return
		}
		var others []string
		for id, n := range lib.Fired {
			if id != rule.Rule.ID && n > 0 && !contains(c.AlsoFires, id) {
				others = append(others, id)
			}
		}
		sort.Strings(others)
		if len(others) > 0 {
			fails = append(fails, fmt.Sprintf("%s %s %q: also fires %v (misfire, or list them in also_fires)", rule.Rule.ID, kind, c.Name, others))
		}
		for _, id := range c.AlsoFires {
			if lib.Fired[id] == 0 {
				fails = append(fails, fmt.Sprintf("%s %s %q: also_fires lists %s, which does not fire", rule.Rule.ID, kind, c.Name, id))
			}
		}
	}
	for _, c := range t.Fire {
		check("fire", c, 1)
	}
	for _, c := range t.Benign {
		check("benign", c, 0)
	}
	return fails
}
