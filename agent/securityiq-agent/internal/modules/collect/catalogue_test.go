package collect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// installCatalogue makes rt serve body as the verified query catalogue, as
// the agent does once it has verified and installed one. Call it from the
// test goroutine only: in these tests nothing else reads the catalogue
// concurrently (the schedule loop ticks hourly).
func installCatalogue(t *testing.T, rt *moduletest.Runtime, body string) {
	t.Helper()
	version := "1"
	if c, err := ParseCatalogue([]byte(body)); err == nil {
		version = c.Version
	}
	if rt.Artefacts == nil {
		rt.Artefacts = map[string]moduletest.Artefact{}
	}
	rt.Artefacts[module.ArtefactQueryCatalogue] = moduletest.Artefact{Data: []byte(body), Version: version}
}

// fromCatalogue is settingsFrom for a catalogue that verified.
func fromCatalogue(body string) *settings {
	return settingsFrom([]byte(body), "", nil)
}

const goodCatalogue = `{
  "format": "securityiq.query-catalogue/v1",
  "version": "2026.12.09.1",
  "queries": {
    "processes": {"enabled": false},
    "listening_ports": {"max_rows": 10, "interval": "1h"},
    "osquery_users": {"enabled": true}
  },
  "artefacts": {"triage": {"enabled": false}, "memory_image": {"enabled": true}}
}`

func TestCatalogueEnablesDisablesAndIgnoresUnknown(t *testing.T) {
	s := fromCatalogue(goodCatalogue)
	if s.Source != "catalogue 2026.12.09.1" {
		t.Fatalf("source %q notes %v", s.Source, s.Notes)
	}
	if s.Queries["processes"].Enabled {
		t.Error("processes should be disabled")
	}
	if q := s.Queries["listening_ports"]; !q.Enabled || q.MaxRows != 10 || q.Interval != time.Hour {
		t.Errorf("listening_ports %+v", q)
	}
	if s.Artefacts["triage"].Enabled {
		t.Error("triage should be disabled")
	}
	if _, ok := s.Queries["osquery_users"]; ok {
		t.Error("unknown query id created an entry")
	}
	if _, ok := s.Artefacts["memory_image"]; ok {
		t.Error("unknown artefact id created an entry")
	}
	if len(s.Notes) != 1 || !strings.Contains(s.Notes[0], "osquery_users") || !strings.Contains(s.Notes[0], "memory_image") {
		t.Errorf("notes %v", s.Notes)
	}
}

func TestCatalogueUnknownIDGivesHealthNoteAndStillRefuses(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	installCatalogue(t, rt, goodCatalogue)
	if r := m.Execute(context.Background(), query("osquery_users")); r.Status != command.Rejected {
		t.Fatalf("catalogue-only id ran: %s", r.Status)
	}
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Rejected || !strings.Contains(r.Detail, "disabled") {
		t.Fatalf("disabled id: %s %s", r.Status, r.Detail)
	}
	if r := m.Execute(context.Background(), artefact("triage")); r.Status != command.Rejected {
		t.Fatalf("disabled artefact: %s", r.Status)
	}
	if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "osquery_users") {
		t.Fatalf("health %+v", h)
	}
}

func TestCatalogueTamperingFailsClosedToDefaults(t *testing.T) {
	cases := map[string]string{
		"not json":         `{"format": `,
		"sql field":        `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"sql":"select * from users"}}}`,
		"command field":    `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"command":"/bin/sh"}}}`,
		"top-level extra":  `{"format":"securityiq.query-catalogue/v1","version":"1","definitions":{"x":"select 1"}}`,
		"wrong format":     `{"format":"osquery-pack","version":"1"}`,
		"no version":       `{"format":"securityiq.query-catalogue/v1"}`,
		"bad version":      `{"format":"securityiq.query-catalogue/v1","version":"../../x"}`,
		"rows over ceil":   `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"max_rows":999999}}}`,
		"negative rows":    `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"max_rows":-1}}}`,
		"interval too low": `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"interval":"10s"}}}`,
		"bad interval":     `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"interval":"often"}}}`,
		"scheduled artef":  `{"format":"securityiq.query-catalogue/v1","version":"1","artefacts":{"triage":{"interval":"1h"}}}`,
		"trailing data":    `{"format":"securityiq.query-catalogue/v1","version":"1"} {"format":"x"}`,
		"enabled string":   `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"enabled":"yes"}}}`,
		"too large":        `{"format":"securityiq.query-catalogue/v1","version":"1","queries":{"processes":{"enabled":false}}}` + strings.Repeat(" ", maxCatalogueBytes),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			s := fromCatalogue(body)
			if s.Source != "defaults" || len(s.Notes) == 0 || !strings.Contains(s.Notes[0], "refused") {
				t.Fatalf("source %q notes %v", s.Source, s.Notes)
			}
			if !s.Queries["processes"].Enabled || s.Queries["processes"].MaxRows != 5000 {
				t.Fatalf("defaults not in force: %+v", s.Queries["processes"])
			}
		})
	}
}

// bareRuntime hides every optional capability of the Runtime it wraps.
type bareRuntime struct{ module.Runtime }

// Only bytes the agent verified are used: a verification error, a missing
// capability or a file dropped where the agent installs artefacts all leave
// the built-in defaults in force, with a health note where something was
// refused.
func TestCatalogueOnlyFromVerifiedArtefacts(t *testing.T) {
	disable := `{"format":"securityiq.query-catalogue/v1","version":"9","queries":{"processes":{"enabled":false}}}`

	t.Run("verification fails", func(t *testing.T) {
		m, rt := newTestModule(t, fakeCollectors())
		rt.Artefacts = map[string]moduletest.Artefact{module.ArtefactQueryCatalogue: {
			Data: []byte(disable), Version: "9", Err: errors.New("signature does not verify")}}
		if r := m.Execute(context.Background(), query("processes")); r.Status != command.Succeeded {
			t.Fatalf("unverified catalogue applied: %s %s", r.Status, r.Detail)
		}
		if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "refused") {
			t.Fatalf("health %+v", h)
		}
	})
	t.Run("no capability", func(t *testing.T) {
		m := New()
		m.Runner = &fakeRunner{}
		m.Collectors = fakeCollectors()
		m.Tick = time.Hour
		rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
		installCatalogue(t, rt, disable) // present, but unreachable without the capability
		if err := m.Start(context.Background(), bareRuntime{rt}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Stop(context.Background()) })
		if r := m.Execute(context.Background(), query("processes")); r.Status != command.Succeeded {
			t.Fatalf("catalogue applied without verified artefacts: %s", r.Status)
		}
		if h := m.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "refused") {
			t.Fatalf("health %+v", h)
		}
	})
	t.Run("file in the agent's artefact folder is ignored", func(t *testing.T) {
		// The agent's layout: module state in <state>/modules/collect and the
		// artefact the module used to read in <state>/artifacts/<kind>/.
		state := t.TempDir()
		m := New()
		m.Runner = &fakeRunner{}
		m.Collectors = fakeCollectors()
		m.Tick = time.Hour
		rt := &moduletest.Runtime{Dir: filepath.Join(state, "modules", Name), Module: Name}
		if err := m.Start(context.Background(), rt); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Stop(context.Background()) })
		dir := filepath.Join(state, "artifacts", module.ArtefactQueryCatalogue)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"1", "1.sig", "current"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(disable), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if r := m.Execute(context.Background(), query("processes")); r.Status != command.Succeeded {
			t.Fatalf("catalogue read from disk: %s", r.Status)
		}
	})
	t.Run("not installed", func(t *testing.T) {
		m, _ := newTestModule(t, fakeCollectors())
		if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "defaults") {
			t.Fatalf("health %+v", h)
		}
	})
}

func TestNoCatalogueMeansDocumentedDefaults(t *testing.T) {
	s := settingsFrom(nil, "", module.ErrNoArtefact)
	if s.Source != "defaults" || len(s.Notes) != 0 {
		t.Fatalf("%s %v", s.Source, s.Notes)
	}
	for _, q := range querySpecs {
		if !s.Queries[q.ID].Enabled {
			t.Errorf("default query %s disabled", q.ID)
		}
	}
	scheduled := map[string]bool{}
	for id, q := range s.Queries {
		if q.Interval > 0 {
			scheduled[id] = true
		}
	}
	want := []string{"browser_extensions", "kernel_modules", "scheduled_tasks", "startup_items"}
	if len(scheduled) != len(want) {
		t.Fatalf("scheduled by default: %v", scheduled)
	}
	for _, id := range want {
		if !scheduled[id] {
			t.Errorf("%s not scheduled by default", id)
		}
	}
}

func TestCatalogueReloadsWhenReplaced(t *testing.T) {
	m, rt := newTestModule(t, fakeCollectors())
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Succeeded {
		t.Fatal(r.Status)
	}
	installCatalogue(t, rt, `{"format":"securityiq.query-catalogue/v1","version":"2","queries":{"processes":{"enabled":false}}}`)
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Rejected {
		t.Fatalf("new catalogue not applied: %s", r.Status)
	}
}

// The example catalogue in agent/securityiq-agent/catalogues must stay valid
// and list only built-in ids.
func TestShippedExampleCatalogue(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "catalogues", "query-catalogue.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCatalogue(data)
	if err != nil {
		t.Fatal(err)
	}
	s := c.apply()
	if len(s.Notes) != 0 {
		t.Fatalf("example lists unknown ids: %v", s.Notes)
	}
	if len(c.Queries) != len(querySpecs) || len(c.Artefacts) != len(artefactSpecs) {
		t.Fatalf("example lists %d queries and %d artefacts, want %d and %d", len(c.Queries), len(c.Artefacts), len(querySpecs), len(artefactSpecs))
	}
	d := defaultSettings()
	for id, q := range s.Queries {
		if q != d.Queries[id] {
			t.Errorf("example differs from the built-in default for %s: %+v vs %+v", id, q, d.Queries[id])
		}
	}
	for id, a := range s.Artefacts {
		if a != d.Artefacts[id] {
			t.Errorf("example differs from the built-in default for %s", id)
		}
	}
}
