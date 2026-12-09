package collect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
)

// installCatalogue mimics internal/agent installArtifact: <version>,
// <version>.sig, then current.
func installCatalogue(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ name, data string }{{"1", body}, {"1.sig", "signature-bytes"}, {"current", body}} {
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte(f.data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Distinct mtimes so the module notices a rewrite within one test.
	future := time.Now().Add(time.Duration(len(body)) * time.Millisecond)
	_ = os.Chtimes(filepath.Join(dir, "current"), future, future)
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
	dir := t.TempDir()
	installCatalogue(t, dir, goodCatalogue)
	s := loadSettings(dir)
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
	m, _ := newTestModule(t, fakeCollectors())
	installCatalogue(t, m.CatalogueDir, goodCatalogue)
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
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			// Disable processes in a way that would show if any of it applied.
			installCatalogue(t, dir, body)
			s := loadSettings(dir)
			if s.Source != "defaults" || len(s.Notes) == 0 || !strings.Contains(s.Notes[0], "refused") {
				t.Fatalf("source %q notes %v", s.Source, s.Notes)
			}
			if !s.Queries["processes"].Enabled || s.Queries["processes"].MaxRows != 5000 {
				t.Fatalf("defaults not in force: %+v", s.Queries["processes"])
			}
		})
	}
}

func TestCatalogueNotFromSignedInstallIsRefused(t *testing.T) {
	disable := `{"format":"securityiq.query-catalogue/v1","version":"9","queries":{"processes":{"enabled":false}}}`

	t.Run("current edited after install", func(t *testing.T) {
		dir := t.TempDir()
		installCatalogue(t, dir, goodCatalogue)
		if err := os.WriteFile(filepath.Join(dir, "current"), []byte(disable), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := loadSettings(dir); s.Source != "defaults" || !s.Queries["processes"].Enabled {
			t.Fatalf("edited catalogue applied: %s %v", s.Source, s.Notes)
		}
	})
	t.Run("no signature file", func(t *testing.T) {
		dir := t.TempDir()
		installCatalogue(t, dir, disable)
		os.Remove(filepath.Join(dir, "1.sig"))
		if s := loadSettings(dir); s.Source != "defaults" {
			t.Fatalf("unsigned catalogue applied: %s", s.Source)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges on Windows")
		}
		dir := t.TempDir()
		installCatalogue(t, dir, disable)
		os.Remove(filepath.Join(dir, "current"))
		if err := os.Symlink(filepath.Join(dir, "1"), filepath.Join(dir, "current")); err != nil {
			t.Fatal(err)
		}
		if s := loadSettings(dir); s.Source != "defaults" {
			t.Fatalf("symlinked catalogue applied: %s", s.Source)
		}
	})
	t.Run("group writable", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX modes")
		}
		dir := t.TempDir()
		installCatalogue(t, dir, disable)
		if err := os.Chmod(filepath.Join(dir, "current"), 0o666); err != nil {
			t.Fatal(err)
		}
		if s := loadSettings(dir); s.Source != "defaults" {
			t.Fatalf("writable catalogue applied: %s", s.Source)
		}
	})
	t.Run("too large", func(t *testing.T) {
		dir := t.TempDir()
		installCatalogue(t, dir, disable+strings.Repeat(" ", maxCatalogueBytes))
		if s := loadSettings(dir); s.Source != "defaults" {
			t.Fatalf("oversized catalogue applied: %s", s.Source)
		}
	})
}

func TestNoCatalogueMeansDocumentedDefaults(t *testing.T) {
	s := loadSettings(filepath.Join(t.TempDir(), "missing"))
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
	m, _ := newTestModule(t, fakeCollectors())
	if r := m.Execute(context.Background(), query("processes")); r.Status != command.Succeeded {
		t.Fatal(r.Status)
	}
	installCatalogue(t, m.CatalogueDir, `{"format":"securityiq.query-catalogue/v1","version":"2","queries":{"processes":{"enabled":false}}}`)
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

func TestCatalogueDirIsAgentArtifactPath(t *testing.T) {
	got := filepath.Clean(catalogueDir(filepath.Join("/state", "modules", "collect")))
	if want := filepath.Join("/state", "artifacts", "ARTIFACT_KIND_QUERY_CATALOGUE"); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}
