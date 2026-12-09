package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// CatalogueFormat identifies the query catalogue document.
const CatalogueFormat = "securityiq.query-catalogue/v1"

// CatalogueKind is the artefact kind the agent installs the catalogue as.
const CatalogueKind = "ARTIFACT_KIND_QUERY_CATALOGUE"

const (
	maxCatalogueBytes = 5 << 20 // same cap as the agent's download limit
	ceilMaxRows       = 20000
	floorInterval     = 15 * time.Minute
	ceilInterval      = 7 * 24 * time.Hour
	maxCatalogueIDs   = 256
)

// Catalogue is the signed query catalogue (ARTIFACT_KIND_QUERY_CATALOGUE).
// It can only switch built-in ids on or off, set their row limits and set
// schedules. It cannot define a query: there is no field for SQL, a path, a
// program or an argument, and unknown fields make the document invalid.
//
//	{
//	  "format":  "securityiq.query-catalogue/v1",
//	  "version": "2026.12.09.1",
//	  "queries": {
//	    "processes":     {"enabled": true, "max_rows": 2000},
//	    "startup_items": {"enabled": true, "interval": "6h"},
//	    "dns_cache":     {"enabled": false}
//	  },
//	  "artefacts": {
//	    "prefetch_listing": {"enabled": false},
//	    "windows_event_logs": {"max_rows": 500}
//	  }
//	}
//
// Ids not listed keep their defaults.
type Catalogue struct {
	Format    string                    `json:"format"`
	Version   string                    `json:"version"`
	Queries   map[string]CatalogueEntry `json:"queries,omitempty"`
	Artefacts map[string]CatalogueEntry `json:"artefacts,omitempty"`
}

// CatalogueEntry configures one built-in id.
type CatalogueEntry struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	MaxRows  int    `json:"max_rows,omitempty"`
	Interval string `json:"interval,omitempty"` // queries only; "" = on demand only
}

// queryCfg is the effective setting of one query id.
type queryCfg struct {
	Enabled  bool
	MaxRows  int
	Interval time.Duration
}

// artefactCfg is the effective setting of one artefact id.
type artefactCfg struct {
	Enabled bool
	MaxRows int
}

// settings is the effective configuration: defaults, overlaid with a valid
// catalogue when one is installed.
type settings struct {
	Source    string // "defaults" or "catalogue <version>"
	Queries   map[string]queryCfg
	Artefacts map[string]artefactCfg
	Notes     []string // health notes (ignored ids, refused catalogue)
}

func defaultSettings() *settings {
	s := &settings{Source: "defaults", Queries: map[string]queryCfg{}, Artefacts: map[string]artefactCfg{}}
	for _, q := range querySpecs {
		s.Queries[q.ID] = queryCfg{Enabled: q.DefaultEnabled, MaxRows: q.DefaultMaxRows, Interval: q.DefaultInterval}
	}
	for _, a := range artefactSpecs {
		s.Artefacts[a.ID] = artefactCfg{Enabled: true, MaxRows: a.DefaultMaxRows}
	}
	return s
}

var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// ParseCatalogue validates a catalogue document strictly. Any error refuses
// the whole document; the caller falls back to the defaults.
func ParseCatalogue(data []byte) (*Catalogue, error) {
	if len(data) > maxCatalogueBytes {
		return nil, fmt.Errorf("catalogue is larger than %d bytes", maxCatalogueBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Catalogue
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("catalogue is not valid: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("catalogue has trailing data")
	}
	if c.Format != CatalogueFormat {
		return nil, fmt.Errorf("catalogue format %q, want %q", c.Format, CatalogueFormat)
	}
	if !versionRe.MatchString(c.Version) {
		return nil, errors.New("catalogue version is missing or invalid")
	}
	if len(c.Queries)+len(c.Artefacts) > maxCatalogueIDs {
		return nil, fmt.Errorf("catalogue lists more than %d ids", maxCatalogueIDs)
	}
	for id, e := range c.Queries {
		if err := checkEntry(e, true); err != nil {
			return nil, fmt.Errorf("query %q: %v", id, err)
		}
	}
	for id, e := range c.Artefacts {
		if err := checkEntry(e, false); err != nil {
			return nil, fmt.Errorf("artefact %q: %v", id, err)
		}
	}
	return &c, nil
}

func checkEntry(e CatalogueEntry, query bool) error {
	if e.MaxRows < 0 || e.MaxRows > ceilMaxRows {
		return fmt.Errorf("max_rows must be 1..%d", ceilMaxRows)
	}
	if e.Interval != "" {
		if !query {
			return errors.New("artefacts cannot be scheduled")
		}
		d, err := time.ParseDuration(e.Interval)
		if err != nil {
			return fmt.Errorf("interval: %v", err)
		}
		if d != 0 && (d < floorInterval || d > ceilInterval) {
			return fmt.Errorf("interval must be 0 or between %s and %s", floorInterval, ceilInterval)
		}
	}
	return nil
}

// apply overlays a validated catalogue on the defaults. Unknown ids are
// ignored with a note; they never create anything.
func (c *Catalogue) apply() *settings {
	s := defaultSettings()
	s.Source = "catalogue " + c.Version
	var unknown []string
	for id, e := range c.Queries {
		cur, ok := s.Queries[id]
		if !ok {
			unknown = append(unknown, "query "+id)
			continue
		}
		if e.Enabled != nil {
			cur.Enabled = *e.Enabled
		}
		if e.MaxRows > 0 {
			cur.MaxRows = e.MaxRows
		}
		if e.Interval != "" {
			cur.Interval, _ = time.ParseDuration(e.Interval)
		}
		s.Queries[id] = cur
	}
	for id, e := range c.Artefacts {
		cur, ok := s.Artefacts[id]
		if !ok {
			unknown = append(unknown, "artefact "+id)
			continue
		}
		if e.Enabled != nil {
			cur.Enabled = *e.Enabled
		}
		if e.MaxRows > 0 {
			cur.MaxRows = e.MaxRows
		}
		s.Artefacts[id] = cur
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		s.Notes = append(s.Notes, "catalogue ids ignored (not built in): "+strings.Join(unknown, ", "))
	}
	return s
}

// catalogueDir is where the agent installs the catalogue, derived from the
// module state directory <state>/modules/collect (internal/agentrt) and
// ArtifactPath(<state>, kind) = <state>/artifacts/<kind>/current
// (internal/agent/update.go).
func catalogueDir(moduleStateDir string) string {
	return filepath.Join(moduleStateDir, "..", "..", "artifacts", CatalogueKind)
}

// loadSettings reads the installed catalogue. No catalogue means defaults.
// A catalogue that cannot be trusted or does not validate also means
// defaults, with a note: the module fails closed to its built-in set, never
// to "everything on".
func loadSettings(dir string) *settings {
	cur := filepath.Join(dir, "current")
	fi, err := os.Lstat(cur)
	if errors.Is(err, os.ErrNotExist) {
		return defaultSettings()
	}
	refuse := func(why string) *settings {
		s := defaultSettings()
		s.Notes = append(s.Notes, "query catalogue refused, using defaults: "+why)
		return s
	}
	if err != nil {
		return refuse(err.Error())
	}
	if !fi.Mode().IsRegular() {
		return refuse("current is not a regular file")
	}
	if fi.Size() > maxCatalogueBytes {
		return refuse("too large")
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return refuse("current is writable by group or others")
	}
	data, err := os.ReadFile(cur)
	if err != nil {
		return refuse(err.Error())
	}
	if err := matchesSignedVersion(dir, data); err != nil {
		return refuse(err.Error())
	}
	c, err := ParseCatalogue(data)
	if err != nil {
		return refuse(err.Error())
	}
	return c.apply()
}

// matchesSignedVersion checks that current is byte-identical to a version
// file the agent installed together with its signature. The agent verifies
// the command-key signature before installing (internal/agent/update.go);
// the module has no key of its own, so this ties current back to that
// verified install and refuses a file dropped in by anything else.
// docs/agent/proposals/collect-policy-and-catalogue.md asks the core lane for
// a Runtime method that hands modules verified artefact bytes directly.
func matchesSignedVersion(dir string, data []byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if n == "current" || strings.HasPrefix(n, ".") || strings.HasSuffix(n, ".sig") || !e.Type().IsRegular() {
			continue
		}
		sig, err := os.Stat(filepath.Join(dir, n+".sig"))
		if err != nil || sig.Size() == 0 {
			continue
		}
		v, err := os.ReadFile(filepath.Join(dir, n))
		if err == nil && bytes.Equal(v, data) {
			return nil
		}
	}
	return errors.New("current does not match any signed version installed by the agent")
}
