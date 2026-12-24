package appcontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fixture is a file-backed backend and event source for the local-pilot
// e2e (Linux) and unit tests. Deploy re-parses each canonical document
// (as Windows' converter would refuse a broken one) and records it in
// active.json; events are rendered CodeIntegrity <Event> documents the
// test writes as codeintegrity/<record id>.xml. It is reachable from New
// only in builds with the appctlfixture tag (fixture_tag.go).
type fixture struct {
	dir string
	mu  sync.Mutex
	// FailDeploy makes the next Deploy fail (tests).
	FailDeploy error
	// RestartOnRemove: Remove reports a restart (older Windows builds).
	RestartOnRemove bool
}

type fixtureState struct {
	Active    map[string]fixturePolicy `json:"active"`
	UpdatedAt time.Time                `json:"updated_at"`
}

type fixturePolicy struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Audit   bool   `json:"audit"`
	Version string `json:"version"`
	XML     string `json:"xml"`
}

func newFixture(dir string) *fixture { return &fixture{dir: dir} }

func (f *fixture) Method() string                  { return "fixture" }
func (f *fixture) Check(ctx context.Context) error { return nil }

func (f *fixture) load() fixtureState {
	st := fixtureState{Active: map[string]fixturePolicy{}}
	if raw, err := os.ReadFile(filepath.Join(f.dir, "active.json")); err == nil {
		_ = json.Unmarshal(raw, &st)
		if st.Active == nil {
			st.Active = map[string]fixturePolicy{}
		}
	}
	return st
}

func (f *fixture) save(st fixtureState) error {
	st.UpdatedAt = time.Now().UTC()
	raw, _ := json.MarshalIndent(st, "", "  ")
	if err := os.MkdirAll(f.dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(f.dir, "active.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(f.dir, "active.json"))
}

func (f *fixture) Deploy(_ context.Context, files []PolicyFile) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.FailDeploy; err != nil {
		f.FailDeploy = nil
		return err
	}
	st := f.load()
	for _, pf := range files {
		p, err := ParseSiPolicy(pf.XML, maxSuppXML)
		if err != nil {
			return fmt.Errorf("convert %s: %v", pf.ID, err)
		}
		if p.PolicyID != pf.ID {
			return fmt.Errorf("convert %s: PolicyID %s", pf.ID, p.PolicyID)
		}
		st.Active[pf.ID] = fixturePolicy{Name: p.Name(), Type: p.PolicyType, Audit: p.Audit(), Version: p.Version, XML: string(pf.XML)}
	}
	return f.save(st)
}

func (f *fixture) Remove(_ context.Context, ids []string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.load()
	for _, id := range ids {
		delete(st.Active, id)
	}
	return f.RestartOnRemove, f.save(st)
}

func (f *fixture) Active(context.Context) ([]ActivePolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.load()
	out := []ActivePolicy{}
	for id, p := range st.Active {
		base := id
		if p.Type == TypeSupplemental {
			base = BasePolicyID
		}
		out = append(out, ActivePolicy{ID: id, BaseID: base, Name: p.Name, Enforced: true, OnDisk: true})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

var fixtureEventName = regexp.MustCompile(`^([0-9]{1,18})\.xml$`)

func (f *fixture) evDir() string { return filepath.Join(f.dir, "codeintegrity") }

func (f *fixture) records() []uint64 {
	ents, _ := os.ReadDir(f.evDir())
	var ids []uint64
	for _, e := range ents {
		if m := fixtureEventName.FindStringSubmatch(e.Name()); m != nil {
			if n, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				ids = append(ids, n)
			}
		}
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	return ids
}

func (f *fixture) Latest(context.Context) (uint64, error) {
	ids := f.records()
	if len(ids) == 0 {
		return 0, nil
	}
	return ids[len(ids)-1], nil
}

func (f *fixture) Read(_ context.Context, after uint64, max int) ([]string, error) {
	var out []string
	for _, id := range f.records() {
		if id <= after || len(out) >= max {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(f.evDir(), strconv.FormatUint(id, 10)+".xml"))
		if err != nil {
			continue
		}
		out = append(out, string(raw))
	}
	return out, nil
}

// LocalPath maps the fixture's single volume \Device\HarddiskVolume3 to C:.
func (f *fixture) LocalPath(nt string) string {
	const vol = `\Device\HarddiskVolume3`
	if strings.HasPrefix(strings.ToLower(nt), strings.ToLower(vol)+`\`) {
		return `C:` + nt[len(vol):]
	}
	return nt
}
