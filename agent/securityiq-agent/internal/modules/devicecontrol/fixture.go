package devicecontrol

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// fixture is a device source and enforcer backed by files, for the local
// pilot e2e and unit tests: devices.json lists the "attached" devices, and
// every enforcement is written to enforcement.json instead of the OS. It is
// reachable from New only in builds with the devctlfixture tag
// (fixture_tag.go); release builds cannot select it.
type fixture struct {
	dir string
	mu  sync.Mutex
	// state mirrors enforcement.json.
	state fixtureState
}

type fixtureState struct {
	Global    *Global           `json:"global,omitempty"`
	Blocked   map[string]string `json:"blocked"`
	UpdatedAt time.Time         `json:"updated_at"`
}

func newFixture(dir string) *fixture {
	f := &fixture{dir: dir, state: fixtureState{Blocked: map[string]string{}}}
	if raw, err := os.ReadFile(filepath.Join(dir, "enforcement.json")); err == nil {
		_ = json.Unmarshal(raw, &f.state)
		if f.state.Blocked == nil {
			f.state.Blocked = map[string]string{}
		}
	}
	return f
}

func (f *fixture) Name() string { return "fixture" }

func (f *fixture) List(context.Context) ([]Device, error) {
	raw, err := os.ReadFile(filepath.Join(f.dir, "devices.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var devs []Device
	if err := json.Unmarshal(raw, &devs); err != nil {
		return nil, err
	}
	for i := range devs {
		if devs[i].Key == "" {
			devs[i].Key = devs[i].InstanceID
		}
		if devs[i].Key == "" {
			devs[i].Key = devs[i].VendorID + ":" + devs[i].ProductID + ":" + devs[i].Serial
		}
	}
	sort.Slice(devs, func(a, b int) bool { return devs[a].Key < devs[b].Key })
	return devs, nil
}

func (f *fixture) save() error {
	f.state.UpdatedAt = time.Now().UTC()
	raw, _ := json.MarshalIndent(f.state, "", "  ")
	return writeFileAtomic(filepath.Join(f.dir, "enforcement.json"), raw)
}

func (f *fixture) ApplyGlobal(_ context.Context, g Global, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Global = &g
	rec.Registry = []string{"fixture|global"}
	return f.save()
}

func (f *fixture) RemoveGlobal(_ context.Context, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Global = nil
	rec.Registry = nil
	return f.save()
}

func (f *fixture) Enforce(_ context.Context, d Device, action, _ string, rec *Record) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec.init()
	f.state.Blocked[d.Key] = action
	if action == ActReadOnly {
		rec.ReadOnly[d.Key] = "fixture"
	} else {
		rec.Disabled[d.Key] = "fixture"
	}
	return "fixture", f.save()
}

func (f *fixture) Release(_ context.Context, key string, rec *Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec.init()
	delete(f.state.Blocked, key)
	delete(rec.Disabled, key)
	delete(rec.ReadOnly, key)
	return f.save()
}

func (f *fixture) ConsoleUser() string { return "fixture-user" }
