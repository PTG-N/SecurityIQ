package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// fim is the portable file-integrity monitor. It polls the configured paths
// (no kernel hooks), compares size, modification time, mode and — for files
// up to HashMaxBytes — SHA-256 against a baseline persisted under
// rt.StateDir(), and emits fim_change for every created, modified or
// deleted file. The first scan of a new path set only builds the baseline.
type fim struct {
	cfg       FIMConfig
	rt        module.Runtime
	statePath string

	mu        sync.Mutex
	baseline  map[string]fimEntry
	truncated bool
	lastErr   error
}

type fimEntry struct {
	Size  int64     `json:"s"`
	MTime time.Time `json:"m"`
	Mode  uint32    `json:"p"`
	Hash  string    `json:"h,omitempty"`
}

type fimState struct {
	Paths []string            `json:"paths"`
	Files map[string]fimEntry `json:"files"`
}

// fimAlwaysHashBytes: files up to this size are re-hashed on every scan.
const fimAlwaysHashBytes = 1 << 20

// errBudget aborts a scan when the resource governor says stop.
var errBudget = errors.New("resource budget exhausted")

func newFIM(cfg FIMConfig, rt module.Runtime) *fim {
	f := &fim{cfg: cfg, rt: rt}
	if dir := rt.StateDir(); dir != "" {
		f.statePath = filepath.Join(dir, "fim-baseline.json")
	}
	f.load()
	return f
}

func (f *fim) load() {
	if f.statePath == "" {
		return
	}
	b, err := os.ReadFile(f.statePath)
	if err != nil {
		return
	}
	var st fimState
	if json.Unmarshal(b, &st) != nil || !samePaths(st.Paths, f.cfg.Paths) {
		return // different path set: rebuild the baseline silently
	}
	f.baseline = st.Files
}

func (f *fim) save() {
	if f.statePath == "" {
		return
	}
	b, err := json.Marshal(fimState{Paths: f.cfg.Paths, Files: f.baseline})
	if err != nil {
		return
	}
	tmp := f.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, f.statePath)
}

func samePaths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// run scans every interval until ctx is cancelled.
func (f *fim) run(ctx context.Context, emit Emitter) {
	interval := time.Duration(f.cfg.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	for {
		evs, err := f.scan(ctx)
		f.mu.Lock()
		f.lastErr = err
		f.mu.Unlock()
		for _, e := range evs {
			emit(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// scan walks the paths once and returns the changes since the baseline.
// On error (budget, cancellation) the baseline is left untouched, so no
// file that simply was not visited is reported deleted.
func (f *fim) scan(ctx context.Context) ([]events.Event, error) {
	cur := map[string]fimEntry{}
	truncated := false
	visited := 0
	for _, root := range f.cfg.Paths {
		if !filepath.IsAbs(root) {
			// Another OS's path in a shared policy ("/etc" on Windows would
			// otherwise mean \etc on the current drive).
			continue
		}
		if etw.CheckLocalVolume(root) != nil {
			// SR-04: a drive letter mapped to a network share (or a SUBST
			// onto one) is never walked: no SMB authentication as SYSTEM.
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil // a watched path that does not exist yet
				}
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			visited++
			if visited%64 == 0 && !f.rt.Budget().Allow() {
				return errBudget
			}
			if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if len(cur) >= f.cfg.MaxFiles {
				truncated = true
				return fs.SkipAll
			}
			info, err := d.Info()
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			e := fimEntry{Size: info.Size(), MTime: info.ModTime().UTC(), Mode: uint32(info.Mode().Perm())}
			// Small files are always re-hashed, so a time-stomped edit that
			// keeps size and mtime is still caught. Large files with
			// unchanged metadata keep their old hash to save CPU.
			if old, ok := f.baseline[p]; ok && e.Size > fimAlwaysHashBytes &&
				old.Size == e.Size && old.MTime.Equal(e.MTime) && old.Mode == e.Mode {
				e.Hash = old.Hash
			} else if f.cfg.HashMaxBytes > 0 && e.Size <= f.cfg.HashMaxBytes {
				if h, err := SHA256File(p, f.cfg.HashMaxBytes); err == nil {
					e.Hash = h
				}
			}
			cur[p] = e
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.truncated = truncated
	first := f.baseline == nil
	var out []events.Event
	if !first {
		now := time.Now().UTC()
		for p, e := range cur {
			old, ok := f.baseline[p]
			switch {
			case !ok:
				out = append(out, fimEvent(now, p, "created", e, nil))
			case old.Hash != e.Hash || old.Size != e.Size || old.Mode != e.Mode ||
				(e.Hash == "" && !old.MTime.Equal(e.MTime)):
				o := old
				out = append(out, fimEvent(now, p, "modified", e, &o))
			}
		}
		if !truncated {
			for p, old := range f.baseline {
				if _, ok := cur[p]; !ok {
					o := old
					out = append(out, fimEvent(now, p, "deleted", fimEntry{}, &o))
				}
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].File.Path < out[j].File.Path })
	}
	changed := first || len(out) > 0
	f.baseline = cur
	if changed {
		f.save()
	}
	return out, nil
}

func fimEvent(now time.Time, path, change string, e fimEntry, old *fimEntry) events.Event {
	raw := map[string]interface{}{"change": change, "sensor": "fim-poll"}
	if old != nil {
		raw["old_size"] = old.Size
		raw["old_mtime"] = old.MTime.Format(time.RFC3339Nano)
		raw["old_mode"] = old.Mode
		if old.Hash != "" {
			raw["old_hash"] = old.Hash
		}
	}
	if change != "deleted" {
		raw["mode"] = e.Mode
		raw["mtime"] = e.MTime.Format(time.RFC3339Nano)
	}
	return events.Event{
		Type:       events.FIMChange,
		Severity:   events.SevMedium,
		OccurredAt: now,
		File:       &events.File{Path: path, SHA256: e.Hash, Size: e.Size},
		Raw:        raw,
	}
}

// status reports whether the last scan was complete.
func (f *fim) status() (degraded bool, detail string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.lastErr != nil && !errors.Is(f.lastErr, context.Canceled):
		return true, "fim: " + f.lastErr.Error()
	case f.truncated:
		return true, "fim: max_files reached, some files are not monitored"
	}
	return false, ""
}
