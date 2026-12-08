package prevent

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
)

// FileActivity is one file-system change fed to the mass-modification
// heuristic, normally derived from a telemetry file_* event.
type FileActivity struct {
	Op      events.Type // file_create, file_modify, file_rename, file_delete, fim_change
	Path    string
	OldPath string // renames
	At      time.Time
	PID     int64
	Process string
}

// MassModConfig tunes the heuristic.
type MassModConfig struct {
	Window    time.Duration // sliding window length
	Threshold int           // distinct files touched by one process within Window
	Cooldown  time.Duration // minimum time between alerts for one process
}

// DefaultMassMod is the heuristic's default tuning.
var DefaultMassMod = MassModConfig{Window: 30 * time.Second, Threshold: 200, Cooldown: 5 * time.Minute}

const maxTrackedProcesses = 4096

// MassModAlert is raised when one process touches too many files too fast.
type MassModAlert struct {
	Key        string        `json:"key"`
	PID        int64         `json:"pid,omitempty"`
	Process    string        `json:"process,omitempty"`
	Distinct   int           `json:"distinct_files"`
	Renames    int           `json:"renames"`
	ExtChanges int           `json:"extension_changes"`
	Deletes    int           `json:"deletes"`
	Window     time.Duration `json:"window"`
	Sample     []string      `json:"sample"`
}

type actItem struct {
	at        time.Time
	path      string
	rename    bool
	extChange bool
	del       bool
}

type actWindow struct {
	items     []actItem
	distinct  map[string]int
	renames   int
	ext       int
	dels      int
	lastAlert time.Time
	lastSeen  time.Time
	pid       int64
	proc      string
}

// MassModDetector implements a per-process sliding-window count of distinct
// files changed. It is safe for concurrent use.
type MassModDetector struct {
	mu   sync.Mutex
	cfg  MassModConfig
	keys map[string]*actWindow
}

// NewMassModDetector returns a detector; zero config fields take defaults.
func NewMassModDetector(cfg MassModConfig) *MassModDetector {
	if cfg.Window <= 0 {
		cfg.Window = DefaultMassMod.Window
	}
	if cfg.Threshold <= 0 {
		cfg.Threshold = DefaultMassMod.Threshold
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = DefaultMassMod.Cooldown
	}
	return &MassModDetector{cfg: cfg, keys: map[string]*actWindow{}}
}

func activityKey(a FileActivity) string {
	if a.PID > 0 {
		return strconv.FormatInt(a.PID, 10) + ":" + a.Process
	}
	if a.Process != "" {
		return "name:" + a.Process
	}
	return "unattributed"
}

// Observe records one activity and returns an alert when the process
// crosses the threshold (at most once per cooldown).
func (d *MassModDetector) Observe(a FileActivity) *MassModAlert {
	switch a.Op {
	case events.FileCreate, events.FileModify, events.FileRename, events.FileDelete, events.FIMChange:
	default:
		return nil
	}
	if a.Path == "" {
		return nil
	}
	if a.At.IsZero() {
		a.At = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	key := activityKey(a)
	w := d.keys[key]
	if w == nil {
		if len(d.keys) >= maxTrackedProcesses {
			d.gc(a.At)
		}
		w = &actWindow{distinct: map[string]int{}, pid: a.PID, proc: a.Process}
		d.keys[key] = w
	}
	it := actItem{at: a.At, path: a.Path, del: a.Op == events.FileDelete}
	if a.Op == events.FileRename {
		it.rename = true
		it.extChange = a.OldPath != "" && !strings.EqualFold(filepath.Ext(a.OldPath), filepath.Ext(a.Path))
	}
	w.items = append(w.items, it)
	w.distinct[it.path]++
	w.lastSeen = a.At
	if it.rename {
		w.renames++
	}
	if it.extChange {
		w.ext++
	}
	if it.del {
		w.dels++
	}
	d.evict(w, a.At)
	// Hard cap per process: a busy process cannot grow memory unbounded.
	for len(w.items) > 4*d.cfg.Threshold {
		d.drop(w)
	}
	if len(w.distinct) < d.cfg.Threshold {
		return nil
	}
	if !w.lastAlert.IsZero() && a.At.Sub(w.lastAlert) < d.cfg.Cooldown {
		return nil
	}
	w.lastAlert = a.At
	al := &MassModAlert{Key: key, PID: w.pid, Process: w.proc, Distinct: len(w.distinct),
		Renames: w.renames, ExtChanges: w.ext, Deletes: w.dels, Window: d.cfg.Window}
	for i := len(w.items) - 1; i >= 0 && len(al.Sample) < 10; i-- {
		al.Sample = append(al.Sample, w.items[i].path)
	}
	return al
}

func (d *MassModDetector) drop(w *actWindow) {
	it := w.items[0]
	w.items = w.items[1:]
	if w.distinct[it.path]--; w.distinct[it.path] <= 0 {
		delete(w.distinct, it.path)
	}
	if it.rename {
		w.renames--
	}
	if it.extChange {
		w.ext--
	}
	if it.del {
		w.dels--
	}
}

func (d *MassModDetector) evict(w *actWindow, now time.Time) {
	cut := now.Add(-d.cfg.Window)
	for len(w.items) > 0 && w.items[0].at.Before(cut) {
		d.drop(w)
	}
	if len(w.items) == 0 {
		w.items = nil // release the backing array
	}
}

func (d *MassModDetector) gc(now time.Time) {
	for k, w := range d.keys {
		d.evict(w, now)
		if len(w.items) == 0 && now.Sub(w.lastAlert) > d.cfg.Cooldown {
			delete(d.keys, k)
		}
	}
	if len(d.keys) < maxTrackedProcesses {
		return
	}
	// Still full: drop the least recently seen eighth in one pass, so the
	// cost is amortised over many inserts.
	type kt struct {
		k string
		t time.Time
	}
	all := make([]kt, 0, len(d.keys))
	for k, w := range d.keys {
		all = append(all, kt{k, w.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, x := range all[:len(all)/8+1] {
		delete(d.keys, x.k)
	}
}
