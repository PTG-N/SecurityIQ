package telemetry

// Bounded object→name trackers used by the Windows ETW sensor to resolve
// kernel object identifiers into paths. OS-neutral and unit-tested
// everywhere; only sensor_windows.go feeds them.
//
//   - Kernel-File FileKey → file path, from NameCreate (10) / NameDelete
//     (11), used for file_modify (Write, 16, carries no path) and for the
//     old path of a rename (RenamePath, 27, carries the new path).
//   - Kernel-Registry KeyObject → full key path, from CreateKey (1) /
//     OpenKey (2) / CloseKey (13), used when SetValueKey / DeleteValueKey
//     / DeleteKey carry a relative or empty KeyName.
//
// Objects opened before the ETW session started have no entry; events on
// them fall back to what the event itself carries (documented limitation).

import (
	"strings"
	"sync"
	"time"
)

// nameTable is a bounded map: when full, the oldest half (by insertion) is
// dropped, so memory stays within maxEntries × average name length.
type nameTable struct {
	max   int
	names map[uint64]string
	order []uint64
}

func newNameTable(max int) *nameTable {
	return &nameTable{max: max, names: make(map[uint64]string)}
}

func (t *nameTable) set(k uint64, name string) {
	if k == 0 || name == "" {
		return
	}
	if _, ok := t.names[k]; !ok {
		if len(t.names) >= t.max {
			t.evict()
		}
		t.order = append(t.order, k)
	}
	t.names[k] = name
}

func (t *nameTable) evict() {
	drop := len(t.order) / 2
	for _, k := range t.order[:drop] {
		delete(t.names, k)
	}
	// Keys deleted earlier may still be listed; keep only live ones.
	rest := t.order[drop:]
	t.order = t.order[:0:0]
	for _, k := range rest {
		if _, ok := t.names[k]; ok {
			t.order = append(t.order, k)
		}
	}
}

func (t *nameTable) get(k uint64) string { return t.names[k] }

func (t *nameTable) del(k uint64) {
	delete(t.names, k)
	if len(t.order) > 2*t.max {
		t.evict() // compacts the order slice
	}
}

func (t *nameTable) len() int { return len(t.names) }

// fileTracker resolves Kernel-File FileKeys and de-duplicates modifies.
type fileTracker struct {
	names    *nameTable
	lastMod  map[uint64]time.Time
	modEvery time.Duration
}

func newFileTracker() *fileTracker {
	return &fileTracker{names: newNameTable(65536), lastMod: map[uint64]time.Time{}, modEvery: 60 * time.Second}
}

// named records NameCreate.
func (f *fileTracker) named(key uint64, path string) { f.names.set(key, path) }

// deleted records NameDelete.
func (f *fileTracker) deleted(key uint64) {
	f.names.del(key)
	delete(f.lastMod, key)
}

// renamed returns the old path for a RenamePath event (empty when unknown
// or equal to the new path) and records the new name.
func (f *fileTracker) renamed(key uint64, newPath string) (oldPath string) {
	old := f.names.get(key)
	if old != "" && !strings.EqualFold(old, newPath) {
		oldPath = old
	}
	if newPath != "" {
		f.names.set(key, newPath)
	}
	return oldPath
}

// modified decides whether a Write on key should become a file_modify
// event: only when the path is known and at most once per modEvery per
// file (a file being written is reported once, not per write).
func (f *fileTracker) modified(key uint64, now time.Time) (string, bool) {
	path := f.names.get(key)
	if path == "" {
		return "", false
	}
	if last, ok := f.lastMod[key]; ok && now.Sub(last) < f.modEvery {
		return "", false
	}
	if len(f.lastMod) >= 65536 {
		for k, t := range f.lastMod {
			if now.Sub(t) >= f.modEvery {
				delete(f.lastMod, k)
			}
		}
		if len(f.lastMod) >= 65536 {
			f.lastMod = map[uint64]time.Time{}
		}
	}
	f.lastMod[key] = now
	return path, true
}

// keyTracker resolves Kernel-Registry KeyObjects into full kernel paths
// (\REGISTRY\MACHINE\...).
type keyTracker struct {
	names *nameTable
}

func newKeyTracker() *keyTracker { return &keyTracker{names: newNameTable(65536)} }

func isAbsRegistry(k string) bool {
	return len(k) >= 10 && strings.EqualFold(k[:10], `\REGISTRY\`)
}

func joinKey(base, rel string) string {
	switch {
	case rel == "":
		return base
	case base == "":
		return ""
	}
	return strings.TrimRight(base, `\`) + `\` + strings.TrimLeft(rel, `\`)
}

// opened records a successful CreateKey/OpenKey. RelativeName is relative
// to BaseObject (or to BaseName, when the event carries it), unless it is
// already absolute.
func (k *keyTracker) opened(keyObj, baseObj uint64, baseName, relName string) {
	var full string
	switch {
	case isAbsRegistry(relName):
		full = relName
	case isAbsRegistry(baseName):
		full = joinKey(baseName, relName)
	case baseObj != 0:
		full = joinKey(k.names.get(baseObj), relName)
	}
	if full != "" {
		k.names.set(keyObj, full)
	}
}

// closed records CloseKey.
func (k *keyTracker) closed(keyObj uint64) { k.names.del(keyObj) }

// resolve returns the full path of the key an event acted on and whether
// it is absolute. KeyObject identifies that key itself, so an absolute
// KeyName wins, then the tracked name of KeyObject; otherwise KeyName is
// returned as is (relative or empty, resolved=false).
func (k *keyTracker) resolve(keyObj uint64, keyName string) (string, bool) {
	if isAbsRegistry(keyName) {
		return keyName, true
	}
	if full := k.names.get(keyObj); full != "" {
		return full, true
	}
	return keyName, false
}

// rateGate allows at most perSec calls per wall-clock second. It caps the
// decode cost of high-volume ETW events before they are decoded; safe for
// concurrent use.
type rateGate struct {
	mu     sync.Mutex
	perSec int
	second int64
	n      int
	now    func() time.Time
}

func newRateGate(perSec int) *rateGate { return &rateGate{perSec: perSec, now: time.Now} }

func (g *rateGate) allow() bool {
	sec := g.now().Unix()
	g.mu.Lock()
	defer g.mu.Unlock()
	if sec != g.second {
		g.second, g.n = sec, 0
	}
	if g.n >= g.perSec {
		return false
	}
	g.n++
	return true
}
