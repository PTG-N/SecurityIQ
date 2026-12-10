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
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/events"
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
//
// The sensor's real-time ETW session delivers each CPU's buffer when it
// flushes (FlushTimer 1 s) and does not merge buffers by time, so events
// of one key can arrive out of order when the thread moved between CPUs:
// SetValueKey before the CreateKey/OpenKey that named its KeyObject, a
// CreateKey before the OpenKey of its BaseObject, or CloseKey before the
// SetValueKey it followed. The tracker therefore
//   - keeps an entry whose base is not known yet as (base, relative name)
//     and resolves it when the base appears (fullOf),
//   - keeps a closed key for keyGrace before forgetting it, and
//   - lets the sensor hold a change event it cannot resolve for keyHold
//     (hold/release) and emits it resolved, or as before (relative name,
//     key_resolved=false) when the window passes.
type keyTracker struct {
	max     int
	entries map[uint64]*keyEntry
	order   []uint64
	held    []heldReg
	maxHeld int
	now     func() time.Time
}

type keyEntry struct {
	full   string    // absolute kernel path, once known
	base   uint64    // otherwise: rel is relative to this KeyObject
	rel    string    //
	closed time.Time // CloseKey seen (zero while open)
}

// heldReg is a registry change event waiting for its key's name.
type heldReg struct {
	obj  uint64
	ev   events.Event
	seen time.Time
}

const (
	// keyGrace and keyHold exceed the session's 1 s flush timer with room
	// for a busy consumer.
	keyGrace   = 3 * time.Second
	keyHold    = 3 * time.Second
	maxKeyHeld = 4096
	maxKeyRefs = 16 // longest BaseObject chain followed
)

func newKeyTracker() *keyTracker {
	return &keyTracker{max: 65536, entries: map[uint64]*keyEntry{}, maxHeld: maxKeyHeld, now: time.Now}
}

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

func (k *keyTracker) put(obj uint64, e *keyEntry) {
	if _, ok := k.entries[obj]; !ok {
		if len(k.entries) >= k.max {
			k.evict()
		}
		k.order = append(k.order, obj)
	}
	k.entries[obj] = e
}

// evict drops closed entries, then the oldest half, when the table is full.
func (k *keyTracker) evict() {
	for obj, e := range k.entries {
		if !e.closed.IsZero() {
			delete(k.entries, obj)
		}
	}
	if len(k.entries) >= k.max {
		for _, obj := range k.order[:len(k.order)/2] {
			delete(k.entries, obj)
		}
	}
	k.compact()
}

func (k *keyTracker) compact() {
	live := k.order[:0:0]
	for _, obj := range k.order {
		if _, ok := k.entries[obj]; ok {
			live = append(live, obj)
		}
	}
	k.order = live
}

// opened records a successful CreateKey/OpenKey. RelativeName is relative
// to BaseObject (or to BaseName, when the event carries it), unless it is
// already absolute. A newer open of the same KeyObject replaces the entry.
func (k *keyTracker) opened(keyObj, baseObj uint64, baseName, relName string) {
	if keyObj == 0 {
		return
	}
	e := &keyEntry{}
	switch {
	case isAbsRegistry(relName):
		e.full = relName
	case isAbsRegistry(baseName):
		e.full = joinKey(baseName, relName)
	case baseObj != 0 && baseObj != keyObj:
		if b := k.fullOf(baseObj, 0); b != "" {
			e.full = joinKey(b, relName)
		} else {
			e.base, e.rel = baseObj, relName // the base's open may still come
		}
	default:
		return
	}
	k.put(keyObj, e)
}

// closed records CloseKey (or DeleteKey). The entry is kept for keyGrace,
// because events of the key may still be in another CPU's buffer.
func (k *keyTracker) closed(keyObj uint64) {
	if e := k.entries[keyObj]; e != nil && e.closed.IsZero() {
		e.closed = k.now()
	}
}

// fullOf returns the absolute path of obj, following unresolved BaseObject
// links (and remembering the result), or "".
func (k *keyTracker) fullOf(obj uint64, depth int) string {
	e := k.entries[obj]
	if e == nil {
		return ""
	}
	if e.full != "" || e.base == 0 || depth >= maxKeyRefs {
		return e.full
	}
	if b := k.fullOf(e.base, depth+1); b != "" {
		e.full, e.base, e.rel = joinKey(b, e.rel), 0, ""
	}
	return e.full
}

// resolve returns the full path of the key an event acted on and whether
// it is absolute. KeyObject identifies that key itself, so an absolute
// KeyName wins, then the tracked name of KeyObject; otherwise KeyName is
// returned as is (relative or empty, resolved=false).
func (k *keyTracker) resolve(keyObj uint64, keyName string) (string, bool) {
	if isAbsRegistry(keyName) {
		return keyName, true
	}
	if full := k.fullOf(keyObj, 0); full != "" {
		return full, true
	}
	return keyName, false
}

// hold keeps an unresolved change event of keyObj until release. It
// reports false when too many are held; the caller then emits it as is.
func (k *keyTracker) hold(keyObj uint64, ev events.Event) bool {
	if keyObj == 0 || len(k.held) >= k.maxHeld {
		return false
	}
	k.held = append(k.held, heldReg{obj: keyObj, ev: ev, seen: k.now()})
	return true
}

// route decides what the sensor does with a registry change event ev on
// keyObj, as mapped from the record (Registry.Key may be empty when the
// record carried no KeyName). A resolved event is returned to emit now. An
// unresolved one is held for release, which emits it once the key's name
// arrives, or after keyHold unresolved. When it cannot be held (no
// KeyObject, or too many held) it is returned to emit as is, unless it has
// no name at all: then it is dropped, as it could not pass validation.
func (k *keyTracker) route(keyObj uint64, ev events.Event) (events.Event, bool) {
	if ev.Raw["key_resolved"] == true {
		return ev, true
	}
	if k.hold(keyObj, ev) {
		return events.Event{}, false
	}
	if ev.Registry == nil || ev.Registry.Key == "" {
		return events.Event{}, false
	}
	return ev, true
}

// unresolvedKey names a key known only by its kernel KeyObject.
func unresolvedKey(obj uint64) string {
	return fmt.Sprintf("<unresolved KeyObject 0x%x>", obj)
}

// release returns the held events whose key is now known (Registry.Key set
// to the full path, raw_event.key_resolved=true) and, after keyHold or when
// all is set (the sensor stops), the rest unchanged. It also forgets keys
// closed more than keyGrace ago. Events come out in the order held.
func (k *keyTracker) release(all bool) []events.Event {
	now := k.now()
	var out []events.Event
	keep := k.held[:0]
	for _, h := range k.held {
		if full := k.fullOf(h.obj, 0); full != "" {
			if key := registryHive(full); key != "" && h.ev.Registry != nil {
				h.ev.Registry.Key = key
				if h.ev.Raw == nil {
					h.ev.Raw = map[string]interface{}{}
				}
				h.ev.Raw["key_resolved"] = true
			}
			out = append(out, h.ev)
			continue
		}
		if all || now.Sub(h.seen) >= keyHold {
			if h.ev.Registry != nil && h.ev.Registry.Key == "" {
				// The record carried no name and the key never resolved:
				// name it by its KeyObject so the event stays valid.
				h.ev.Registry.Key = unresolvedKey(h.obj)
			}
			out = append(out, h.ev)
			continue
		}
		keep = append(keep, h)
	}
	for i := len(keep); i < len(k.held); i++ {
		k.held[i] = heldReg{} // drop references
	}
	k.held = keep
	n := len(k.entries)
	for obj, e := range k.entries {
		if !e.closed.IsZero() && now.Sub(e.closed) >= keyGrace {
			delete(k.entries, obj)
		}
	}
	if len(k.entries) != n {
		k.compact()
	}
	return out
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

func (g *rateGate) allow() bool { return g.allowUpTo(g.perSec) }

// allowUpTo is allow with a lower cap for this call: the gate's count for
// the current second is shared, so a gate tightened under budget pressure
// lets through at most limit events in that second.
func (g *rateGate) allowUpTo(limit int) bool {
	sec := g.now().Unix()
	g.mu.Lock()
	defer g.mu.Unlock()
	if sec != g.second {
		g.second, g.n = sec, 0
	}
	if g.n >= limit {
		return false
	}
	g.n++
	return true
}
