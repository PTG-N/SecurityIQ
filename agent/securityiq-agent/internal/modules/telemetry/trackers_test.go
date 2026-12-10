package telemetry

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func TestNameTableBounded(t *testing.T) {
	nt := newNameTable(100)
	for i := 1; i <= 1000; i++ {
		nt.set(uint64(i), fmt.Sprint("f", i))
	}
	if nt.len() > 100 || nt.get(1000) != "f1000" || nt.get(1) != "" {
		t.Fatalf("len %d", nt.len())
	}
	for i := 0; i < 10000; i++ {
		nt.set(5000, "x")
		nt.del(5000)
	}
	if len(nt.order) > 300 {
		t.Fatalf("order grew to %d", len(nt.order))
	}
	nt.set(0, "zero")
	nt.set(7, "")
	if nt.get(0) != "" || nt.get(7) != "" {
		t.Fatal("zero key or empty name stored")
	}
}

func TestFileTrackerRenameAndModify(t *testing.T) {
	f := newFileTracker()
	f.named(0xA, `C:\docs\report.docx`)
	if old := f.renamed(0xA, `C:\docs\report.docx.locked`); old != `C:\docs\report.docx` {
		t.Fatalf("old %q", old)
	}
	// Second rename: old is the previous new name.
	if old := f.renamed(0xA, `C:\docs\final.docx`); old != `C:\docs\report.docx.locked` {
		t.Fatalf("old %q", old)
	}
	// Unknown key or same name: no old path.
	if old := f.renamed(0xB, `C:\x`); old != "" {
		t.Fatal(old)
	}
	if old := f.renamed(0xB, `C:\X`); old != "" {
		t.Fatal("same name reported as old path")
	}
	now := time.Now()
	if p, ok := f.modified(0xA, now); !ok || p != `C:\docs\final.docx` {
		t.Fatal(p, ok)
	}
	if _, ok := f.modified(0xA, now.Add(time.Second)); ok {
		t.Fatal("not de-duplicated")
	}
	if _, ok := f.modified(0xA, now.Add(61*time.Second)); !ok {
		t.Fatal("not reported after the window")
	}
	if _, ok := f.modified(0xC, now); ok {
		t.Fatal("unknown key reported")
	}
	f.deleted(0xA)
	if _, ok := f.modified(0xA, now.Add(time.Hour)); ok {
		t.Fatal("deleted key reported")
	}
}

func TestKeyTracker(t *testing.T) {
	k := newKeyTracker()
	const run = `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	k.opened(0x10, 0, "", `\REGISTRY\MACHINE\SOFTWARE`)
	k.opened(0x20, 0x10, "", `Microsoft\Windows\CurrentVersion\Run`)
	if got, ok := k.resolve(0x20, "Run"); !ok || got != run {
		t.Fatalf("%q %v", got, ok)
	}
	if got, ok := k.resolve(0x20, ""); !ok || got != run {
		t.Fatalf("%q", got)
	}
	k.opened(0x30, 0x999, `\REGISTRY\USER\S-1-5-21-1`, `Software\Evil`)
	if got, _ := k.resolve(0x30, ""); got != `\REGISTRY\USER\S-1-5-21-1\Software\Evil` {
		t.Fatal(got)
	}
	// Absolute KeyName wins; unknown base yields no entry.
	if got, ok := k.resolve(0x999, `\REGISTRY\MACHINE\SYSTEM\X`); !ok || got != `\REGISTRY\MACHINE\SYSTEM\X` {
		t.Fatal(got)
	}
	k.opened(0x40, 0x888, "", "Sub")
	if got, ok := k.resolve(0x40, "Sub"); ok || got != "Sub" {
		t.Fatalf("unresolved %q %v", got, ok)
	}
	// A closed key still resolves for keyGrace (its events may sit in
	// another CPU's buffer), then is forgotten.
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	k.closed(0x20)
	if _, ok := k.resolve(0x20, "Run"); !ok {
		t.Fatal("closed key forgotten before the grace period")
	}
	now = now.Add(keyGrace)
	k.release(false)
	if _, ok := k.resolve(0x20, "Run"); ok {
		t.Fatal("closed key still resolves after the grace period")
	}
	if registryHive(run) != `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` {
		t.Fatal("hive mapping")
	}
}

func TestRateGate(t *testing.T) {
	now := time.Unix(1000, 0)
	g := newRateGate(3)
	g.now = func() time.Time { return now }
	n := 0
	for i := 0; i < 10; i++ {
		if g.allow() {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("allowed %d", n)
	}
	now = now.Add(time.Second)
	if !g.allow() {
		t.Fatal("not reset in the next second")
	}
}

// regStep is one Kernel-Registry event as the sensor's handleRegistry sees
// it: 1/2 open (KeyObject, BaseObject, BaseName, RelativeName), 13 close,
// 5 set value (KeyObject, KeyName). The recorded sequence below is what
// "reg add HKCU\Software\SecurityIQ-Test /v probe" produces: advapi32 opens
// the user's hive by its absolute name, creates the subkey relative to that
// handle (BaseName empty, as on real systems), sets the value through the
// new handle (KeyName empty or relative) and closes both handles.
type regStep struct {
	id        int
	obj, base uint64
	baseName  string
	name      string // RelativeName (1/2) or KeyName (5)
}

const (
	hkcuObj = 0xffffc28a1b2c3d40
	testObj = 0xffffc28a1b2c9e80
	hkcuSID = `S-1-5-21-1004336348-1177238915-682003330-500`
)

var regAddProbe = []regStep{
	{id: 2, obj: hkcuObj, name: `\REGISTRY\USER\` + hkcuSID},
	{id: 1, obj: testObj, base: hkcuObj, name: `Software\SecurityIQ-Test`},
	{id: 5, obj: testObj, name: ""},
	{id: 13, obj: testObj},
	{id: 13, obj: hkcuObj},
}

// feedReg replays steps the way handleRegistry does and returns the
// registry_set events emitted, after release ticks every 500 ms.
func feedReg(t *testing.T, steps []regStep) []events.Event {
	t.Helper()
	k := newKeyTracker()
	now := time.Unix(5000, 0)
	k.now = func() time.Time { return now }
	var out []events.Event
	for _, st := range steps {
		switch st.id {
		case 1, 2:
			k.opened(st.obj, st.base, st.baseName, st.name)
		case 13:
			k.closed(st.obj)
		case 5:
			full, ok := k.resolve(st.obj, st.name)
			e := events.Event{Type: events.RegistrySet, Registry: &events.Registry{Key: registryHive(full), Value: "probe"},
				Raw: map[string]interface{}{"key_resolved": ok}}
			if e, now := k.route(st.obj, e); now {
				out = append(out, e)
			}
		}
		now = now.Add(500 * time.Millisecond)
		out = append(out, k.release(false)...)
	}
	for i := 0; i < 10; i++ {
		now = now.Add(500 * time.Millisecond)
		out = append(out, k.release(false)...)
	}
	if len(k.held) != 0 {
		t.Fatalf("%d events still held after the hold window", len(k.held))
	}
	return out
}

// TestRegistryFullPathRecordedSequence: the set value gets the full HKU
// path whether the events arrive in order or reordered across CPU buffers
// (real-time ETW does not merge per-CPU buffers by time).
func TestRegistryFullPathRecordedSequence(t *testing.T) {
	want := `HKU\` + hkcuSID + `\Software\SecurityIQ-Test`
	s := regAddProbe
	orders := map[string][]regStep{
		"in order":                        s,
		"set value before create":         {s[0], s[2], s[1], s[3], s[4]},
		"create before the base open":     {s[1], s[0], s[2], s[3], s[4]},
		"close before set value":          {s[0], s[1], s[3], s[4], s[2]},
		"set value first, base open last": {s[2], s[1], s[3], s[0], s[4]},
	}
	for name, steps := range orders {
		out := feedReg(t, steps)
		if len(out) != 1 {
			t.Fatalf("%s: %d events, want 1", name, len(out))
		}
		e := out[0]
		if e.Registry.Key != want || e.Raw["key_resolved"] != true || !strings.HasPrefix(e.Registry.Key, `HKU\`) {
			t.Errorf("%s: key %q resolved=%v, want %q", name, e.Registry.Key, e.Raw["key_resolved"], want)
		}
	}
}

// TestRegistryHeldEventTiming drives route and release with an injected
// clock, as the sensor's 500 ms registry tick does: an event whose record
// carried no KeyName is emitted as soon as the key's name arrives late,
// and, when the name never arrives, exactly once after keyHold, named by
// its KeyObject. (Before run 3 the sensor dropped a nameless record in
// mapRegistry, before it could be held.)
func TestRegistryHeldEventTiming(t *testing.T) {
	now := time.Unix(5000, 0)
	k := newKeyTracker()
	k.now = func() time.Time { return now }
	nameless := func() events.Event {
		return events.Event{Type: events.RegistrySet, OccurredAt: now, Registry: &events.Registry{Key: "", Value: "probe"},
			Raw: map[string]interface{}{"key_resolved": false}}
	}
	if _, emitNow := k.route(testObj, nameless()); emitNow {
		t.Fatal("unresolved event emitted at once")
	}
	now = now.Add(time.Second)
	if out := k.release(false); len(out) != 0 {
		t.Fatalf("released before the name arrived: %+v", out)
	}
	k.opened(testObj, hkcuObj, "", `Software\SecurityIQ-Test`)
	k.opened(hkcuObj, 0, "", `\REGISTRY\USER\`+hkcuSID)
	out := k.release(false)
	want := `HKU\` + hkcuSID + `\Software\SecurityIQ-Test`
	if len(out) != 1 || out[0].Registry.Key != want || out[0].Raw["key_resolved"] != true {
		t.Fatalf("late name: %+v", out)
	}
	validateEvent(t, out[0])

	// Never named: held through keyHold, then emitted once, unresolved.
	const lost = 0xffffa00000099999
	if _, emitNow := k.route(lost, nameless()); emitNow {
		t.Fatal("unresolved event emitted at once")
	}
	for i := 0; i < 5; i++ { // 2.5 s
		now = now.Add(500 * time.Millisecond)
		if out := k.release(false); len(out) != 0 {
			t.Fatalf("released after %d ticks: %+v", i+1, out)
		}
	}
	now = now.Add(500 * time.Millisecond) // 3 s
	out = k.release(false)
	if len(out) != 1 || out[0].Registry.Key != unresolvedKey(lost) || out[0].Raw["key_resolved"] != false {
		t.Fatalf("never named: %+v", out)
	}
	validateEvent(t, out[0])
	now = now.Add(time.Minute)
	if out := k.release(true); len(out) != 0 {
		t.Fatalf("released twice: %+v", out)
	}

	// Not holdable: a nameless event is dropped, a named one emitted as is.
	if _, emitNow := k.route(0, nameless()); emitNow {
		t.Fatal("nameless event without KeyObject emitted")
	}
	named := nameless()
	named.Registry.Key = `Software\Old`
	if e, emitNow := k.route(0, named); !emitNow || e.Registry.Key != `Software\Old` {
		t.Fatalf("named event without KeyObject: %v %+v", emitNow, e)
	}
}

func validateEvent(t *testing.T, e events.Event) {
	t.Helper()
	e.ID, e.DeviceID, e.Module, e.Severity = "x", "d", "telemetry", events.SevInfo
	if err := e.Validate(); err != nil {
		t.Fatalf("%v: %+v", err, e)
	}
}

// A key opened before the session started never resolves: the event is
// held for keyHold only, then emitted with its relative name, unresolved.
func TestRegistryUnknownKeyReleasedAfterHold(t *testing.T) {
	out := feedReg(t, []regStep{{id: 5, obj: 0x1234, name: `Software\Old`}})
	if len(out) != 1 || out[0].Registry.Key != `Software\Old` || out[0].Raw["key_resolved"] != false {
		t.Fatalf("%+v", out)
	}
	k := newKeyTracker()
	k.maxHeld = 1
	if !k.hold(1, events.Event{}) || k.hold(2, events.Event{}) {
		t.Fatal("hold limit not applied")
	}
	if got := k.release(true); len(got) != 1 {
		t.Fatalf("release(all) returned %d", len(got))
	}
}
