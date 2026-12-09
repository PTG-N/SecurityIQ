package telemetry

import (
	"fmt"
	"testing"
	"time"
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
	k.closed(0x20)
	if _, ok := k.resolve(0x20, "Run"); ok {
		t.Fatal("closed key still resolves")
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
