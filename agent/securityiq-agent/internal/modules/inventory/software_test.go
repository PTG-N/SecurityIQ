package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

const dpkgStatus = `Package: openssl
Status: install ok installed
Priority: optional
Architecture: amd64
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Version: 3.0.2-0ubuntu1.15
Description: Secure Sockets Layer toolkit
 continuation line: Version: 9.9

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.2-0ubuntu1.15

Package: libc6
Status: hold ok installed
Architecture: i386
Multi-Arch: same
Source: glibc (2.35-0ubuntu3.6)
Version: 2.35-0ubuntu3.6+b1

Package: removed-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: bash
Status: install ok installed
Architecture: amd64
Version: 1:5.1-6ubuntu1
`

func TestParseDpkgStatus(t *testing.T) {
	rows := ParseDpkgStatus([]byte(dpkgStatus), "ubuntu", "22.04")
	if len(rows) != 4 {
		t.Fatalf("rows = %v", rows)
	}
	by := map[string]SoftwareRow{}
	for _, r := range rows {
		by[r["name"]+":"+r["arch"]] = r
	}
	if r := by["openssl:amd64"]; r["source_name"] != "openssl" || r["source_version"] != "3.0.2-0ubuntu1.15" || r["source"] != "dpkg" ||
		r["purl"] != "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?arch=amd64&distro=ubuntu-22.04" || !strings.HasPrefix(r["publisher"], "Ubuntu Developers") {
		t.Fatalf("openssl = %v", r)
	}
	if r := by["libssl3:amd64"]; r["source_name"] != "openssl" || r["source_version"] != "3.0.2-0ubuntu1.15" {
		t.Fatalf("libssl3 = %v", r)
	}
	if r := by["libc6:i386"]; r["source_name"] != "glibc" || r["source_version"] != "2.35-0ubuntu3.6" || r["version"] != "2.35-0ubuntu3.6+b1" {
		t.Fatalf("libc6 = %v", r)
	}
	if r := by["bash:amd64"]; r["version"] != "1:5.1-6ubuntu1" {
		t.Fatalf("bash = %v", r)
	}
}

func TestParseRpm(t *testing.T) {
	out := "openssl-libs\t1\t3.0.7\t25.el9_3\tx86_64\tRed Hat, Inc.\topenssl-3.0.7-25.el9_3.src.rpm\n" +
		"gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)\t(none)\n" +
		"bash\t0\t5.1.8\t6.el9_1\tx86_64\t(none)\tbash-5.1.8-6.el9_1.src.rpm\n" +
		"short\tline\n"
	rows := ParseRpm([]byte(out), "rhel", "9.3")
	if len(rows) != 2 {
		t.Fatalf("rows = %v", rows)
	}
	if r := rows[0]; r["name"] != "openssl-libs" || r["epoch"] != "1" || r["version"] != "3.0.7-25.el9_3" || r["source_name"] != "openssl" ||
		r["publisher"] != "Red Hat, Inc." || r["purl"] != "pkg:rpm/rhel/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=rhel-9.3" {
		t.Fatalf("openssl-libs = %v", r)
	}
	if r := rows[1]; r["epoch"] != "" || r["publisher"] != "" || r["source_name"] != "bash" {
		t.Fatalf("bash = %v", r)
	}
	if srpmName("x.src.rpm") != "" || srpmName("python3.11-3.11.5-1.el9.src.rpm") != "python3.11" {
		t.Fatal("srpmName")
	}
}

func TestParseWindowsInventory(t *testing.T) {
	out := "\xef\xbb\xbf" + `{"os":{"product_name":"Windows 10 Enterprise","display_version":"23H2","release_id":"2009","build":"22631","ubr":3007,
	"edition":"Enterprise","installation_type":"Client","arch":"AMD64"},
	"apps":[{"name":"7-Zip 23.01 (x64 edition)","version":"23.01.00.0","publisher":"Igor Pavlov","key":"{23170F69-40C1-2702-2301-000001000000}","msi":1,"install_date":"20240102","scope":"machine","arch":"x64"},
	        {"name":"Mozilla Firefox (x64 en-US)","version":"121.0","publisher":"Mozilla","key":"Mozilla Firefox 121.0 (x64 en-US)","msi":0,"scope":"machine","arch":"x64"},
	        {"name":"NotMsi","version":"1","key":"{23170F69-40C1-2702-2301-000001000000}","msi":0,"scope":"user","arch":""}],
	"kbs":{"id":"KB5034441","installed_on":"2024-01-10"}}`
	inv, err := ParseWindowsInventory([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if inv.OS["build"] != "22631" || inv.OS["ubr"] != "3007" || inv.OS["display_version"] != "23H2" || inv.OS["version_id"] != "10.0.22631" || inv.OS["arch"] != "amd64" {
		t.Fatalf("os = %v", inv.OS)
	}
	if len(inv.Rows) != 4 {
		t.Fatalf("rows = %v", inv.Rows)
	}
	if inv.Rows[0]["product_code"] != "{23170F69-40C1-2702-2301-000001000000}" || inv.Rows[1]["product_code"] != "" || inv.Rows[2]["product_code"] != "" {
		t.Fatalf("product codes = %v", inv.Rows)
	}
	if kb := inv.Rows[3]; kb["source"] != "windows_kb" || kb["name"] != "KB5034441" || kb["install_date"] != "2024-01-10" {
		t.Fatalf("kb = %v", kb)
	}
	if _, err := ParseWindowsInventory([]byte("not json")); err == nil {
		t.Fatal("bad output accepted")
	}
}

const infoPlistXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDocumentTypes</key>
	<array><dict><key>CFBundleTypeName</key><string>nested</string></dict></array>
	<key>CFBundleIdentifier</key>
	<string>org.mozilla.firefox</string>
	<key>LSRequiresNativeExecution</key>
	<true/>
	<key>CFBundleName</key>
	<string>Firefox &amp; Co</string>
	<key>CFBundleShortVersionString</key>
	<string>121.0</string>
	<key>CFBundleVersion</key>
	<string>12123.12.5</string>
</dict>
</plist>`

// bplist builds a bplist00 document with a dict of ASCII string pairs.
func bplist(kv [][2]string) []byte {
	var objs [][]byte
	str := func(s string) []byte {
		if len(s) < 15 {
			return append([]byte{0x50 | byte(len(s))}, s...)
		}
		return append([]byte{0x5f, 0x10, byte(len(s))}, s...)
	}
	n := len(kv)
	dict := []byte{0xd0 | byte(n)}
	for i := range kv {
		dict = append(dict, byte(1+i))
	}
	for i := range kv {
		dict = append(dict, byte(1+n+i))
	}
	objs = append(objs, dict)
	for _, p := range kv {
		objs = append(objs, str(p[0]))
	}
	for _, p := range kv {
		objs = append(objs, str(p[1]))
	}
	out := []byte("bplist00")
	var offs []byte
	for _, o := range objs {
		offs = append(offs, byte(len(out)))
		out = append(out, o...)
	}
	table := len(out)
	out = append(out, offs...)
	tr := make([]byte, 32)
	tr[6], tr[7] = 1, 1
	tr[15] = byte(len(objs))
	tr[23] = 0
	tr[31] = byte(table)
	return append(out, tr...)
}

func TestParsePlist(t *testing.T) {
	v, err := ParsePlist([]byte(infoPlistXML))
	if err != nil {
		t.Fatal(err)
	}
	if v["CFBundleIdentifier"] != "org.mozilla.firefox" || v["CFBundleShortVersionString"] != "121.0" || v["CFBundleName"] != "Firefox & Co" {
		t.Fatalf("xml = %v", v)
	}
	if _, nested := v["CFBundleTypeName"]; nested {
		t.Fatal("nested key leaked to the top level")
	}
	row := macApp("/Applications/Firefox.app", v)
	if row["bundle_id"] != "org.mozilla.firefox" || row["version"] != "121.0" || row["build"] != "12123.12.5" || row["source"] != "macos_app" {
		t.Fatalf("row = %v", row)
	}
	b, err := ParsePlist(bplist([][2]string{{"CFBundleIdentifier", "com.google.Chrome"}, {"CFBundleShortVersionString", "120.0.6099.109"}}))
	if err != nil {
		t.Fatal(err)
	}
	if b["CFBundleIdentifier"] != "com.google.Chrome" || b["CFBundleShortVersionString"] != "120.0.6099.109" {
		t.Fatalf("binary = %v", b)
	}
	for _, bad := range [][]byte{[]byte("bplist00"), append([]byte("bplist00"), make([]byte, 40)...), []byte("<plist></plist>")} {
		if _, err := ParsePlist(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestOSRelease(t *testing.T) {
	rel := ParseOSRelease([]byte("# c\nNAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"))
	o := linuxOS(rel, "6.8.0-1\n", "amd64")
	if o["distro_id"] != "ubuntu" || o["version_id"] != "24.04" || o["codename"] != "noble" || o["kernel"] != "6.8.0-1" || o["distro_like"] != "debian" {
		t.Fatalf("os = %v", o)
	}
}

func TestSplitParts(t *testing.T) {
	var rows []SoftwareRow
	for i := 0; i < 3000; i++ {
		rows = append(rows, SoftwareRow{"source": "dpkg", "name": strings.Repeat("p", 40) + string(rune('a'+i%26)), "version": "1.2.3-4ubuntu5"})
	}
	parts := splitParts(rows, 44<<10)
	total := 0
	for _, p := range parts {
		b, _ := json.Marshal(p)
		if len(b) > 45<<10 {
			t.Fatalf("part of %d bytes", len(b))
		}
		total += len(p)
	}
	if total != 3000 || len(parts) < 3 {
		t.Fatalf("%d rows in %d parts", total, len(parts))
	}
	if p := splitParts(nil, 100); len(p) != 1 || len(p[0]) != 0 {
		t.Fatalf("empty = %v", p)
	}
}

type fakeSoftware struct {
	inv   SoftwareInventory
	calls int
}

func (f *fakeSoftware) collect(context.Context, runner.Runner) SoftwareInventory {
	f.calls++
	return f.inv
}

func snapshotEvents(rt interface{ Events() []events.Event }) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Type == events.InventorySnapshot {
			out = append(out, e)
		}
	}
	return out
}

func TestSoftwareSnapshot(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{})}}
	m, rt := start(t, fs)
	var rows []SoftwareRow
	for i := 0; i < 1200; i++ {
		rows = append(rows, SoftwareRow{"source": "dpkg", "name": "pkg-" + strings.Repeat("x", 30) + string(rune('a'+i%26)) + "-" + time.Duration(i).String(),
			"version": "1.0-1", "arch": "amd64", "bogus_key": "dropped"})
	}
	rows = append(rows, rows[0], SoftwareRow{"source": "dpkg"}) // duplicate and nameless rows are dropped
	sw := &fakeSoftware{inv: SoftwareInventory{OS: map[string]string{"platform": "linux", "distro_id": "ubuntu", "version_id": "22.04", "junk": "x"}, Rows: rows}}
	m.software = sw.collect
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	parts := snapshotEvents(rt)
	if len(parts) < 2 {
		t.Fatalf("%d parts", len(parts))
	}
	id := parts[0].Raw["snapshot_id"]
	got := 0
	for i, e := range parts {
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(e.Raw)
		if len(b) > 60<<10 {
			t.Fatalf("part %d raw_event is %d bytes", i, len(b))
		}
		if e.Raw["snapshot_id"] != id || e.Raw["part"] != i+1 || e.Raw["parts"] != len(parts) || e.Raw["complete"] != true ||
			e.Raw["row_count"] != 1200 || e.Module != "inventory" || e.Severity != events.SevInfo {
			t.Fatalf("part %d = %v", i, e.Raw)
		}
		osf := e.Raw["os"].(map[string]interface{})
		if osf["distro_id"] != "ubuntu" || osf["junk"] != nil {
			t.Fatalf("os = %v", osf)
		}
		for _, r := range e.Raw["rows"].([]interface{}) {
			if r.(map[string]interface{})["bogus_key"] != nil {
				t.Fatal("unknown key sent")
			}
			got++
		}
	}
	if got != 1200 {
		t.Fatalf("%d rows sent", got)
	}
	if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "software snapshot sent (1200 items") {
		t.Fatalf("health = %+v", h)
	}

	// Unchanged: nothing new until snapshot_interval has passed.
	now = now.Add(2 * time.Hour)
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(snapshotEvents(rt)); n != len(parts) {
		t.Fatalf("unchanged inventory resent: %d events", n)
	}
	now = now.Add(23 * time.Hour)
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(snapshotEvents(rt)); n != 2*len(parts) {
		t.Fatalf("not resent after the interval: %d events", n)
	}

	// A change is sent at once; an incomplete collection says so.
	sw.inv.Rows = sw.inv.Rows[:10]
	sw.inv.Errors = []string{"rpm: timed out"}
	now = now.Add(time.Hour)
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := snapshotEvents(rt)
	last := all[len(all)-1]
	if last.Raw["complete"] != false || last.Raw["parts"] != 1 || last.Raw["row_count"] != 10 || last.Raw["errors"] == nil {
		t.Fatalf("incomplete = %v", last.Raw)
	}

	// Nothing collected at all: no snapshot, health degraded.
	sw.inv.Rows = nil
	now = now.Add(time.Hour)
	before := len(snapshotEvents(rt))
	if err := m.SweepOnce(context.Background()); err == nil {
		t.Fatal("failed collection not reported")
	}
	if len(snapshotEvents(rt)) != before || m.Health().State != module.Degraded {
		t.Fatalf("health = %+v", m.Health())
	}

	// Policy can switch snapshots off.
	if err := m.ApplyPolicy(json.RawMessage(`{"software_snapshot": false}`)); err != nil {
		t.Fatal(err)
	}
	calls := sw.calls
	if err := m.SweepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sw.calls != calls {
		t.Fatal("collector ran with snapshots off")
	}
}

func TestSnapshotPolicy(t *testing.T) {
	p, err := ParsePolicy(nil)
	if err != nil || time.Duration(p.SnapshotInterval) != 24*time.Hour || !p.snapshotEnabled() {
		t.Fatalf("defaults = %+v %v", p, err)
	}
	if _, err := ParsePolicy(json.RawMessage(`{"snapshot_interval": "10m"}`)); err == nil {
		t.Fatal("10m accepted")
	}
	if p, err := ParsePolicy(json.RawMessage(`{"snapshot_interval": "6h", "software_snapshot": true}`)); err != nil || time.Duration(p.SnapshotInterval) != 6*time.Hour {
		t.Fatalf("6h = %+v %v", p, err)
	}
}

// A policy that arrives before the first sweep with a shorter jitter brings
// the first sweep (and so the first snapshot) forward.
func TestPolicyBringsFirstSweepForward(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{})}}
	m := NewWithSweep(fs.sweep)
	m.firstDelay = 10 * time.Millisecond
	m.canaryFolders = func() []string { return nil }
	if err := m.ApplyPolicy(json.RawMessage(`{"jitter": "1h", "interval": "2h"}`)); err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	time.Sleep(50 * time.Millisecond)
	if err := m.ApplyPolicy(json.RawMessage(`{"jitter": "1ms", "interval": "2h"}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fs.mu.Lock()
		calls := fs.calls
		fs.mu.Unlock()
		if calls > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("first sweep not brought forward")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newRuntime(t *testing.T) *moduletest.Runtime {
	return &moduletest.Runtime{Module: "inventory", Dir: t.TempDir()}
}

// The first snapshot is sent shortly after start, before the first sweep.
func TestFirstSnapshotBeforeFirstSweep(t *testing.T) {
	fs := &fakeSweeps{snaps: []*collect.Snapshot{snap(map[string]*collect.Table{})}}
	m := NewWithSweep(fs.sweep)
	m.firstDelay = 10 * time.Millisecond
	m.canaryFolders = func() []string { return nil }
	sw := &fakeSoftware{inv: SoftwareInventory{OS: map[string]string{"platform": "linux"}, Rows: []SoftwareRow{{"source": "dpkg", "name": "bash", "version": "5.2-1"}}}}
	m.software = sw.collect
	m.snapshotJitter = 10 * time.Millisecond
	if err := m.ApplyPolicy(json.RawMessage(`{"jitter": "1h", "interval": "2h"}`)); err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	deadline := time.Now().Add(3 * time.Minute)
	for len(snapshotEvents(rt)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no first snapshot")
		}
		time.Sleep(20 * time.Millisecond)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.calls != 0 {
		t.Fatal("the first snapshot waited for a sweep")
	}
}
