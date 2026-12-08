package patch

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

func byID(ups []Update) map[string]Update {
	m := map[string]Update{}
	for _, u := range ups {
		m[u.ID] = u
	}
	return m
}

func checkIDs(t *testing.T, ups []Update) {
	t.Helper()
	for _, u := range ups {
		if !ValidID(u.ID) {
			t.Errorf("id %q does not match the catalogue regex", u.ID)
		}
		if !validSeverity(u.Severity) || !knownClasses[u.Classification] {
			t.Errorf("%s: bad severity/classification %q/%q", u.ID, u.Severity, u.Classification)
		}
	}
}

func TestCatalogID(t *testing.T) {
	cases := map[string][]string{
		"apt-openssl-3.0.2-0ubuntu1.15":              {"apt", "openssl", "3.0.2-0ubuntu1.15"},
		"apt-bind9-1_9.18.18-0ubuntu0.22.04.2":       {"apt", "bind9", "1:9.18.18-0ubuntu0.22.04.2"},
		"apt-libc6_i386-2.36-9_deb12u4":              {"apt", "libc6:i386", "2.36-9+deb12u4"},
		"kb5031234":                                  {"KB5031234"},
		"mac-macos_sonoma_14.2-23c64":                {"mac", "macOS Sonoma 14.2-23C64"},
		"dnf-openssl-libs-1_3.0.7-25.el9_3.x86_64":   {"dnf", "openssl-libs", "1:3.0.7-25.el9_3.x86_64"},
		"apt-python3-urllib3-1.26.5-1_exp1ubuntu0.2": {"apt", "python3-urllib3", "1.26.5-1~exp1ubuntu0.2"},
	}
	for want, parts := range cases {
		if got := CatalogID(parts...); got != want {
			t.Errorf("CatalogID(%q) = %q, want %q", parts, got, want)
		}
	}
	long := CatalogID("apt", strings.Repeat("x", 200), "1.0")
	if len(long) != 128 || !ValidID(long) {
		t.Fatalf("long id %q (len %d)", long, len(long))
	}
	if long == CatalogID("apt", strings.Repeat("x", 200), "1.1") {
		t.Fatal("truncated ids collide")
	}
}

func TestParseAptSimulateUbuntu(t *testing.T) {
	ups := ParseAptSimulate(fixture(t, "apt-get-s-upgrade.txt"))
	if len(ups) != 10 {
		t.Fatalf("got %d updates, want 10", len(ups))
	}
	checkIDs(t, ups)
	m := byID(ups)
	o, ok := m["apt-openssl-3.0.2-0ubuntu1.15"]
	if !ok {
		t.Fatalf("openssl missing: %v", m)
	}
	if o.Classification != ClassSecurity || o.Severity != events.SevHigh || o.CurrentVersion != "3.0.2-0ubuntu1.14" ||
		o.Ref != "openssl=3.0.2-0ubuntu1.15" || o.Arch != "amd64" {
		t.Fatalf("openssl parsed as %+v", o)
	}
	b := m["apt-bind9-host-1_9.18.18-0ubuntu0.22.04.2"]
	if b.Ref != "bind9-host=1:9.18.18-0ubuntu0.22.04.2" || b.Arch != "amd64" {
		t.Fatalf("bind9-host (trailing []) parsed as %+v", b)
	}
	tz := m["apt-tzdata-2024a-0ubuntu0.22.04"]
	if tz.Classification != ClassUpdate || tz.Severity != events.SevLow || tz.Arch != "all" {
		t.Fatalf("tzdata parsed as %+v", tz)
	}
}

func TestParseAptSimulateDebian(t *testing.T) {
	ups := ParseAptSimulate(fixture(t, "apt-get-s-upgrade-debian.txt"))
	if len(ups) != 3 {
		t.Fatalf("got %d", len(ups))
	}
	checkIDs(t, ups)
	m := byID(ups)
	if m["apt-libssl3-3.0.11-1_deb12u2"].Classification != ClassSecurity {
		t.Fatalf("Debian-Security origin not classified: %+v", ups)
	}
	libc := m["apt-libc6_i386-2.36-9_deb12u4"]
	if libc.Ref != "libc6:i386=2.36-9+deb12u4" || libc.Classification != ClassUpdate || !libc.RebootRequired {
		t.Fatalf("multiarch libc6 parsed as %+v", libc)
	}
	if _, _, err := aptRef(libc.Ref); err != nil {
		t.Fatal(err)
	}
	if len(ParseAptSimulate(fixture(t, "apt-get-s-upgrade-none.txt"))) != 0 {
		t.Fatal("no-update output produced updates")
	}
}

func TestParseAptListAgreesWithSimulate(t *testing.T) {
	list := byID(ParseAptList(fixture(t, "apt-list-upgradable.txt")))
	sim := byID(ParseAptSimulate(fixture(t, "apt-get-s-upgrade.txt")))
	if len(list) != 5 {
		t.Fatalf("got %d", len(list))
	}
	for _, id := range []string{"apt-openssl-3.0.2-0ubuntu1.15", "apt-bind9-dnsutils-1_9.18.18-0ubuntu0.22.04.2", "apt-tzdata-2024a-0ubuntu0.22.04"} {
		l, s := list[id], sim[id]
		if l.ID == "" || l.Ref != s.Ref || l.Classification != s.Classification || l.CurrentVersion != s.CurrentVersion {
			t.Errorf("%s: list %+v vs simulate %+v", id, l, s)
		}
	}
	if _, ok := list["apt-linux-generic-5.15.0.91.88"]; !ok {
		t.Error("held-back package missing from list parse")
	}
}

func TestAptRefRejectsInjection(t *testing.T) {
	for _, ref := range []string{"-oAPT::Foo=1", "pkg=1.0 --allow-unauthenticated", "pkg", "pkg=", "=1.0", "pkg=$(id)", "pkg=1;reboot"} {
		if _, _, err := aptRef(ref); err == nil {
			t.Errorf("aptRef(%q) accepted", ref)
		}
	}
}

func TestParseDnf(t *testing.T) {
	ups := ParseDnfCheckUpdate(fixture(t, "dnf-check-update.txt"))
	if len(ups) != 9 {
		for _, u := range ups {
			t.Log(u.ID)
		}
		t.Fatalf("got %d updates, want 9 (Obsoleting section must be ignored)", len(ups))
	}
	ApplyDnfAdvisories(ups, ParseDnfUpdateinfo(fixture(t, "dnf-updateinfo-security.txt")))
	checkIDs(t, ups)
	m := byID(ups)
	ol := m["dnf-openssl-libs-1_3.0.7-25.el9_3.x86_64"]
	if ol.Ref != "openssl-libs-1:3.0.7-25.el9_3.x86_64" || ol.Classification != ClassSecurity || ol.Severity != events.SevMedium ||
		!reflect.DeepEqual(ol.Advisories, []string{"RHSA-2024:0310"}) {
		t.Fatalf("openssl-libs parsed as %+v", ol)
	}
	g := m["dnf-glibc-2.34-83.el9_3.7.x86_64"]
	if g.Severity != events.SevCritical || len(g.Advisories) != 2 || !g.RebootRequired {
		t.Fatalf("glibc should take the highest advisory severity: %+v", g)
	}
	k := m["dnf-kernel-5.14.0-362.13.1.el9_3.x86_64"]
	if k.Severity != events.SevHigh || !k.RebootRequired {
		t.Fatalf("kernel parsed as %+v", k)
	}
	if _, ok := m["dnf-python3-unbound-very-long-package-name-for-wrapping-1.16.2-3.el9_3.5.x86_64"]; !ok {
		t.Fatal("wrapped line not joined")
	}
	if tz := m["dnf-tzdata-2023d-1.el9.noarch"]; tz.Classification != ClassUpdate {
		t.Fatalf("tzdata: %+v", tz)
	}
	if nm := m["dnf-networkmanager-1_1.44.0-4.el9_3.x86_64"]; nm.Ref != "NetworkManager-1:1.44.0-4.el9_3.x86_64" {
		t.Fatalf("NetworkManager: %+v", nm)
	}
}

func TestParseDnf5Updateinfo(t *testing.T) {
	advs := ParseDnfUpdateinfo(fixture(t, "dnf5-updateinfo-security.txt"))
	if len(advs) != 2 || advs[0].Name != "openssl-libs" || advs[0].EVR != "1:3.1.4-2.fc39" || advs[0].Severity != "Important" || advs[1].Name != "curl" {
		t.Fatalf("%+v", advs)
	}
}

func TestSplitNEVRA(t *testing.T) {
	n, evr, a, ok := splitNEVRA("python3-libs-3.9.18-1.el9_3.x86_64")
	if !ok || n != "python3-libs" || evr != "3.9.18-1.el9_3" || a != "x86_64" {
		t.Fatal(n, evr, a, ok)
	}
	for _, bad := range []string{"noarch", "foo.x86_64", "foo-1.x86_64"} {
		if _, _, _, ok := splitNEVRA(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseSoftwareUpdate(t *testing.T) {
	ups := ParseSoftwareUpdateList(fixture(t, "softwareupdate-list.txt"))
	if len(ups) != 6 {
		t.Fatalf("got %d", len(ups))
	}
	checkIDs(t, ups)
	m := byID(ups)
	os := m["mac-macos_sonoma_14.2-23c64"]
	if os.Title != "macOS Sonoma 14.2" || os.Version != "14.2" || !os.RebootRequired || os.Severity != events.SevMedium ||
		os.Classification != ClassUpdate || os.SizeBytes != 7013310<<10 || os.Ref != "macOS Sonoma 14.2-23C64" {
		t.Fatalf("sonoma: %+v", os)
	}
	if s := m["mac-safari17.2venturaauto-17.2"]; s.RebootRequired || s.Severity != events.SevLow || s.SizeBytes != 162019<<10 {
		t.Fatalf("safari: %+v", s)
	}
	bsi := m["mac-background_security_improvement_26.1__a_-25b78a"]
	if bsi.Classification != ClassSecurity || bsi.Severity != events.SevHigh || !macLabelRe.MatchString(bsi.Ref) {
		t.Fatalf("security response: %+v", bsi)
	}
	if up := m["mac-macos_sequoia_15.0-24a335"]; up.Classification != ClassUpgrade {
		t.Fatalf("major upgrade: %+v", up)
	}
	if x := m["mac-xprotectplistconfigdata_10_15-5240"]; x.Classification != ClassSecurity {
		t.Fatalf("xprotect: %+v", x)
	}
	if len(ParseSoftwareUpdateList(fixture(t, "softwareupdate-list-none.txt"))) != 0 {
		t.Fatal("no-update output produced updates")
	}
}

func TestParseWUA(t *testing.T) {
	ups, err := ParseWUAAssess([]byte(fixture(t, "wua-assess.json")))
	if err != nil {
		t.Fatal(err)
	}
	ups = dedupe(ups)
	if len(ups) != 6 {
		t.Fatalf("got %d (invalid GUID must be dropped)", len(ups))
	}
	checkIDs(t, ups)
	m := byID(ups)
	cu := m["kb5032190"]
	if cu.Ref != "6e4c3a0b-27d5-4d1f-9c1b-7e9a0f6c2b11" || cu.Severity != events.SevCritical || cu.Classification != ClassSecurity ||
		!cu.RebootRequired || cu.SizeBytes != 716177408 || cu.Name != "KB5032190" || len(cu.Advisories) != 3 {
		t.Fatalf("cumulative update: %+v", cu)
	}
	def := m["kb2267602"]
	if def.Classification != ClassDefinition || def.Severity != events.SevLow || def.RebootRequired {
		t.Fatalf("defender (unwrapped KB string): %+v", def)
	}
	if m["kb5032007"].Severity != events.SevHigh {
		t.Fatal(".NET update severity")
	}
	drv := m["wu-b7c8d9e0-2222-4333-8444-555566667777"]
	if drv.Classification != ClassDriver {
		t.Fatalf("driver without KB: %+v", drv)
	}
	// Two updates sharing KB890830 fall back to wu-<guid>.
	if _, ok := m["kb890830"]; ok {
		t.Fatal("colliding KB kept its kb id")
	}
	if _, ok := m["wu-c0ffee00-3333-4444-8555-666677778888"]; !ok {
		t.Fatalf("collision fallback missing: %v", m)
	}
}

func TestParseWUASingleObjectAndLocalisedName(t *testing.T) {
	ups, err := ParseWUAAssess([]byte(fixture(t, "wua-assess-single.json")))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 1 || ups[0].ID != "kb5032190" || ups[0].Classification != ClassSecurity {
		t.Fatalf("%+v", ups)
	}
	none, err := ParseWUAAssess([]byte(fixture(t, "wua-assess-none.json")))
	if err != nil || len(none) != 0 {
		t.Fatal(none, err)
	}
	if _, err := ParseWUAAssess([]byte(fixture(t, "wua-error.json"))); err == nil || !strings.Contains(err.Error(), "8024402C") {
		t.Fatalf("error doc: %v", err)
	}
}

func TestWUAProviderInstall(t *testing.T) {
	dir := t.TempDir()
	f := &fakeRunner{respond: map[string]fakeResp{
		"powershell": {stdout: fixture(t, "wua-install.json")},
	}}
	w := &WUA{Run: f, Dir: dir}
	ups := []Update{
		{ID: "kb5032190", Ref: "6e4c3a0b-27d5-4d1f-9c1b-7e9a0f6c2b11", RebootRequired: true},
		{ID: "kb5032007", Ref: "a1b2c3d4-1111-4222-8333-444455556666"},
		{ID: "kb9999999", Ref: "99999999-1111-4222-8333-444455556666"},
	}
	out, err := w.Install(context.Background(), ups, false)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Status != OutInstalled || !out[0].RebootRequired || out[1].Status != OutFailed ||
		!strings.Contains(out[1].Detail, "0x80240017") || out[2].Status != OutFailed {
		t.Fatalf("%+v", out)
	}
	calls := f.Calls()
	args := calls[0].Args
	if calls[0].Bin != runner.PowerShell || args[len(args)-4] != "install" || args[len(args)-3] != ups[0].Ref {
		t.Fatalf("args %q", args)
	}
	// The script on disk is exactly the embedded copy, and ids are separate argv entries.
	script, err := os.ReadFile(args[len(args)-5])
	if err != nil || !strings.HasSuffix(string(script), string(wuaScript)) {
		t.Fatal("script on disk differs from embedded copy", err)
	}
	for _, a := range args {
		if strings.Contains(a, "Search(") || strings.Contains(a, ";") {
			t.Fatalf("script text leaked into argv: %q", a)
		}
	}
	// A malformed ref never reaches PowerShell.
	f2 := &fakeRunner{}
	if _, err := (&WUA{Run: f2, Dir: dir}).Install(context.Background(), []Update{{ID: "x", Ref: "'; Restart-Computer; '"}}, false); err == nil || len(f2.Calls()) != 0 {
		t.Fatalf("bad ref accepted: %v", err)
	}
}

func TestWUAScriptIsFixed(t *testing.T) {
	s := string(wuaScript)
	for _, banned := range []string{"Invoke-Expression", "iex ", "Start-Process", "& $", "[scriptblock]", "Add-Type", "DownloadString"} {
		if strings.Contains(s, banned) {
			t.Errorf("wua.ps1 contains %q", banned)
		}
	}
	if !strings.Contains(s, "IsInstalled=0 and IsHidden=0") {
		t.Error("search criteria changed")
	}
}

func TestAptProviderInstallArgs(t *testing.T) {
	f := &fakeRunner{respond: map[string]fakeResp{
		"apt-get -s -q install": {stdout: "Inst openssl [3.0.2-0ubuntu1.14] (3.0.2-0ubuntu1.15 Ubuntu:22.04/jammy-security [amd64])\n"},
	}}
	a := &Apt{Run: f}
	ups := []Update{
		{ID: "apt-openssl-3.0.2-0ubuntu1.15", Ref: "openssl=3.0.2-0ubuntu1.15"},
		{ID: "apt-vim-2_8.2", Ref: "vim=2:8.2"},
	}
	out, err := a.Install(context.Background(), ups, true)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Status != OutSimulated || out[1].Status != OutFailed {
		t.Fatalf("dry run outcomes %+v", out)
	}
	if _, err := a.Install(context.Background(), ups, false); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if got := strings.Join(calls[0].Args, " "); got != "-s -q install --only-upgrade openssl=3.0.2-0ubuntu1.15 vim=2:8.2" {
		t.Fatalf("dry-run args %q", got)
	}
	real := calls[1]
	if got := strings.Join(real.Args, " "); got != "-q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade openssl=3.0.2-0ubuntu1.15 vim=2:8.2" {
		t.Fatalf("install args %q", got)
	}
	if !contains(real.Env, "DEBIAN_FRONTEND=noninteractive") {
		t.Fatalf("env %q", real.Env)
	}
	if _, err := a.Install(context.Background(), []Update{{Ref: "--allow-unauthenticated=1"}}, false); err == nil {
		t.Fatal("option-looking ref accepted")
	}
}

func TestAptRebootPending(t *testing.T) {
	a := &Apt{Run: &fakeRunner{}, Stat: func(string) (os.FileInfo, error) { return nil, nil }}
	if p, _ := a.RebootPending(context.Background()); !p {
		t.Fatal("flag present but not pending")
	}
	a.Stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if p, err := a.RebootPending(context.Background()); p || err != nil {
		t.Fatal(p, err)
	}
}

func TestDnfProvider(t *testing.T) {
	f := &fakeRunner{respond: map[string]fakeResp{
		"dnf -q check-update":        {stdout: fixture(t, "dnf-check-update.txt"), code: 100},
		"dnf -q updateinfo":          {stdout: fixture(t, "dnf-updateinfo-security.txt")},
		"dnf -q --assumeno upgrade":  {stderr: "Operation aborted.", code: 1},
		"dnf -q needs-restarting -r": {code: 1},
	}}
	d := &Dnf{Run: f}
	ups, err := d.Assess(context.Background())
	if err != nil || len(ups) != 9 {
		t.Fatal(len(ups), err)
	}
	ol := byID(ups)["dnf-openssl-libs-1_3.0.7-25.el9_3.x86_64"]
	out, err := d.Install(context.Background(), []Update{ol}, true)
	if err != nil || out[0].Status != OutSimulated {
		t.Fatal(out, err)
	}
	if _, err := d.Install(context.Background(), []Update{ol}, false); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if got := strings.Join(calls[len(calls)-1].Args, " "); got != "-y -q upgrade openssl-libs-1:3.0.7-25.el9_3.x86_64" {
		t.Fatalf("install args %q", got)
	}
	if p, err := d.RebootPending(context.Background()); !p || err != nil {
		t.Fatal(p, err)
	}
	f.respond["dnf -q check-update"] = fakeResp{stderr: "Error: Failed to download metadata", code: 1}
	if _, err := d.Assess(context.Background()); err == nil {
		t.Fatal("check-update failure not reported")
	}
}

func TestSoftwareUpdateProvider(t *testing.T) {
	f := &fakeRunner{respond: map[string]fakeResp{"softwareupdate --list": {stdout: fixture(t, "softwareupdate-list.txt")}}}
	s := &SoftwareUpdate{Run: f}
	ups, err := s.Assess(context.Background())
	if err != nil || len(ups) != 6 {
		t.Fatal(len(ups), err)
	}
	saf := byID(ups)["mac-safari17.2venturaauto-17.2"]
	gone := Update{ID: "mac-gone", Ref: "Gone-1.0"}
	out, err := s.Install(context.Background(), []Update{saf, gone}, true)
	if err != nil || out[0].Status != OutSimulated || out[1].Status != OutFailed {
		t.Fatal(out, err)
	}
	for _, c := range f.Calls() {
		if c.Args[0] == "--install" {
			t.Fatal("dry run installed")
		}
	}
	if _, err := s.Install(context.Background(), []Update{saf}, false); err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if got := calls[len(calls)-1].Args; !reflect.DeepEqual(got, []string{"--install", "Safari17.2VenturaAuto-17.2"}) {
		t.Fatalf("args %q", got)
	}
	if _, err := s.Install(context.Background(), []Update{{Ref: "--all"}}, false); err == nil {
		t.Fatal("--all accepted as a label")
	}
}

func TestPosixRebootFixedArgs(t *testing.T) {
	f := &fakeRunner{}
	if err := (&Apt{Run: f}).Reboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := f.Calls()[0]
	if c.Bin != runner.Shutdown || !reflect.DeepEqual(c.Args, []string{"-r", "+5", rebootMessage}) {
		t.Fatalf("%+v", c)
	}
}

func TestRunnerErrorsSurface(t *testing.T) {
	f := &fakeRunner{respond: map[string]fakeResp{"apt-get -s -q upgrade": {stderr: "E: Could not get lock /var/lib/dpkg/lock-frontend", code: 100}}}
	_, err := (&Apt{Run: f}).Assess(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Could not get lock") {
		t.Fatalf("err = %v", err)
	}
}
