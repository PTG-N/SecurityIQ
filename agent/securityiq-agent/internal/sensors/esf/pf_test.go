package esf

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func TestIsolationRulesGolden(t *testing.T) {
	got, err := IsolationRules(
		prefixes("203.0.113.10/32", "10.20.0.0/16", "2001:db8::5/128", "203.0.113.10/32"),
		[]netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("fe80::1%en0"), netip.MustParseAddr("2001:db8::53")},
	)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "isolation.pf.golden")
	if os.Getenv("ESF_UPDATE_FIXTURE") != "" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("anchor changed:\n%s\n--- want ---\n%s", got, want)
	}
	// Invariants, independent of the golden text.
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if lines[len(lines)-1] != "block drop quick all" {
		t.Error("last rule must block everything")
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if !strings.Contains(l, "quick") {
			t.Errorf("rule without quick: %s", l)
		}
		if strings.HasPrefix(l, "pass") && !strings.HasSuffix(l, "no state") {
			t.Errorf("stateful pass rule: %s", l)
		}
		if strings.Contains(l, "port 53") && !strings.Contains(l, "192.168.1.1") && !strings.Contains(l, "2001:db8::53") {
			t.Errorf("DNS to a non-resolver: %s", l)
		}
	}
}

func TestIsolationRulesRefuses(t *testing.T) {
	if _, err := IsolationRules(nil, nil); err == nil {
		t.Error("empty allow accepted")
	}
	if _, err := IsolationRules(prefixes("0.0.0.0/0"), nil); err == nil {
		t.Error("allow-all accepted")
	}
	if _, err := IsolationRules([]netip.Prefix{{}}, nil); err == nil {
		t.Error("invalid prefix accepted")
	}
}

func TestParseEnableToken(t *testing.T) {
	out := "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 18446744071981466137\n"
	tok, err := ParseEnableToken(out)
	if err != nil || tok != "18446744071981466137" {
		t.Fatalf("%q %v", tok, err)
	}
	if _, err := ParseEnableToken("pf already enabled\n"); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestParseResolvConf(t *testing.T) {
	b := []byte("#\n# macOS Notice\n#\nsearch corp.example\nnameserver 192.168.1.1\nnameserver fe80::1%en0\nnameserver bogus\n")
	got := ParseResolvConf(b)
	if len(got) != 2 || got[0].String() != "192.168.1.1" {
		t.Fatalf("%v", got)
	}
}

const stockRules = "No ALTQ support in kernel\nALTQ related functions disabled\nscrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"

type fakePfctl struct {
	calls  [][]string
	main   string
	token  string
	failOn string // first argument vector (joined) that fails
}

func (f *fakePfctl) run(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, args)
	j := strings.Join(args, " ")
	if f.failOn != "" && strings.HasPrefix(j, f.failOn) {
		return "pfctl: error", errors.New("exit status 1")
	}
	switch {
	case j == "-s rules":
		return f.main, nil
	case j == "-E":
		return "pf enabled\nToken : " + f.token + "\n", nil
	}
	return "", nil
}

func (f *fakePfctl) joined() []string {
	var s []string
	for _, c := range f.calls {
		s = append(s, strings.Join(c, " "))
	}
	return s
}

func newFW(t *testing.T, f *fakePfctl) Firewall {
	dir := t.TempDir()
	rc := filepath.Join(dir, "resolv.conf")
	os.WriteFile(rc, []byte("nameserver 192.168.1.1\n"), 0o644)
	return Firewall{Dir: filepath.Join(dir, "state"), Run: f.run, ResolvConf: rc}
}

func TestFirewallIsolateReleaseSequence(t *testing.T) {
	f := &fakePfctl{main: stockRules, token: "111"}
	fw := newFW(t, f)
	ctx := context.Background()
	if err := fw.Isolate(ctx, prefixes("127.0.0.1/32")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(fw.Dir, anchorFile)
	want := []string{"-s rules", "-a " + IsolationAnchor + " -f " + file, "-E", "-F states"}
	if !reflect.DeepEqual(f.joined(), want) {
		t.Fatalf("calls %q, want %q", f.joined(), want)
	}
	// Owner-only modes are darwin behaviour. Windows has no Unix mode
	// bits (Go reports 0666/0777 there), so only existence is checked.
	checkModes := runtime.GOOS != "windows"
	for _, n := range []string{anchorFile, tokenFile} {
		fi, err := os.Stat(filepath.Join(fw.Dir, n))
		if err != nil || (checkModes && fi.Mode().Perm() != 0o600) {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
	}
	if fi, _ := os.Stat(fw.Dir); checkModes && fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", fi.Mode())
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "to 192.168.1.1 port 53") {
		t.Fatal("resolver not allowed for DNS")
	}
	if !fw.Isolated() {
		t.Fatal("not recorded as isolated")
	}

	// Agent restart: a new Firewall value over the same directory re-applies
	// and swaps the enable reference.
	f.calls, f.token = nil, "222"
	fw2 := fw
	if err := fw2.Isolate(ctx, prefixes("127.0.0.1/32")); err != nil {
		t.Fatal(err)
	}
	want = []string{"-s rules", "-a " + IsolationAnchor + " -f " + file, "-E", "-X 111", "-F states"}
	if !reflect.DeepEqual(f.joined(), want) {
		t.Fatalf("re-apply calls %q", f.joined())
	}

	f.calls = nil
	if err := fw2.Release(ctx); err != nil {
		t.Fatal(err)
	}
	want = []string{"-a " + IsolationAnchor + " -F rules", "-X 222"}
	if !reflect.DeepEqual(f.joined(), want) {
		t.Fatalf("release calls %q", f.joined())
	}
	if fw2.Isolated() {
		t.Fatal("still recorded as isolated")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("anchor file left behind")
	}
	// Releasing again is not an error.
	f.failOn = "-a"
	if err := fw2.Release(ctx); err != nil {
		t.Fatalf("second release: %v", err)
	}
	for _, c := range f.calls {
		for _, a := range c {
			if strings.Contains(a, "pf.conf") {
				t.Fatalf("touched pf.conf: %q", c)
			}
		}
	}
}

func TestFirewallRefusesWhenAnchorNotEvaluated(t *testing.T) {
	f := &fakePfctl{main: "No ALTQ support in kernel\n", token: "1"}
	fw := newFW(t, f)
	err := fw.Isolate(context.Background(), prefixes("10.0.0.1/32"))
	if err == nil || !strings.Contains(err.Error(), "com.apple/*") {
		t.Fatalf("err = %v", err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("changed pf after refusing: %q", f.joined())
	}
}

func TestFirewallRollsBackWhenEnableFails(t *testing.T) {
	f := &fakePfctl{main: stockRules, failOn: "-E"}
	fw := newFW(t, f)
	if err := fw.Isolate(context.Background(), prefixes("10.0.0.1/32")); err == nil {
		t.Fatal("isolate succeeded without pf enabled")
	}
	j := f.joined()
	if j[len(j)-1] != "-a "+IsolationAnchor+" -F rules" {
		t.Fatalf("no rollback: %q", j)
	}
	if fw.Isolated() {
		t.Fatal("recorded as isolated")
	}
}

func TestFirewallReapplyFailureKeepsIsolation(t *testing.T) {
	f := &fakePfctl{main: stockRules, token: "5"}
	fw := newFW(t, f)
	ctx := context.Background()
	if err := fw.Isolate(ctx, prefixes("10.0.0.1/32")); err != nil {
		t.Fatal(err)
	}
	f.calls, f.failOn = nil, "-E"
	if err := fw.Isolate(ctx, prefixes("10.0.0.1/32")); err == nil {
		t.Fatal("expected error")
	}
	for _, c := range f.joined() {
		if strings.Contains(c, "-F rules") {
			t.Fatal("re-apply failure removed the earlier isolation")
		}
	}
	if !fw.Isolated() {
		t.Fatal("earlier isolation forgotten")
	}
}

func TestFirewallRefusesEmptyAllow(t *testing.T) {
	f := &fakePfctl{main: stockRules, token: "1"}
	fw := newFW(t, f)
	if err := fw.Isolate(context.Background(), nil); err == nil {
		t.Fatal("empty allow list accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("ran pfctl: %q", f.joined())
	}
}

func TestRunPfctlRejectsLineBreaks(t *testing.T) {
	if _, err := RunPfctl(context.Background(), "-a", "x\ny"); err == nil {
		t.Fatal("accepted newline")
	}
}
