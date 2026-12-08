package respond

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

const policyOut = `
Domain Profile Settings:
----------------------------------------------------------------------
Firewall Policy                       BlockInbound,AllowOutbound
Ok.
`

const stateOnOut = `
Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Ok.
`

// fakeNetsh simulates netsh: it records calls and keeps per-profile state.
type fakeNetsh struct {
	calls     [][]string
	profiles  map[string]profileState
	rules     int
	failOn    string // fail the first call whose joined args contain this
	policyOut func(prof string) string
}

func newFakeNetsh() *fakeNetsh {
	return &fakeNetsh{profiles: map[string]profileState{
		"domainprofile":  {On: true, Inbound: "blockinbound", Outbound: "allowoutbound"},
		"privateprofile": {On: false, Inbound: "blockinboundalways", Outbound: "allowoutbound"},
		"publicprofile":  {On: true, Inbound: "blockinbound", Outbound: "allowoutbound"},
	}}
}

func (f *fakeNetsh) run(ctx context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, args)
	j := strings.Join(args, " ")
	if f.failOn != "" && strings.Contains(j, f.failOn) {
		f.failOn = ""
		return "error", errors.New("exit status 1")
	}
	switch {
	case len(args) == 4 && args[1] == "show" && args[3] == "firewallpolicy":
		p := f.profiles[args[2]]
		return "Firewall Policy    " + p.Inbound + "," + p.Outbound + "\nOk.\n", nil
	case len(args) == 4 && args[1] == "show" && args[3] == "state":
		s := "OFF"
		if f.profiles[args[2]].On {
			s = "ON"
		}
		return "State      " + s + "\nOk.\n", nil
	case len(args) == 5 && args[1] == "set" && args[3] == "firewallpolicy":
		p := f.profiles[args[2]]
		parts := strings.Split(args[4], ",")
		p.Inbound, p.Outbound = parts[0], parts[1]
		f.profiles[args[2]] = p
	case len(args) == 5 && args[1] == "set" && args[3] == "state":
		p := f.profiles[args[2]]
		p.On = args[4] == "on"
		f.profiles[args[2]] = p
	case args[2] == "add":
		f.rules++
	case args[2] == "delete":
		if f.rules == 0 {
			return "No rules match the specified criteria.", errors.New("exit status 1")
		}
		f.rules = 0
	case args[2] == "show":
		if f.rules == 0 {
			return "No rules match the specified criteria.", errors.New("exit status 1")
		}
	}
	return "Ok.", nil
}

func TestParseNetshOutput(t *testing.T) {
	in, out, err := parseFirewallPolicy(policyOut)
	if err != nil || in != "blockinbound" || out != "allowoutbound" {
		t.Fatalf("%s %s %v", in, out, err)
	}
	// Localised label, unlocalised value.
	if in, _, err := parseFirewallPolicy("Firewallrichtlinie     BlockInboundAlways,BlockOutbound\nOK.\n"); err != nil || in != "blockinboundalways" {
		t.Fatalf("%s %v", in, err)
	}
	if _, _, err := parseFirewallPolicy("garbage"); err == nil {
		t.Fatal("accepted garbage")
	}
	if _, _, err := parseFirewallPolicy(policyOut + policyOut); err == nil {
		t.Fatal("accepted ambiguous output")
	}
	on, err := parseFirewallState(stateOnOut)
	if err != nil || !on {
		t.Fatalf("%v %v", on, err)
	}
	if on, err := parseFirewallState("State    OFF\r\nOk.\r\n"); err != nil || on {
		t.Fatalf("%v %v", on, err)
	}
	if _, err := parseFirewallState("nothing here"); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestIsolationRuleArgsAreFixed(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32"), netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("2001:db8::1/128")}
	args := isolationRuleArgs(allow)
	if len(args) != 2+6 {
		t.Fatalf("%d rules", len(args))
	}
	if got := strings.Join(args[0], " "); got != "advfirewall firewall add rule name=SecurityIQ-Isolation dir=out action=allow remoteip=203.0.113.10,10.20.0.0/16,2001:db8::1 enable=yes profile=any" {
		t.Fatalf("got %q", got)
	}
	for _, a := range args {
		if a[4] != "name="+isolationRuleName {
			t.Fatalf("rule without group name: %v", a)
		}
		for _, s := range a {
			if strings.ContainsAny(s, " \"'&|;`$") {
				t.Fatalf("unsafe argument %q", s)
			}
		}
	}
	// Chunking.
	var many []netip.Prefix
	for i := 0; i < 40; i++ {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 32))
	}
	if n := len(isolationRuleArgs(many)); n != 3*2+6 {
		t.Fatalf("%d rules for 40 hosts", n)
	}
}

func TestNetshIsolateRelease(t *testing.T) {
	dir := t.TempDir()
	f := newFakeNetsh()
	fw := newNetshFirewall(dir, f.run)
	orig := map[string]profileState{}
	for k, v := range f.profiles {
		orig[k] = v
	}
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")}
	if err := fw.Isolate(context.Background(), allow); err != nil {
		t.Fatal(err)
	}
	if !fw.Isolated() || f.rules != 8 {
		t.Fatalf("isolated=%v rules=%d", fw.Isolated(), f.rules)
	}
	for prof, p := range f.profiles {
		if !p.On || p.Outbound != "blockoutbound" {
			t.Fatalf("%s not isolated: %+v", prof, p)
		}
	}
	if f.profiles["privateprofile"].Inbound != "blockinboundalways" {
		t.Fatal("isolation weakened blockinboundalways")
	}
	// Re-isolating must not record the isolated state as original.
	if err := fw.Isolate(context.Background(), allow); err != nil {
		t.Fatal(err)
	}
	if err := fw.ReleaseIsolation(context.Background()); err != nil {
		t.Fatal(err)
	}
	for prof, p := range f.profiles {
		if p != orig[prof] {
			t.Fatalf("%s not restored: %+v want %+v", prof, p, orig[prof])
		}
	}
	if f.rules != 0 || fw.Isolated() {
		t.Fatal("rules or record left behind")
	}
	// Releasing again is a no-op.
	if err := fw.ReleaseIsolation(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c[0] != "advfirewall" {
			t.Fatalf("unexpected netsh context %v", c)
		}
	}
}

func TestNetshIsolateRollsBackOnFailure(t *testing.T) {
	f := newFakeNetsh()
	f.failOn = "set publicprofile firewallpolicy"
	fw := newNetshFirewall(t.TempDir(), f.run)
	orig := map[string]profileState{}
	for k, v := range f.profiles {
		orig[k] = v
	}
	err := fw.Isolate(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")})
	if err == nil {
		t.Fatal("expected failure")
	}
	for prof, p := range f.profiles {
		if p != orig[prof] {
			t.Fatalf("%s not rolled back: %+v", prof, p)
		}
	}
	if f.rules != 0 || fw.Isolated() {
		t.Fatal("partial isolation left behind")
	}
}

func TestNetshIsolateRefusesUnreadableState(t *testing.T) {
	f := newFakeNetsh()
	f.failOn = "show domainprofile firewallpolicy"
	fw := newNetshFirewall(t.TempDir(), f.run)
	if err := fw.Isolate(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}); err == nil {
		t.Fatal("isolated without a restorable record")
	}
	if f.rules != 0 {
		t.Fatal("rules added")
	}
	if err := fw.Isolate(context.Background(), nil); err == nil {
		t.Fatal("isolated with empty allow list")
	}
}

func TestNetshReleaseWithoutRecord(t *testing.T) {
	dir := t.TempDir()
	f := newFakeNetsh()
	f.rules = 3 // rules exist but the record was lost
	for k, p := range f.profiles {
		p.Outbound = "blockoutbound"
		f.profiles[k] = p
	}
	fw := newNetshFirewall(dir, f.run)
	if err := fw.ReleaseIsolation(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.rules != 0 || f.profiles["publicprofile"].Outbound != "allowoutbound" {
		t.Fatalf("not released: %+v rules=%d", f.profiles, f.rules)
	}
	_ = os.WriteFile(fw.statePath, []byte(`{"profiles":{"domainprofile":{"inbound":"x; evil","outbound":"allowoutbound"}}}`), 0o600)
	if err := fw.ReleaseIsolation(context.Background()); err == nil {
		t.Fatal("accepted tampered record")
	}
}
