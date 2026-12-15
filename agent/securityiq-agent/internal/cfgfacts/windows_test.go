//go:build windows

package cfgfacts

import "testing"

// Read-only: runs on the Windows CI VM (agent.yml "test on windows") and
// logs what it read, as evidence the Win32 calls and struct layouts work.
func TestWindowsReaders(t *testing.T) {
	for _, r := range []struct{ key, name string }{
		{RegSMB1, "SMB1"}, {RegLSA, "RunAsPPL"}, {RegSystemPol, "InactivityTimeoutSecs"}, {RegRDP, "UserAuthentication"},
	} {
		d, err := ReadDWORD(r.key, r.name)
		if err != nil {
			t.Errorf("%s\\%s: %v", r.key, r.name, err)
		}
		t.Logf("HKLM\\%s\\%s = %+v", r.key, r.name, d)
	}
	pw, err := ReadPasswordPolicy()
	if err != nil {
		t.Fatalf("password policy: %v", err)
	}
	lo, err := ReadLockoutPolicy()
	if err != nil {
		t.Fatalf("lockout policy: %v", err)
	}
	t.Logf("password policy %+v, lockout policy %+v", pw, lo)
	if pw.MinLength > 256 || pw.History > 24 {
		t.Errorf("implausible password policy (struct layout?): %+v", pw)
	}
	g, err := ReadGuest()
	if err != nil {
		t.Fatalf("guest: %v", err)
	}
	t.Logf("guest account %q disabled=%v", g.Name, g.Disabled)
	for _, p := range FirewallProfiles {
		on, err := FirewallLocalEnabled(p.Reg)
		block, err2 := FirewallBlocksOutbound(p.Reg)
		if err != nil || err2 != nil {
			t.Errorf("firewall %s: %v %v", p.Label, err, err2)
		}
		t.Logf("firewall %s enabled=%+v blocks outbound=%v", p.Label, on, block)
	}
	present, err := DefenderPresent()
	t.Logf("defender present=%v err=%v", present, err)
	vals, err := ReadAuditBaseline()
	if err != nil {
		t.Logf("audit policy not readable (needs administrator): %v", err)
		return
	}
	for i, s := range AuditBaseline {
		t.Logf("audit %s = %d", s.Name, vals[i])
	}
}
